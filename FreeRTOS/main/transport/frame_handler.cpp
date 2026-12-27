/**
 * @file frame_handler.cpp
 * @brief Frame handling shared by all Zypher transports.
 *
 * This code used to live inside tls_tcp_server.cpp. Now the TLS adapter and
 * the BLE adapter both use it. A transport only has to give us
 * the write function passed to the constructor.
 */

#include "frame_handler.hpp"

#include <cstddef>
#include <cstring>
#include <mutex>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#if CONFIG_ZYPHER_OTA_ENABLE
#include "ota/ota_service.hpp"
#endif

#include "modules/device_module.hpp"
#include "network_processor.hpp"
#include "policy_store.hpp"
#if CONFIG_ZYPHER_ENABLE_BLE
#include "radio_policy.hpp"
#endif
#include "session_registry.hpp"
#include "security/credential_store.hpp"
#include "security/otp_verifier.hpp"

namespace {
constexpr const char* kTag = "FRAME";

int64_t now_ms() {
    return esp_timer_get_time() / 1000;
}

uint64_t random_u64() {
    return (static_cast<uint64_t>(esp_random()) << 32U) | esp_random();
}

#if CONFIG_ZYPHER_ENABLE_BLE
ZypherRadio::Channel channel_for(ZypherSession::OwnerKind kind) {
    return (kind == ZypherSession::OwnerKind::SECURE_TLS)
               ? ZypherRadio::Channel::WIFI
               : ZypherRadio::Channel::BLE;
}
#endif
} // namespace

bool FrameHandler::on_peer_attached() {
    m_ctx = SessionContext{};
    m_ctx.nonce = random_u64();
    m_ctx.connected_at_ms = now_ms();

    ZypherProtocol::SecureHelloPacket hello = {};
    hello.session_nonce = m_ctx.nonce;
    for (uint8_t& byte : hello.session_id) {
        byte = static_cast<uint8_t>(esp_random() & 0xFFU);
    }
    return send(static_cast<uint8_t>(ZypherProtocol::PacketType::SECURE_HELLO),
                &hello, sizeof(hello));
}

/**
 * @brief Take ownership and store the same token and master id.
 *
 * The claim happens under the control gate, together with revoke+enter, so
 * a plain CONTROL frame that was already authorized cannot reach a module
 * after this point, and a new plain capture cannot slip in between.
 */
bool FrameHandler::authenticate(ZypherSession::OwnerKind kind, uint64_t token,
                                const uint8_t master_id[16]) {
    if (master_id == nullptr) {
        return false;
    }

    ZypherSession::SessionRegistry& registry = ZypherSession::SessionRegistry::instance();
    std::lock_guard<std::mutex> gate(registry.control_gate());

    if (m_ctx.authenticated) {
        return false;
    }

    const ZypherSession::Lease lease = registry.try_claim(kind, token, master_id);
    if (!lease) {
        ESP_LOGW(kTag, "authenticate rejected: device already owned");
        return false;
    }

    m_ctx.lease = lease;
    m_ctx.token = token;
    std::memcpy(m_ctx.master_id, master_id, sizeof(m_ctx.master_id));
    m_ctx.authenticated = true;
    m_ctx.last_auth_activity_ms = now_ms();

    // The claim was made with exactly these credentials; check it directly
    // instead of trusting the lease alone.
    if (!registry.validate_owner(lease, token, master_id)) {
        (void)registry.release(lease);
        m_ctx = SessionContext{};
        ESP_LOGW(kTag, "authenticate rejected: owner data mismatch");
        return false;
    }

    // The master is now in control. Drop any old plain session and keep
    // plain locked until this session ends.
    NetworkProcessor::get_instance().revoke_plain_session();
    NetworkProcessor::get_instance().enter_secure_control(lease.id);
#if CONFIG_ZYPHER_ENABLE_BLE
    // OTP verified: the session is confirmed, so the other radio can rest.
    ZypherRadio::RadioPolicy::get_instance().on_session_established(
        channel_for(m_owner_kind));
#endif
    return true;
}

bool FrameHandler::owns_device() const {
    return m_ctx.authenticated &&
           ZypherSession::SessionRegistry::instance().validate_owner(
               m_ctx.lease, m_ctx.token,
               reinterpret_cast<const uint8_t*>(m_ctx.master_id));
}

/**
 * @brief OTP_CAPTURE: check the master signature and open the session.
 * Only once per connection. A bad signature closes the connection.
 */
FrameAction FrameHandler::handle_otp_capture(const ZypherFraming::FrameHeader& header,
                                             const uint8_t* payload) {
    if (m_ctx.authenticated || m_ctx.otp_consumed) {
        ESP_LOGW(kTag, "OTP_CAPTURE rejected: already consumed (one OTP per session)");
        return FrameAction::CONTINUE;
    }
    if (header.payload_len != sizeof(ZypherProtocol::OtpCapturePacket)) {
        ESP_LOGW(kTag, "OTP_CAPTURE rejected: size %u != %u",
                 static_cast<unsigned>(header.payload_len),
                 static_cast<unsigned>(sizeof(ZypherProtocol::OtpCapturePacket)));
        return FrameAction::CLOSE;
    }

    ZypherProtocol::OtpCapturePacket packet{};
    std::memcpy(&packet, payload, sizeof(packet));
    m_ctx.otp_consumed = true;

    const char* serial = CredentialStore::get_instance().serial();
    if (!OtpVerifier::verify(packet, m_ctx.nonce, serial)) {
        ESP_LOGW(kTag, "OTP_CAPTURE rejected: signature invalid");
        return FrameAction::CLOSE;
    }

    // Claiming here (not in the transport) keeps the lease, the token and
    // the master id in one place; the plain path is locked at the same time.
    if (!authenticate(m_owner_kind, random_u64(),
                      reinterpret_cast<const uint8_t*>(packet.master_id))) {
        return FrameAction::CLOSE;
    }

    ZypherProtocol::CaptureAckPacket ack = {};
    ack.session_token = m_ctx.token;
    if (!send(static_cast<uint8_t>(ZypherProtocol::PacketType::CAPTURE_ACK),
              &ack, sizeof(ack))) {
        return FrameAction::CLOSE;
    }

    // Send the retained actuator state at once, so the app can restore its
    // controls before the first CONTROL frame overwrites the device.
    (void)send_telemetry();

    ESP_LOGI(kTag, "OTP verified: session authenticated (master '%.16s')",
             packet.master_id);
    return FrameAction::CONTINUE;
}

FrameAction FrameHandler::handle_control(const ZypherFraming::FrameHeader& header,
                                         const uint8_t* payload) {
    if (!owns_device()) {
        ESP_LOGW(kTag, "CONTROL rejected: session not authenticated");
        return FrameAction::CONTINUE;
    }
    if (header.payload_len != sizeof(ZypherProtocol::ControlPacket)) {
        ESP_LOGW(kTag, "CONTROL rejected: bad size %u",
                 static_cast<unsigned>(header.payload_len));
        return FrameAction::CONTINUE;
    }

    ZypherProtocol::ControlPacket ctrl{};
    std::memcpy(&ctrl, payload, sizeof(ctrl));

    if ((ctrl.session_token != m_ctx.token) ||
        (std::memcmp(ctrl.master_id, m_ctx.master_id, sizeof(ctrl.master_id)) != 0)) {
        ESP_LOGW(kTag, "CONTROL rejected: token/master mismatch");
        return FrameAction::CONTINUE;
    }

    m_ctx.last_auth_activity_ms = now_ms();
    // The plain path has a 10 s watchdog. Tell it we are alive, or it goes
    // back to standby while the secure session is still working.
    NetworkProcessor::get_instance().note_secure_activity();
    // The active module applies the command on its own 10 ms tick.
    ZypherModules::active().on_control(ctrl);
    return FrameAction::CONTINUE;
}

FrameAction FrameHandler::handle_release(const ZypherFraming::FrameHeader& header,
                                         const uint8_t* payload) {
    if (!owns_device()) {
        ESP_LOGW(kTag, "RELEASE ignored: session not authenticated");
        return FrameAction::CONTINUE;
    }
    if (header.payload_len != sizeof(ZypherProtocol::ReleasePacket)) {
        ESP_LOGW(kTag, "RELEASE rejected: bad size %u",
                 static_cast<unsigned>(header.payload_len));
        return FrameAction::CONTINUE;
    }

    ZypherProtocol::ReleasePacket release{};
    std::memcpy(&release, payload, sizeof(release));

    if ((release.session_token != m_ctx.token) ||
        (std::memcmp(release.master_id, m_ctx.master_id, sizeof(release.master_id)) != 0)) {
        ESP_LOGW(kTag, "RELEASE rejected: token/master mismatch");
        return FrameAction::CONTINUE;
    }

    m_ctx.master_released = true;
    const uint8_t ack = static_cast<uint8_t>(ZypherProtocol::PacketType::RELEASE_ACK);
    (void)send(ack, &ack, 1U);
    ESP_LOGI(kTag, "session closed by master request");
    return FrameAction::CLOSE;
}

FrameAction FrameHandler::reject_admin(uint8_t type) {
    if (!m_admin_warned) {
        m_admin_warned = true;
        ESP_LOGW(kTag, "frame 0x%02X rejected: admin frames are not allowed on this transport",
                 static_cast<unsigned>(type));
    }
    return FrameAction::CONTINUE;
}

FrameAction FrameHandler::handle_set_policy(const ZypherFraming::FrameHeader& header,
                                            const uint8_t* payload) {
    if (!owns_device()) {
        ESP_LOGW(kTag, "SET_POLICY rejected: requires an authenticated session");
        return FrameAction::CONTINUE;
    }
    if (header.payload_len != sizeof(ZypherProtocol::SetPolicyPacket)) {
        ESP_LOGW(kTag, "SET_POLICY rejected: bad size %u",
                 static_cast<unsigned>(header.payload_len));
        return FrameAction::CONTINUE;
    }

    ZypherProtocol::SetPolicyPacket policy{};
    std::memcpy(&policy, payload, sizeof(policy));
    const bool allow_plain = policy.allow_plain != 0U;
    const bool require_secure = policy.require_secure != 0U;

    (void)PolicyStore::get_instance().set(allow_plain, require_secure);
    ESP_LOGI(kTag, "policy updated: allow_plain=%d require_secure=%d",
             allow_plain ? 1 : 0, require_secure ? 1 : 0);
    return FrameAction::CONTINUE;
}

#if CONFIG_ZYPHER_OTA_ENABLE
void FrameHandler::send_ota_status(uint8_t status, uint32_t written, uint8_t error) {
    ZypherProtocol::OtaStatusPacket pkt = {};
    pkt.status = status;
    pkt.written = written;
    pkt.error = error;
    if (!send(static_cast<uint8_t>(ZypherProtocol::PacketType::OTA_STATUS),
              &pkt, sizeof(pkt))) {
        ESP_LOGE(kTag, "OTA_STATUS send failed (status=%u written=%u error=%u)",
                 static_cast<unsigned>(status), static_cast<unsigned>(written),
                 static_cast<unsigned>(error));
    }
}

FrameAction FrameHandler::handle_ota_begin(const ZypherFraming::FrameHeader& header,
                                           const uint8_t* payload) {
    if (!owns_device()) {
        ESP_LOGW(kTag, "OTA_BEGIN rejected: session not authenticated");
        return FrameAction::CONTINUE;
    }
    if (header.payload_len != sizeof(ZypherProtocol::OtaBeginPacket)) {
        ESP_LOGW(kTag, "OTA_BEGIN rejected: bad size %u",
                 static_cast<unsigned>(header.payload_len));
        send_ota_status(ZypherOta::STATUS_ERROR, 0U, ZypherOta::ERR_ARGS);
        return FrameAction::CONTINUE;
    }

    ZypherProtocol::OtaBeginPacket manifest{};
    std::memcpy(&manifest, payload, sizeof(manifest));

    ZypherOta::OtaService& ota = ZypherOta::OtaService::get_instance();
    const uint8_t status = ota.begin(manifest);
    if (status == ZypherOta::STATUS_PROGRESS) {
        m_ctx.ota_chunks = 0U;
        m_ctx.last_auth_activity_ms = now_ms();
        // A long upload is real secure activity; the plain UDP watchdog
        // reads this timestamp and must not see the session as abandoned.
        NetworkProcessor::get_instance().note_secure_activity();
        ESP_LOGI(kTag, "OTA_BEGIN accepted: %u bytes, version %u.%u.%03u",
                 static_cast<unsigned>(manifest.total_size),
                 static_cast<unsigned>((manifest.image_version >> 16U) & 0xFFU),
                 static_cast<unsigned>((manifest.image_version >> 8U) & 0xFFU),
                 static_cast<unsigned>(manifest.image_version & 0xFFU));
        send_ota_status(ZypherOta::STATUS_PROGRESS, 0U, ZypherOta::ERR_NONE);
    } else {
        send_ota_status(ZypherOta::STATUS_ERROR, 0U, ota.last_error());
    }
    return FrameAction::CONTINUE;
}

FrameAction FrameHandler::handle_ota_data(const ZypherFraming::FrameHeader& header,
                                          const uint8_t* payload) {
    if (!owns_device()) {
        ESP_LOGW(kTag, "OTA_DATA rejected: session not authenticated");
        return FrameAction::CONTINUE;
    }

    ZypherOta::OtaService& ota = ZypherOta::OtaService::get_instance();
    constexpr uint16_t kDataOffset = offsetof(ZypherProtocol::OtaDataPacket, data);
    if (header.payload_len <= kDataOffset) {
        send_ota_status(ZypherOta::STATUS_ERROR, ota.written(), ZypherOta::ERR_ARGS);
        return FrameAction::CONTINUE;
    }

    uint32_t offset = 0U;
    uint16_t len = 0U;
    std::memcpy(&offset, payload + offsetof(ZypherProtocol::OtaDataPacket, offset),
                sizeof(offset));
    std::memcpy(&len, payload + offsetof(ZypherProtocol::OtaDataPacket, len), sizeof(len));

    const uint8_t status = ota.write(offset, len, payload + kDataOffset,
                                     header.payload_len);
    m_ctx.last_auth_activity_ms = now_ms();
    NetworkProcessor::get_instance().note_secure_activity();

    const bool report = (status != ZypherOta::STATUS_PROGRESS) ||
                        ((++m_ctx.ota_chunks % 8U) == 0U);
    if (report) {
        send_ota_status(status, ota.written(), ota.last_error());
    }
    if ((m_ctx.ota_chunks % 64U) == 0U) {
        ESP_LOGI(kTag, "OTA progress: %u chunks, %u bytes",
                 static_cast<unsigned>(m_ctx.ota_chunks),
                 static_cast<unsigned>(ota.written()));
    }
    return FrameAction::CONTINUE;
}

FrameAction FrameHandler::handle_ota_end(const ZypherFraming::FrameHeader& header,
                                         const uint8_t* /*payload*/) {
    if (!owns_device()) {
        ESP_LOGW(kTag, "OTA_END rejected: session not authenticated");
        return FrameAction::CONTINUE;
    }
    if (header.payload_len != 1U) {
        send_ota_status(ZypherOta::STATUS_ERROR, 0U, ZypherOta::ERR_ARGS);
        return FrameAction::CONTINUE;
    }

    ZypherOta::OtaService& ota = ZypherOta::OtaService::get_instance();
    m_ctx.last_auth_activity_ms = now_ms();
    NetworkProcessor::get_instance().note_secure_activity();
    const uint32_t written = ota.written();
    const uint8_t status = ota.finish();
    if (status == ZypherOta::STATUS_OK) {
        send_ota_status(ZypherOta::STATUS_OK, written, ZypherOta::ERR_NONE);
        ESP_LOGI(kTag, "OTA complete, restarting into the new image");
        vTaskDelay(pdMS_TO_TICKS(300U));
        esp_restart();
    }
    send_ota_status(ZypherOta::STATUS_ERROR, written, ota.last_error());
    return FrameAction::CONTINUE;
}
#endif // CONFIG_ZYPHER_OTA_ENABLE

FrameAction FrameHandler::handle_frame(const ZypherFraming::FrameHeader& header,
                                       const uint8_t* payload) {
    const uint8_t type = payload[0];
    if (type != header.type) {
        ESP_LOGW(kTag, "frame type mismatch: header=0x%02X payload=0x%02X", header.type, type);
        return FrameAction::CONTINUE;
    }

    switch (static_cast<ZypherProtocol::PacketType>(type)) {
        case ZypherProtocol::PacketType::SECURE_HELLO:
            ESP_LOGI(kTag, "client hello (protocol v%u)",
                     (header.payload_len >= sizeof(ZypherProtocol::SecureHelloPacket))
                         ? payload[1]
                         : 0U);
            return FrameAction::CONTINUE;
        case ZypherProtocol::PacketType::OTP_CAPTURE:
            return handle_otp_capture(header, payload);
        case ZypherProtocol::PacketType::MASTER_CONTROL:
            return handle_control(header, payload);
        case ZypherProtocol::PacketType::MASTER_RELEASE:
            return handle_release(header, payload);
        case ZypherProtocol::PacketType::SET_POLICY:
            if (!m_allow_admin) {
                return reject_admin(type);
            }
            return handle_set_policy(header, payload);
#if CONFIG_ZYPHER_OTA_ENABLE
        case ZypherProtocol::PacketType::OTA_BEGIN:
            if (!m_allow_admin) {
                return reject_admin(type);
            }
            return handle_ota_begin(header, payload);
        case ZypherProtocol::PacketType::OTA_DATA:
            if (!m_allow_admin) {
                return reject_admin(type);
            }
            return handle_ota_data(header, payload);
        case ZypherProtocol::PacketType::OTA_END:
            if (!m_allow_admin) {
                return reject_admin(type);
            }
            return handle_ota_end(header, payload);
#endif
        default:
            ESP_LOGW(kTag, "unhandled frame type 0x%02X", type);
            return FrameAction::CONTINUE;
    }
}

/** @brief Send one TELEMETRY_REPORT frame to the client. */
bool FrameHandler::send_telemetry() {
    ZypherProtocol::TelemetryPacket pkt = {};
    pkt.uptime_seconds = static_cast<uint32_t>(esp_timer_get_time() / 1000000);
    ZypherModules::active().fill_telemetry(pkt);
    return send(static_cast<uint8_t>(ZypherProtocol::PacketType::TELEMETRY_REPORT),
                &pkt, sizeof(pkt));
}

void FrameHandler::on_peer_detached() {
#if CONFIG_ZYPHER_ENABLE_BLE
    const bool graceful = m_ctx.master_released;
    bool released = false;
#endif
    if (m_ctx.lease) {
        // Release and state change are one step against a new takeover:
        // after release() the device is free, but the gate keeps
        // authenticate() and plain CONTROL from slipping in between.
        ZypherSession::SessionRegistry& registry = ZypherSession::SessionRegistry::instance();
        std::lock_guard<std::mutex> gate(registry.control_gate());
        const ZypherSession::Lease lease = m_ctx.lease;
        m_ctx.lease = ZypherSession::Lease{};
        if (registry.release(lease)) {
            // A late detach of an old owner cannot touch a newer session:
            // NetworkProcessor ignores a leave() for a different lease id.
            NetworkProcessor::get_instance().leave_secure_control(lease.id);
            ESP_LOGI(kTag, "secure session released: plain transport unblocked");
#if CONFIG_ZYPHER_ENABLE_BLE
            released = true;
#endif
        }
    }
#if CONFIG_ZYPHER_ENABLE_BLE
    if (released) {
        ZypherRadio::RadioPolicy::get_instance().on_session_released(
            channel_for(m_owner_kind), graceful);
    }
#endif
#if CONFIG_ZYPHER_OTA_ENABLE
    // If the link dropped during upload, do not keep a half-written image.
    ZypherOta::OtaService::get_instance().abort();
#endif
    m_ctx = SessionContext{};
}
