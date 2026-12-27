/**
 * @file ble_plain_session.cpp
 * @brief BT PLAIN session: discovery, PSK capture, control, watchdog, telemetry.
 */

#include "ble_plain_session.hpp"

#include <cstdio>
#include <cstring>

#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"

#include "ble_server.hpp"
#include "device_identity.hpp"
#include "framing.hpp"
#include "gpio_manager.hpp"
#include "modules/device_module.hpp"
#include "network_processor.hpp"
#include "plain_session_id.hpp"
#include "policy_store.hpp"
#include "protocol.hpp"
#include "radio_policy.hpp"

namespace {

constexpr char kTag[] = "BLE_PLN";

uint64_t random_u64() {
    return (static_cast<uint64_t>(esp_random()) << 32U) | esp_random();
}

} // namespace

namespace ZypherBle {

BlePlainSession& BlePlainSession::get_instance() {
    static BlePlainSession instance;
    return instance;
}

bool BlePlainSession::send_frame_locked(uint8_t type, const void* payload, uint16_t len) {
    if ((payload == nullptr) || (len > ZypherFraming::MAX_PAYLOAD)) {
        return false;
    }
    ZypherFraming::encode_header(m_tx_buf, len, type);
    std::memcpy(m_tx_buf + ZypherFraming::HEADER_SIZE, payload, len);
    return BleServer::get_instance().notify_plain(m_tx_buf, ZypherFraming::HEADER_SIZE + len);
}

void BlePlainSession::rotate_challenge_locked() {
    for (size_t i = kChallengeHistory - 1U; i > 0U; --i) {
        m_prev_challenges[i] = m_prev_challenges[i - 1U];
    }
    m_prev_challenges[0] = m_current_challenge;
    m_current_challenge = random_u64();
}

uint64_t BlePlainSession::next_challenge_locked() {
    if (m_current_challenge == 0U) {
        m_current_challenge = random_u64();
    }
    return m_current_challenge;
}

bool BlePlainSession::challenge_ok_locked(uint64_t response) const {
    // Accept the current challenge or the two previous ones: a fast retry may
    // carry a value from an earlier discovery round (same rule as plain UDP).
    if ((m_current_challenge != 0U) &&
        (response == ZypherProtocol::compute_response(
                         m_current_challenge, ZypherProtocol::PRE_SHARED_SECRET))) {
        return true;
    }
    for (size_t i = 0U; i < kChallengeHistory; ++i) {
        if ((m_prev_challenges[i] != 0U) &&
            (response == ZypherProtocol::compute_response(
                             m_prev_challenges[i], ZypherProtocol::PRE_SHARED_SECRET))) {
            return true;
        }
    }
    return false;
}

bool BlePlainSession::send_discovery_locked() {
    if (!BleServer::get_instance().plain_subscribed()) {
        return false;
    }

    ZypherProtocol::DiscoveryPacket pkt = {};
    ZypherProtocol::copy_padded(pkt.board_name, sizeof(pkt.board_name),
                                DeviceIdentity::kBoardName);
    ZypherProtocol::copy_padded(pkt.service_class, sizeof(pkt.service_class),
                                ZypherModules::active().service_class());
    ZypherProtocol::copy_padded(pkt.serial_number, sizeof(pkt.serial_number),
                                DeviceIdentity::kSerial);
    pkt.protocol_version = ZypherProtocol::PROTOCOL_VERSION;
    pkt.capability_flags = DeviceIdentity::kCapabilities;
    pkt.secure_port = ZypherProtocol::DEFAULT_SECURE_PORT;
    pkt.firmware_version = DeviceIdentity::kFirmwareVersion;
#if CONFIG_ZYPHER_ENABLE_TLS
    std::memcpy(pkt.cert_fp_8, DeviceIdentity::cert_fingerprint_first8(),
                sizeof(pkt.cert_fp_8));
#endif
    pkt.device_type = static_cast<uint8_t>(ZypherModules::active().device_type());

    uint8_t mac[6] = {};
    (void)esp_read_mac(mac, ESP_MAC_BT);
    (void)snprintf(pkt.mac_address, sizeof(pkt.mac_address),
                   "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3],
                   mac[4], mac[5]);

    pkt.challenge_nonce = next_challenge_locked();
    return send_frame_locked(pkt.packet_type, &pkt, sizeof(pkt));
}

bool BlePlainSession::send_telemetry_locked(int64_t now_ms) {
    ZypherProtocol::TelemetryPacket pkt = {};
    pkt.uptime_seconds = static_cast<uint32_t>(now_ms / 1000);
    ZypherModules::active().fill_telemetry(pkt);
    return send_frame_locked(pkt.packet_type, &pkt, sizeof(pkt));
}

void BlePlainSession::on_subscribed() {
    std::lock_guard<std::mutex> lock(m_mu);
    // Always answer a new subscription with a discovery frame: the master
    // needs the challenge nonce before it can send CAPTURE.
    if (m_current_challenge == 0U) {
        m_current_challenge = random_u64();
    }
    if (send_discovery_locked()) {
        m_last_discovery_ms = esp_timer_get_time() / 1000;
    }
}

void BlePlainSession::on_link_up() {
    std::lock_guard<std::mutex> lock(m_mu);
    m_current_challenge = 0U;
    m_prev_challenges[0] = 0U;
    m_prev_challenges[1] = 0U;
    m_last_discovery_ms = 0;
    m_last_button_state = false;
}

void BlePlainSession::on_link_down() {
    std::lock_guard<std::mutex> lock(m_mu);
    m_current_challenge = 0U;
    m_prev_challenges[0] = 0U;
    m_prev_challenges[1] = 0U;
    m_last_discovery_ms = 0;
    if (m_lease) {
        // The only plain transport is this link, so a lost link ends the
        // session. Holding the lease would reject the next CAPTURE until
        // the 10 s watchdog fires.
        ESP_LOGI(kTag, "link down: plain session released");
        release_lease_locked();
    }
}

void BlePlainSession::on_frame(const ZypherFraming::FrameHeader& header,
                               const uint8_t* payload) {
    std::lock_guard<std::mutex> lock(m_mu);
    const int64_t now = static_cast<int64_t>(esp_timer_get_time() / 1000);
    switch (static_cast<ZypherProtocol::PacketType>(header.type)) {
        case ZypherProtocol::PacketType::MASTER_CAPTURE:
            handle_capture_locked(header, payload, now);
            break;
        case ZypherProtocol::PacketType::MASTER_CONTROL:
            handle_control_locked(header, payload, now);
            break;
        case ZypherProtocol::PacketType::MASTER_RELEASE:
            handle_release_locked(header, payload);
            break;
        case ZypherProtocol::PacketType::MASTER_RESUME:
            handle_resume_locked(header, payload, now);
            break;
        default:
            ESP_LOGW(kTag, "unhandled plain frame 0x%02X", static_cast<unsigned>(header.type));
            break;
    }
}

void BlePlainSession::handle_capture_locked(const ZypherFraming::FrameHeader& header,
                                            const uint8_t* payload, int64_t now_ms) {
    if (header.payload_len != sizeof(ZypherProtocol::CapturePacket)) {
        ESP_LOGW(kTag, "CAPTURE rejected: bad size %u",
                 static_cast<unsigned>(header.payload_len));
        return;
    }
    if (m_lease) {
        ESP_LOGW(kTag, "CAPTURE rejected: session already active");
        return;
    }
    const TransportPolicy policy = PolicyStore::get_instance().get();
    if (policy.require_secure || !policy.allow_plain) {
        ESP_LOGW(kTag, "CAPTURE rejected: plain transport disabled by policy");
        return;
    }

    ZypherProtocol::CapturePacket cap{};
    std::memcpy(&cap, payload, sizeof(cap));
    if (!challenge_ok_locked(cap.challenge_response)) {
        ESP_LOGW(kTag, "CAPTURE rejected: invalid challenge response");
        return;
    }

    {
        ZypherSession::SessionRegistry& registry =
            ZypherSession::SessionRegistry::instance();
        std::lock_guard<std::mutex> gate(registry.control_gate());
        if (ZypherSession::is_secure_active()) {
            ESP_LOGW(kTag, "CAPTURE rejected: device already owned");
            return;
        }
        const uint64_t token = random_u64();
        const ZypherSession::Lease lease = registry.try_claim(
            ZypherSession::OwnerKind::PLAIN_BLE, token,
            reinterpret_cast<const uint8_t*>(cap.master_id));
        if (!lease) {
            ESP_LOGW(kTag, "CAPTURE rejected: device already owned");
            return;
        }
        m_lease = lease;
        m_token = token;
        std::memcpy(m_master_id, cap.master_id, sizeof(m_master_id));
        // The master is now in control: drop a plain UDP session and show
        // the controlled LED state.
        NetworkProcessor::get_instance().revoke_plain_session();
        NetworkProcessor::get_instance().enter_secure_control(lease.id);
    }
    m_last_activity_ms = now_ms;
    NetworkProcessor::get_instance().note_secure_activity();

    // The phone learns the random token from the 9-byte CaptureAckPacket.
    ZypherProtocol::CaptureAckPacket ack = {};
    ack.session_token = m_token;
    (void)send_frame_locked(ack.packet_type, &ack, sizeof(ack));
    (void)send_telemetry_locked(now_ms);
    m_last_telemetry_ms = now_ms;
    ESP_LOGI(kTag, "plain capture granted (master '%.*s')",
             static_cast<int>(ZypherPlain::master_id_length(cap.master_id)),
             cap.master_id);
    // Capture acknowledged: the session is confirmed on BLE, Wi-Fi can rest.
    ZypherRadio::RadioPolicy::get_instance().on_session_established(
        ZypherRadio::Channel::BLE);
}

void BlePlainSession::handle_control_locked(const ZypherFraming::FrameHeader& header,
                                            const uint8_t* payload, int64_t now_ms) {
    if (header.payload_len != sizeof(ZypherProtocol::ControlPacket)) {
        ESP_LOGW(kTag, "CONTROL rejected: bad size %u",
                 static_cast<unsigned>(header.payload_len));
        return;
    }
    if (!m_lease) {
        ESP_LOGW(kTag, "CONTROL rejected: no session");
        return;
    }

    ZypherProtocol::ControlPacket ctrl{};
    std::memcpy(&ctrl, payload, sizeof(ctrl));

    // Hold the control gate across check AND apply, like the plain UDP path.
    ZypherSession::SessionRegistry& registry = ZypherSession::SessionRegistry::instance();
    std::lock_guard<std::mutex> gate(registry.control_gate());
    const bool authorized =
        registry.validate_owner(m_lease, m_token,
                                reinterpret_cast<const uint8_t*>(m_master_id)) &&
        (ctrl.session_token == m_token) &&
        (std::memcmp(ctrl.master_id, m_master_id, sizeof(ctrl.master_id)) == 0);
    if (!authorized) {
        ESP_LOGW(kTag, "CONTROL rejected: token/master mismatch");
        return;
    }
    m_last_activity_ms = now_ms;
    NetworkProcessor::get_instance().note_secure_activity();
    ZypherModules::active().on_control(ctrl);
}

void BlePlainSession::handle_release_locked(const ZypherFraming::FrameHeader& header,
                                            const uint8_t* payload) {
    if (header.payload_len != sizeof(ZypherProtocol::ReleasePacket)) {
        ESP_LOGW(kTag, "RELEASE rejected: bad size %u",
                 static_cast<unsigned>(header.payload_len));
        return;
    }
    if (!m_lease) {
        ESP_LOGW(kTag, "RELEASE ignored: no session");
        return;
    }

    ZypherProtocol::ReleasePacket release{};
    std::memcpy(&release, payload, sizeof(release));

    bool authorized = false;
    {
        ZypherSession::SessionRegistry& registry =
            ZypherSession::SessionRegistry::instance();
        std::lock_guard<std::mutex> gate(registry.control_gate());
        authorized =
            registry.validate_owner(m_lease, m_token,
                                    reinterpret_cast<const uint8_t*>(m_master_id)) &&
            (release.session_token == m_token) &&
            (std::memcmp(release.master_id, m_master_id, sizeof(release.master_id)) == 0);
        if (authorized) {
            (void)registry.release(m_lease);
            NetworkProcessor::get_instance().leave_secure_control(m_lease.id);
        }
    }
    if (!authorized) {
        ESP_LOGW(kTag, "RELEASE rejected: token/master mismatch");
        return;
    }

    const uint8_t ack = static_cast<uint8_t>(ZypherProtocol::PacketType::RELEASE_ACK);
    (void)send_frame_locked(ack, &ack, 1U);
    ESP_LOGI(kTag, "plain session closed by master request");

    m_lease = ZypherSession::Lease{};
    m_token = 0U;
    std::memset(m_master_id, 0, sizeof(m_master_id));
    m_last_activity_ms = 0;
    m_last_discovery_ms = 0;
    ZypherRadio::RadioPolicy::get_instance().on_session_released(
        ZypherRadio::Channel::BLE, true);
}

void BlePlainSession::handle_resume_locked(const ZypherFraming::FrameHeader& header,
                                           const uint8_t* payload, int64_t now_ms) {
    if (header.payload_len != sizeof(ZypherProtocol::ResumePacket)) {
        ESP_LOGW(kTag, "RESUME rejected: bad size %u",
                 static_cast<unsigned>(header.payload_len));
        return;
    }
    if (!m_lease) {
        ESP_LOGW(kTag, "RESUME rejected: no session");
        return;
    }
    if (!PolicyStore::get_instance().get().allow_plain) {
        ESP_LOGW(kTag, "RESUME rejected: plain transport disabled by policy");
        return;
    }

    ZypherProtocol::ResumePacket resume{};
    std::memcpy(&resume, payload, sizeof(resume));
    const bool resumed =
        ZypherSession::SessionRegistry::instance().validate_owner(
            m_lease, m_token, reinterpret_cast<const uint8_t*>(m_master_id)) &&
        (resume.session_token == m_token) &&
        (std::memcmp(resume.master_id, m_master_id, sizeof(resume.master_id)) == 0);
    if (!resumed) {
        ESP_LOGW(kTag, "RESUME rejected: token/owner mismatch");
        return;
    }
    m_last_activity_ms = now_ms;
    NetworkProcessor::get_instance().note_secure_activity();

    ZypherProtocol::CaptureAckPacket ack = {};
    ack.session_token = m_token;
    (void)send_frame_locked(ack.packet_type, &ack, sizeof(ack));
    (void)send_telemetry_locked(now_ms);
    m_last_telemetry_ms = now_ms;
    ESP_LOGI(kTag, "plain session resumed");
    ZypherRadio::RadioPolicy::get_instance().on_session_established(
        ZypherRadio::Channel::BLE);
}

void BlePlainSession::release_lease_locked() {
    if (!m_lease) {
        return;
    }
    ZypherSession::SessionRegistry& registry = ZypherSession::SessionRegistry::instance();
    std::lock_guard<std::mutex> gate(registry.control_gate());
    const ZypherSession::Lease lease = m_lease;
    m_lease = ZypherSession::Lease{};
    m_token = 0U;
    std::memset(m_master_id, 0, sizeof(m_master_id));
    const bool released = registry.release(lease);
    if (released) {
        NetworkProcessor::get_instance().leave_secure_control(lease.id);
    }
    m_last_activity_ms = 0;
    m_last_discovery_ms = 0;
    if (released) {
        // Not a planned close: the radio policy waits for the loss threshold.
        ZypherRadio::RadioPolicy::get_instance().on_session_released(
            ZypherRadio::Channel::BLE, false);
    }
}

void BlePlainSession::tick(int64_t now_ms_arg) {
    std::lock_guard<std::mutex> lock(m_mu);

    if (!m_lease) {
        // Rotate the challenge and announce it while waiting for a master.
        if (!BleServer::get_instance().plain_subscribed()) {
            return;
        }
        if ((m_last_discovery_ms == 0) ||
            ((now_ms_arg - m_last_discovery_ms) >=
             static_cast<int64_t>(NetConfig::DISCOVERY_INTERVAL_MS))) {
            rotate_challenge_locked();
            if (send_discovery_locked()) {
                m_last_discovery_ms = now_ms_arg;
            }
        }
        return;
    }

    // 10 s silence ends the session (parity with MASTER_TIMEOUT_MS).
    if ((now_ms_arg - m_last_activity_ms) >=
        static_cast<int64_t>(NetConfig::MASTER_TIMEOUT_MS)) {
        ESP_LOGW(kTag, "watchdog: plain master silent for %u ms",
                 static_cast<unsigned>(NetConfig::MASTER_TIMEOUT_MS));
        release_lease_locked();
        return;
    }

    if (!BleServer::get_instance().plain_subscribed()) {
        return;
    }
    const bool button = GpioManager::get_instance().get_button_state();
    const bool button_changed = (button != m_last_button_state);
    if (button_changed) {
        m_last_button_state = button;
    }
    if (button_changed ||
        ((now_ms_arg - m_last_telemetry_ms) >=
         static_cast<int64_t>(NetConfig::TELEMETRY_INTERVAL_MS))) {
        (void)send_telemetry_locked(now_ms_arg);
        m_last_telemetry_ms = now_ms_arg;
    }
}

} // namespace ZypherBle
