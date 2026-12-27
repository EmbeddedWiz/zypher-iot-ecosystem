/**
 * @file ble_secure_session.cpp
 * @brief BT SECURE session over BLE: hello, OTP, control, telemetry, watchdogs.
 */

#include "ble_secure_session.hpp"

#include <cstring>

#include "esp_log.h"
#include "esp_timer.h"

#include "ble_device_proof.hpp"
#include "ble_server.hpp"
#include "framing.hpp"
#include "gpio_manager.hpp"
#include "network_processor.hpp"
#include "protocol.hpp"

namespace {

constexpr char kTag[] = "BLE_SEC";

/** Device proof requests accepted per link before OTP. */
constexpr uint8_t kMaxProofPerLink = 3U;

/** Same deadlines as the TLS session (see tls_tcp_server.cpp). */
constexpr int64_t kAuthDeadlineMs = 5000;
constexpr int64_t kSessionIdleTimeoutMs = 3000;

int64_t now_ms() {
    return esp_timer_get_time() / 1000;
}

} // namespace

namespace ZypherBle {

BleSecureSession& BleSecureSession::get_instance() {
    static BleSecureSession instance;
    return instance;
}

/** @brief Write function for FrameHandler: one framed notification stream. */
bool BleSecureSession::write_secure(void* ctx, uint8_t type, const void* payload,
                                    uint16_t len) {
    BleSecureSession* self = static_cast<BleSecureSession*>(ctx);
    if ((self == nullptr) || (len > ZypherFraming::MAX_PAYLOAD)) {
        return false;
    }
    uint8_t* frame = self->m_tx_buf;
    ZypherFraming::encode_header(frame, len, type);
    if (len > 0U) {
        std::memcpy(frame + ZypherFraming::HEADER_SIZE, payload, len);
    }
    return BleServer::get_instance().notify_secure(frame, ZypherFraming::HEADER_SIZE + len);
}

void BleSecureSession::on_link_up() {
    std::lock_guard<std::mutex> lock(m_mu);
    // Attach only when the secure TX characteristic is in use. Every BLE link
    // fires this hook, so attaching on connect would start the auth deadline
    // on a BT PLAIN link and close it after kAuthDeadlineMs.
    if (!BleServer::get_instance().secure_subscribed()) {
        return;
    }
    if (!m_attached) {
        m_attached = true;
        m_hello_sent = false;
        m_proof_requests = 0;
        m_attached_at_ms = now_ms();
        m_last_activity_ms = m_attached_at_ms;
        m_last_telemetry_ms = m_attached_at_ms;
        m_last_button_state = GpioManager::get_instance().get_button_state();
    }
    if (m_hello_sent) {
        return;
    }
    if (m_handler.on_peer_attached()) {
        m_hello_sent = true;
        m_last_activity_ms = now_ms();
        ESP_LOGI(kTag, "secure session attached");
    } else {
        ESP_LOGW(kTag, "SECURE_HELLO send failed");
    }
}

void BleSecureSession::on_frame(const ZypherFraming::FrameHeader& header,
                                const uint8_t* payload) {
    bool close_link = false;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        // The proof frame is answered here and never reaches FrameHandler: it is
        // not a session command and must not change any session state.
        if (header.type == static_cast<uint8_t>(ZypherProtocol::PacketType::DEVICE_PROOF_REQ)) {
            handle_device_proof(header, payload);
            m_last_activity_ms = now_ms();
            return;
        }
        const FrameAction action = m_handler.handle_frame(header, payload);
        m_last_activity_ms = now_ms();
        close_link = (action == FrameAction::CLOSE);
    }
    if (close_link) {
        BleServer::get_instance().disconnect();
    }
}

void BleSecureSession::handle_device_proof(const ZypherFraming::FrameHeader& header,
                                           const uint8_t* payload) {
    if (m_handler.session().authenticated) {
        ESP_LOGW(kTag, "DEVICE_PROOF_REQ ignored: session already authenticated");
        return;
    }
    if (m_proof_requests >= kMaxProofPerLink) {
        ESP_LOGW(kTag, "DEVICE_PROOF_REQ ignored: %u per link is the limit",
                 static_cast<unsigned>(kMaxProofPerLink));
        return;
    }
    ++m_proof_requests;

    if (header.payload_len != sizeof(ZypherProtocol::DeviceProofReqPacket)) {
        ESP_LOGW(kTag, "DEVICE_PROOF_REQ rejected: size %u != %u",
                 static_cast<unsigned>(header.payload_len),
                 static_cast<unsigned>(sizeof(ZypherProtocol::DeviceProofReqPacket)));
        return;
    }

    ZypherProtocol::DeviceProofReqPacket request{};
    std::memcpy(&request, payload, sizeof(request));

    size_t resp_len = 0;
    if (!ZypherBleProof::build_response(request.nonce, m_proof_buf, sizeof(m_proof_buf),
                                        &resp_len)) {
        ESP_LOGW(kTag, "DEVICE_PROOF_RESP not built");
        return;
    }
    if (!write_secure(this, static_cast<uint8_t>(ZypherProtocol::PacketType::DEVICE_PROOF_RESP),
                      m_proof_buf, static_cast<uint16_t>(resp_len))) {
        ESP_LOGW(kTag, "DEVICE_PROOF_RESP send failed");
    }
}

void BleSecureSession::on_link_down() {
    std::lock_guard<std::mutex> lock(m_mu);
    // Only a session that logged in has a lease to return. A link that never
    // passed OTP must not touch a Wi-Fi session (for example a running OTA).
    if (m_handler.session().authenticated) {
        m_handler.on_peer_detached();
    }
    m_attached = false;
    m_hello_sent = false;
    m_last_activity_ms = 0;
}

void BleSecureSession::tick(int64_t now_ms_arg) {
    bool close_link = false;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        if (m_attached) {
            const SessionContext& ctx = m_handler.session();
            const int64_t now = now_ms_arg;

            if (!ctx.authenticated) {
                if ((now - m_attached_at_ms) >= kAuthDeadlineMs) {
                    ESP_LOGW(kTag, "client did not authenticate within %lld ms",
                             static_cast<long long>(kAuthDeadlineMs));
                    close_link = true;
                }
            } else if ((now - m_last_activity_ms) >= kSessionIdleTimeoutMs) {
                ESP_LOGW(kTag, "watchdog: no authenticated traffic for %lld ms",
                         static_cast<long long>(kSessionIdleTimeoutMs));
                close_link = true;
            } else {
                const bool button = GpioManager::get_instance().get_button_state();
                const bool button_changed = (button != m_last_button_state);
                if (button_changed) {
                    m_last_button_state = button;
                }
                // Same rule as TLS and plain UDP: periodic tick or an immediate BOOT
                // button change.
                if (button_changed ||
                    (now - m_last_telemetry_ms) >=
                        static_cast<int64_t>(NetConfig::TELEMETRY_INTERVAL_MS)) {
                    m_last_telemetry_ms = now;
                    if (!m_handler.send_telemetry()) {
                        ESP_LOGW(kTag, "telemetry send failed, closing link");
                        close_link = true;
                    }
                }
            }
        }
    }
    if (close_link) {
        BleServer::get_instance().disconnect();
    }
}

} // namespace ZypherBle
