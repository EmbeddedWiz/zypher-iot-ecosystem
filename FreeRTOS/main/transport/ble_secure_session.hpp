/**
 * @file ble_secure_session.hpp
 * @brief BT SECURE session over the BLE secure characteristic pair.
 *
 * The link is encrypted by pairing (Just Works), then the same FrameHandler
 * as TLS runs OTP_CAPTURE, CONTROL, RELEASE and TELEMETRY. Admin frames
 * (SET_POLICY, OTA) are rejected here: they stay on Wi-Fi.
 *
 * All methods are called from the NimBLE host task, except tick(), which
 * runs on the 200 ms BLE tick task. A mutex serializes them.
 */

#pragma once

#include <cstdint>
#include <mutex>

#include "frame_handler.hpp"

namespace ZypherBle {

class BleSecureSession {
public:
    static BleSecureSession& get_instance();

    /**
     * @brief Link is up or the secure TX CCCD was enabled.
     *
     * SECURE_HELLO goes out once the CCCD is on; the client needs the nonce
     * notification before it can sign OTP_CAPTURE.
     */
    void on_link_up();

    /** @brief One complete frame arrived on the secure RX characteristic. */
    void on_frame(const ZypherFraming::FrameHeader& header, const uint8_t* payload);

    /** @brief BLE link is gone. */
    void on_link_down();

    /** @brief Periodic work: auth deadline, idle watchdog, telemetry. */
    void tick(int64_t now_ms);

private:
    BleSecureSession() = default;

    static bool write_secure(void* ctx, uint8_t type, const void* payload, uint16_t len);

    /** @brief DEVICE_PROOF_REQ before authentication: sign the nonce, reply. */
    void handle_device_proof(const ZypherFraming::FrameHeader& header, const uint8_t* payload);

    std::mutex m_mu;
    FrameHandler m_handler{&write_secure, this, ZypherSession::OwnerKind::SECURE_BLE, false};
    bool m_attached = false;
    bool m_hello_sent = false;
    uint8_t m_proof_requests = 0;
    int64_t m_attached_at_ms = 0;
    int64_t m_last_activity_ms = 0;
    int64_t m_last_telemetry_ms = 0;
    bool m_last_button_state = false;
    uint8_t m_tx_buf[ZypherFraming::HEADER_SIZE + ZypherFraming::MAX_PAYLOAD] = {};
    uint8_t m_proof_buf[ZypherFraming::MAX_PAYLOAD] = {};
};

} // namespace ZypherBle
