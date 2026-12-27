/**
 * @file ble_plain_session.hpp
 * @brief BT PLAIN session over the BLE plain characteristic pair.
 *
 * No pairing: like plain UDP, the master proves it knows the public PSK by
 * answering the device challenge. Ownership goes through SessionRegistry
 * with OwnerKind::PLAIN_BLE, so plain UDP, TLS and BT SECURE cannot drive
 * the device at the same time.
 *
 * All methods are called from the NimBLE host task, except tick(), which
 * runs on the 200 ms BLE tick task. A mutex serializes them.
 */

#pragma once

#include <cstdint>
#include <mutex>

#include "framing.hpp"
#include "session_registry.hpp"

namespace ZypherBle {

class BlePlainSession {
public:
    static BlePlainSession& get_instance();

    /** @brief Plain TX CCCD was enabled: send the first discovery frame. */
    void on_subscribed();

    /** @brief Link is up: reset the per-link challenge state. */
    void on_link_up();

    /** @brief One complete frame arrived on the plain RX characteristic. */
    void on_frame(const ZypherFraming::FrameHeader& header, const uint8_t* payload);

    /**
     * @brief Link is gone.
     *
     * An active lease stays for the watchdog window (plain UDP parity), so a
     * fast reconnect can RESUME with the same token. Only volatile state is
     * cleared here.
     */
    void on_link_down();

    /** @brief Periodic work: challenge rotation, discovery, watchdog, telemetry. */
    void tick(int64_t now_ms);

private:
    BlePlainSession() = default;

    bool send_discovery_locked();
    bool send_telemetry_locked(int64_t now_ms);
    bool send_frame_locked(uint8_t type, const void* payload, uint16_t len);
    void rotate_challenge_locked();
    uint64_t next_challenge_locked();
    bool challenge_ok_locked(uint64_t response) const;
    void release_lease_locked();
    void handle_capture_locked(const ZypherFraming::FrameHeader& header,
                               const uint8_t* payload, int64_t now_ms);
    void handle_control_locked(const ZypherFraming::FrameHeader& header,
                               const uint8_t* payload, int64_t now_ms);
    void handle_release_locked(const ZypherFraming::FrameHeader& header,
                               const uint8_t* payload);
    void handle_resume_locked(const ZypherFraming::FrameHeader& header,
                              const uint8_t* payload, int64_t now_ms);

    std::mutex m_mu;
    ZypherSession::Lease m_lease{};
    uint64_t m_token = 0U;
    char m_master_id[16] = {};
    uint64_t m_current_challenge = 0U;
    static constexpr size_t kChallengeHistory = 2U;
    uint64_t m_prev_challenges[kChallengeHistory] = {};
    int64_t m_last_discovery_ms = 0;
    int64_t m_last_activity_ms = 0;
    int64_t m_last_telemetry_ms = 0;
    bool m_last_button_state = false;
    uint8_t m_tx_buf[ZypherFraming::HEADER_SIZE + ZypherFraming::MAX_PAYLOAD] = {};
};

} // namespace ZypherBle
