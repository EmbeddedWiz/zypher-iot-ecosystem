/**
 * @file radio_policy.hpp
 * @brief Power policy for the two radios (Wi-Fi and BLE).
 *
 * Resting state: both radios are on, and either transport can be used.
 * After a session is confirmed on one radio, the other radio is turned off
 * to save power. If the active channel is lost for longer than the loss
 * threshold, the second radio is turned back on. A normal RELEASE returns
 * both radios to the resting state.
 *
 * The whole file is used only in the BLE profile. All call sites are
 * wrapped in #if CONFIG_ZYPHER_ENABLE_BLE.
 */

#pragma once

#include <cstdint>
#include <mutex>

namespace ZypherRadio {

/** @brief Radio that carries the active session. */
enum class Channel : uint8_t { WIFI = 0, BLE = 1 };

/** @brief No Wi-Fi association for this long -> BLE advertising back on. */
constexpr int64_t kWifiAssocLossMs = 30000;
/** @brief Wi-Fi is up but no control session for this long -> BLE back on. */
constexpr int64_t kWifiNoSessionMs = 60000;
/** @brief BLE link lost for this long -> Wi-Fi back on. */
constexpr int64_t kBleLinkLossMs = 30000;

class RadioPolicy {
public:
    static RadioPolicy& get_instance();

    /** @brief Resting state: Wi-Fi on, BLE advertising on. */
    void initialize();

    /**
     * @brief A session on @p ch is confirmed (CAPTURE_ACK, OTP verified).
     *
     * Cancels any pending restore and turns the other radio off.
     */
    void on_session_established(Channel ch);

    /**
     * @brief The session on @p ch ended.
     *
     * @param graceful True when the master sent RELEASE: both radios are
     *                 turned on at once. False on a link loss: the radios
     *                 stay as they are and the second radio is restored
     *                 only after the loss threshold.
     */
    void on_session_released(Channel ch, bool graceful);

    /** @brief Periodic check: restore the second radio after a loss. */
    void tick(int64_t now_ms);

private:
    RadioPolicy() = default;

    /** @brief Set the desired state to "both radios on". Caller holds m_mu. */
    void restore_both_state();

    /**
     * @brief Apply the desired radio state.
     *
     * Called without m_mu. The radio calls run under m_apply_mu, so two
     * callers cannot apply an older snapshot after a newer one.
     */
    void apply_state();

    std::mutex m_mu;
    std::mutex m_apply_mu;
    Channel m_active = Channel::WIFI;
    bool m_have_active = false;
    bool m_pending = false;
    Channel m_pending_ch = Channel::WIFI;
    int64_t m_pending_since_ms = 0;
    int64_t m_pending_timeout_ms = 0;
    bool m_want_wifi_on = true;
    bool m_want_ble_adv_on = true;
    bool m_applied_wifi_on = false;
    bool m_applied_ble_adv_on = false;
};

} // namespace ZypherRadio
