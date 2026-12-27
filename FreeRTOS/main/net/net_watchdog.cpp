/**
 * Plain UDP session watchdog.
 *
 * Lock order is fixed: control_gate first, then m_session_mutex. The
 * secure owner takes the same gate before changing the session, so the
 * second check under the gate cannot race with a secure claim.
 */

#include "network_processor.hpp"

#include <cstring>
#include <mutex>
#include "esp_log.h"

#include "watchdog_policy.hpp"
#if CONFIG_ZYPHER_ENABLE_BLE
#include "radio_policy.hpp"
#endif

void NetworkProcessor::run_plain_watchdog(uint64_t now_ms) {
    if (!ZypherSafety::plain_watchdog_expired(
            ZypherSession::is_secure_active(),
            m_state.load() == DeviceState::MASTER_CONTROL,
            now_ms, m_last_master_activity.load(),
            NetConfig::MASTER_TIMEOUT_MS)) {
        return;
    }
    std::lock_guard<std::mutex> gate(
        ZypherSession::SessionRegistry::instance().control_gate());
    // Re-check under the gate: a secure claim may have happened
    // between the first check and taking the gate.
    if (!ZypherSafety::plain_watchdog_expired(
            ZypherSession::is_secure_active(),
            m_state.load() == DeviceState::MASTER_CONTROL,
            now_ms, m_last_master_activity.load(),
            NetConfig::MASTER_TIMEOUT_MS)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(m_session_mutex);
        ESP_LOGW("NET_CORE", "Watchdog: Master communication timeout.");
        m_state.store(DeviceState::WAITING_FOR_MASTER);
        m_session_token = 0U;
        std::memset(m_locked_master_id, 0, sizeof(m_locked_master_id));
    }
#if CONFIG_ZYPHER_ENABLE_BLE
    ZypherRadio::RadioPolicy::get_instance().on_session_released(
        ZypherRadio::Channel::WIFI, false);
#endif
}
