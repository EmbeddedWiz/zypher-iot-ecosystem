/**
 * @file radio_policy.cpp
 * @brief Radio power policy: one radio off while the other is in use.
 */

#include "radio_policy.hpp"

#include "esp_log.h"
#include "esp_timer.h"
#include "sdkconfig.h"

#include "transport/ble_server.hpp"
#include "wifi_manager.hpp"

#if CONFIG_ZYPHER_ENABLE_BLE

namespace {

constexpr char kTag[] = "RADIO";

int64_t now_ms() {
    return static_cast<int64_t>(esp_timer_get_time() / 1000);
}

const char* channel_name(ZypherRadio::Channel ch) {
    return (ch == ZypherRadio::Channel::WIFI) ? "Wi-Fi" : "BLE";
}

} // namespace

namespace ZypherRadio {

RadioPolicy& RadioPolicy::get_instance() {
    static RadioPolicy instance;
    return instance;
}

void RadioPolicy::restore_both_state() {
    m_pending = false;
    m_want_wifi_on = true;
    m_want_ble_adv_on = true;
}

void RadioPolicy::apply_state() {
    std::lock_guard<std::mutex> apply_lock(m_apply_mu);
    bool wifi_on = true;
    bool ble_on = true;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        wifi_on = m_want_wifi_on;
        ble_on = m_want_ble_adv_on;
    }
    if (wifi_on != m_applied_wifi_on) {
        if (wifi_on) {
            WifiManager::get_instance().resume();
        } else {
            WifiManager::get_instance().suspend();
        }
        m_applied_wifi_on = wifi_on;
    }
    if (ble_on != m_applied_ble_adv_on) {
        (void)ZypherBle::BleServer::get_instance().set_advertising(ble_on);
        m_applied_ble_adv_on = ble_on;
    }
}

void RadioPolicy::initialize() {
    {
        std::lock_guard<std::mutex> lock(m_mu);
        m_have_active = false;
        restore_both_state();
    }
    apply_state();
    ESP_LOGI(kTag, "radio policy: both radios on");
}

void RadioPolicy::on_session_established(Channel ch) {
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        changed = !m_have_active || (m_active != ch);
        m_have_active = true;
        m_active = ch;
        m_pending = false;
        if (ch == Channel::WIFI) {
            m_want_wifi_on = true;
            m_want_ble_adv_on = false;
        } else {
            m_want_wifi_on = false;
            m_want_ble_adv_on = true;
        }
    }
    apply_state();
    if (changed) {
        ESP_LOGI(kTag, "session on %s: other radio off", channel_name(ch));
    }
}

void RadioPolicy::on_session_released(Channel ch, bool graceful) {
    int64_t timeout_ms = 0;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        if (!m_have_active || (m_active != ch)) {
            // Stale event from a radio that does not own the session.
            return;
        }
        m_have_active = false;

        if (graceful) {
            restore_both_state();
        } else {
            // Link loss: keep the radios as they are until the loss threshold.
            m_pending = true;
            m_pending_ch = ch;
            m_pending_since_ms = now_ms();
            if (ch == Channel::WIFI) {
                m_pending_timeout_ms = WifiManager::get_instance().is_connected()
                                           ? kWifiNoSessionMs
                                           : kWifiAssocLossMs;
            } else {
                m_pending_timeout_ms = kBleLinkLossMs;
            }
            timeout_ms = m_pending_timeout_ms;
        }
    }

    if (graceful) {
        apply_state();
        ESP_LOGI(kTag, "session released on %s: both radios on", channel_name(ch));
        return;
    }
    ESP_LOGW(kTag, "%s link lost: second radio back in %lld ms",
             channel_name(ch), static_cast<long long>(timeout_ms));
}

void RadioPolicy::tick(int64_t now) {
    bool restore = false;
    Channel lost = Channel::WIFI;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        if (!m_pending) {
            return;
        }
        if ((now - m_pending_since_ms) < m_pending_timeout_ms) {
            return;
        }
        lost = m_pending_ch;
        restore_both_state();
        restore = true;
    }
    if (restore) {
        apply_state();
        ESP_LOGI(kTag, "%s loss timeout: both radios on", channel_name(lost));
    }
}

} // namespace ZypherRadio

#endif // CONFIG_ZYPHER_ENABLE_BLE
