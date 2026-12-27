/**
 * Network engine core: task life cycle and the plain UDP loop.
 *
 * Feature work lives in the net/ files: discovery announcements,
 * plain-session packets, telemetry and the session watchdog.
 */

#include "network_processor.hpp"

#include <cstring>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/err.h"
#include "lwip/sockets.h"
#include "lwip/sys.h"
#include <lwip/netdb.h>
#include <fcntl.h>
#include "esp_log.h"
#include "esp_timer.h"

#include "protocol.hpp"
#if CONFIG_ZYPHER_ENABLE_BLE
#include "radio_policy.hpp"
#endif
#include "wifi_credentials.hpp"
#include "modules/device_module.hpp"
#include "wifi_manager.hpp"

void NetworkProcessor::revoke_plain_session() {
    std::lock_guard<std::mutex> lock(m_session_mutex);
    if (m_state.load() == DeviceState::MASTER_CONTROL) {
        ESP_LOGW("NET_CORE", "Plain session revoked: secure session authenticated.");
    }
    m_state.store(DeviceState::WAITING_FOR_MASTER);
    m_session_token = 0U;
    std::memset(m_locked_master_id, 0, sizeof(m_locked_master_id));
    std::memset(&m_master_addr, 0, sizeof(m_master_addr));
}

void NetworkProcessor::enter_secure_control(uint64_t lease_id) {
    std::lock_guard<std::mutex> lock(m_session_mutex);
    m_secure_control.enter(lease_id);
    m_last_master_activity.store(pdTICKS_TO_MS(xTaskGetTickCount()));
    m_state.store(DeviceState::MASTER_CONTROL);
}

void NetworkProcessor::note_secure_activity() {
    m_last_master_activity.store(pdTICKS_TO_MS(xTaskGetTickCount()));
}

void NetworkProcessor::leave_secure_control(uint64_t lease_id) {
    std::lock_guard<std::mutex> lock(m_session_mutex);
    if (!m_secure_control.leave(lease_id)) {
        return; // not the current owner: keep the newer session as is
    }
    if (m_state.load() == DeviceState::MASTER_CONTROL) {
        m_state.store(DeviceState::WAITING_FOR_MASTER);
    }
}

bool NetworkProcessor::start_tasks() {
    const BaseType_t net_ok =
        xTaskCreatePinnedToCore(net_task_entry, "net_task", 8192, this, 5, nullptr, 0);
    if (net_ok != pdPASS) {
        ESP_LOGE("NET_CORE", "net_task not created");
    }
    const BaseType_t hw_ok =
        xTaskCreatePinnedToCore(hardware_task_entry, "hardware_task", 4096, this, 5, nullptr, 1);
    if (hw_ok != pdPASS) {
        ESP_LOGE("CTRL_CORE", "hardware_task not created");
    }
    const bool both = (net_ok == pdPASS) && (hw_ok == pdPASS);
    m_tasks_created.store(both);
    return both;
}

void NetworkProcessor::net_task_entry(void* pvParameters) {
    static_cast<NetworkProcessor*>(pvParameters)->run_net_processor();
}

void NetworkProcessor::hardware_task_entry(void* pvParameters) {
    static_cast<NetworkProcessor*>(pvParameters)->run_hardware_diagnostics();
}

void NetworkProcessor::run_net_processor() {
    ESP_LOGI("NET_CORE", "Initiating Zypher Network Engine...");

    // Initialize Wi-Fi driver with credentials from common/
    WifiManager::get_instance().initialize(
        wifi_credentials[0].ssid, wifi_credentials[0].pass,
        wifi_credentials[1].ssid, wifi_credentials[1].pass);

    // Open non-blocking UDP socket
    const int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (sock < 0) {
        ESP_LOGE("NET_CORE", "Critical failure: Socket creation");
        return;
    }

    int broadcast_opt = 1;
    (void)setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &broadcast_opt, sizeof(broadcast_opt));

    const int flags = fcntl(sock, F_GETFL, 0);
    (void)fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in listen_addr = {};
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    listen_addr.sin_port = htons(ZypherProtocol::BROADCAST_PORT);

    if (bind(sock, reinterpret_cast<const struct sockaddr*>(&listen_addr), sizeof(listen_addr)) < 0) {
        ESP_LOGE("NET_CORE", "Critical failure: Socket bind");
        (void)close(sock);
        return;
    }
    m_udp_ready.store(true);

    uint64_t last_discovery_sent = 0U;
    uint64_t last_telemetry_sent = 0U;
    uint8_t rx_buffer[NetConfig::RX_BUFFER_SIZE];
    bool last_reported_button_state = false;

    while (true) {
        m_net_heartbeat.fetch_add(1U, std::memory_order_relaxed);
        const uint64_t now_ms = pdTICKS_TO_MS(xTaskGetTickCount());
#if CONFIG_ZYPHER_ENABLE_BLE
        // The radio policy turned Wi-Fi off while a BLE session owns the
        // device. The UDP state machine must not read that as a link loss.
        if (WifiManager::get_instance().is_suspended()) {
            vTaskDelay(pdMS_TO_TICKS(50U));
            continue;
        }
#endif
        const bool wifi_connected = WifiManager::get_instance().is_connected();
        const DeviceState current_state = m_state.load();

        // 1. Connection Monitoring (FSM transitions)
        if (!wifi_connected) {
            if (current_state != DeviceState::SEARCHING_WIFI) {
                {
                    std::lock_guard<std::mutex> lock(m_session_mutex);
                    m_state.store(DeviceState::SEARCHING_WIFI);
                    m_session_token = 0U;
                    std::memset(m_locked_master_id, 0, sizeof(m_locked_master_id));
                    ESP_LOGW("NET_CORE", "Link lost. System reset to Search.");
                }
#if CONFIG_ZYPHER_ENABLE_BLE
                ZypherRadio::RadioPolicy::get_instance().on_session_released(
                    ZypherRadio::Channel::WIFI, false);
#endif
            }
        } else if (current_state == DeviceState::SEARCHING_WIFI) {
            m_state.store(DeviceState::WAITING_FOR_MASTER);
            ESP_LOGI("NET_CORE", "Link ready. System online.");
        } else { /* Stable state maintained */ }

        // 2. Watchdog: release an abandoned plain session after 10 s
        // of silence. A secure lease (TLS/BLE) owns the device, so a
        // long OTA upload must not be mistaken for a dead master.
        run_plain_watchdog(now_ms);

        // 3. Outbound Transmitter (Discovery/Telemetry)
        //
        // Discovery is also broadcast while a session is active. The app
        // must keep seeing the device row after a link loss: it used to
        // disappear from the list until the session watchdog expired,
        // which looked like a 30 s freeze. Advertising the row all the
        // time lets the owner re-attach at once (RESUME with the token,
        // or an authenticated CAPTURE over a silent session). Other
        // masters see the row too, but their CAPTURE is rejected.
        maybe_send_discovery(sock, now_ms, last_discovery_sent);
        maybe_send_telemetry(sock, now_ms, last_telemetry_sent, last_reported_button_state);

        // 4. Inbound Receiver (Datagram processing)
        struct sockaddr_in src_addr = {};
        socklen_t addr_len = sizeof(src_addr);
        const int len = recvfrom(sock, rx_buffer, sizeof(rx_buffer), 0,
                                 reinterpret_cast<struct sockaddr*>(&src_addr), &addr_len);

        if (len > 0) {
            const uint8_t type = rx_buffer[0];

            // --- CASE 1: CRYPTOGRAPHIC CAPTURE ---
            if (type == static_cast<uint8_t>(ZypherProtocol::PacketType::MASTER_CAPTURE)) {
                handle_capture(sock, rx_buffer, static_cast<size_t>(len),
                               src_addr, now_ms, last_telemetry_sent);
            }
            // --- CASE 2: REAL-TIME ACTUATOR CONTROL ---
            else if (type == static_cast<uint8_t>(ZypherProtocol::PacketType::MASTER_CONTROL)) {
                handle_control(rx_buffer, static_cast<size_t>(len), src_addr, now_ms);
            }
            // --- CASE 3: SESSION TERMINATION ---
            else if (type == static_cast<uint8_t>(ZypherProtocol::PacketType::MASTER_RELEASE)) {
                handle_release(sock, rx_buffer, static_cast<size_t>(len), src_addr);
            }
            // --- CASE 4: SESSION RESUME AFTER A LINK LOSS ---
            else if (type == static_cast<uint8_t>(ZypherProtocol::PacketType::MASTER_RESUME)) {
                handle_resume(sock, rx_buffer, static_cast<size_t>(len),
                              src_addr, now_ms, last_telemetry_sent);
            } else { /* Illegal packet discarded */ }
        }

        vTaskDelay(pdMS_TO_TICKS(10U));
    }
}

/** @brief Map the network FSM state to the module animation phase. */
static ZypherModules::Phase to_module_phase(DeviceState state) {
    switch (state) {
        case DeviceState::SEARCHING_WIFI:
            return ZypherModules::Phase::SEARCHING;
        case DeviceState::WAITING_FOR_MASTER:
            return ZypherModules::Phase::STANDBY;
        case DeviceState::MASTER_CONTROL:
            return ZypherModules::Phase::CONTROLLED;
    }
    return ZypherModules::Phase::SEARCHING;
}

void NetworkProcessor::run_hardware_diagnostics() {
    ESP_LOGI("CTRL_CORE", "Diagnostic engine online.");
    ZypherModules::active().begin();

    int64_t last_ms = esp_timer_get_time() / 1000;
    while (true) {
        m_hw_heartbeat.fetch_add(1U, std::memory_order_relaxed);
        const int64_t now_ms_arg = esp_timer_get_time() / 1000;
        uint32_t elapsed_ms = static_cast<uint32_t>(now_ms_arg - last_ms);
        if (elapsed_ms > 250U) {
            // A stalled loop must not produce a large catch-up jump.
            elapsed_ms = 250U;
        }
        last_ms = now_ms_arg;
        ZypherModules::active().update(to_module_phase(m_state.load()), elapsed_ms);
        // At the default 100 Hz tick pdMS_TO_TICKS(5) is 0, and
        // vTaskDelay(0) returns at once: the task then hogs CPU 1 and the
        // idle task watchdog fires every 5 s. One tick (10 ms) is fine
        // because the modules use the elapsed time, not the tick count.
        vTaskDelay(1U);
    }
}
