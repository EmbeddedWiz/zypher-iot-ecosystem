/**
 * @file ota_selfcheck.cpp
 * @brief Post-boot self-check and OTA image confirmation.
 */

#include "ota_selfcheck.hpp"
#include "ota_selfcheck_policy.hpp"

#include <cstdint>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "network_processor.hpp"
#include "wifi_manager.hpp"

#if CONFIG_ZYPHER_ENABLE_TLS
#include "transport/tls_tcp_server.hpp"
#endif
#if CONFIG_ZYPHER_ENABLE_BLE
#include "transport/ble_server.hpp"
#endif

namespace {

using namespace ZypherOta;

constexpr const char* kTag = "OTA_CHK";
constexpr const char* kProbeNamespace = "zy_check";
constexpr const char* kProbeKey = "probe";
constexpr uint32_t kProbeMagic = 0x5A595048U; // "ZYPH"
constexpr uint32_t kPollMs = 100U;
constexpr uint32_t kStackBytes = 4096U;
constexpr UBaseType_t kTaskPriority = 3U;

#ifndef CONFIG_ZYPHER_OTA_SELFTEST_DELAY_MS
constexpr uint32_t kWindowMs = 10000U;
#else
constexpr uint32_t kWindowMs = static_cast<uint32_t>(CONFIG_ZYPHER_OTA_SELFTEST_DELAY_MS);
#endif

#if CONFIG_ZYPHER_OTA_SELFTEST_FAIL
constexpr bool kForcedFail = true;
#else
constexpr bool kForcedFail = false;
#endif

const char* image_state_name(esp_ota_img_states_t state) {
    switch (state) {
    case ESP_OTA_IMG_NEW:
        return "NEW";
    case ESP_OTA_IMG_PENDING_VERIFY:
        return "PENDING_VERIFY";
    case ESP_OTA_IMG_VALID:
        return "VALID";
    case ESP_OTA_IMG_INVALID:
        return "INVALID";
    case ESP_OTA_IMG_ABORTED:
        return "ABORTED";
    case ESP_OTA_IMG_UNDEFINED:
        return "UNDEFINED";
    default:
        return "UNKNOWN";
    }
}

/** @brief True when the running image waits for confirmation after OTA. */
bool running_image_pending() {
    const esp_partition_t* part = esp_ota_get_running_partition();
    if (part == nullptr) {
        ESP_LOGW(kTag, "running partition unknown");
        return false;
    }
    esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
    const esp_err_t err = esp_ota_get_state_partition(part, &state);
    if (err != ESP_OK) {
        ESP_LOGI(kTag, "running image %s: no OTA state (%s)", part->label,
                 esp_err_to_name(err));
        return false;
    }
    ESP_LOGI(kTag, "running image %s: state %s", part->label, image_state_name(state));
    return state == ESP_OTA_IMG_PENDING_VERIFY;
}

/** @brief Write, read back and erase one probe key in a private namespace. */
bool nvs_roundtrip() {
    nvs_handle_t handle = 0;
    esp_err_t err = nvs_open(kProbeNamespace, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        ESP_LOGE(kTag, "NVS open failed: %s", esp_err_to_name(err));
        return false;
    }
    uint32_t readback = 0U;
    err = nvs_set_u32(handle, kProbeKey, kProbeMagic);
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    if (err == ESP_OK) {
        err = nvs_get_u32(handle, kProbeKey, &readback);
    }
    (void)nvs_erase_key(handle, kProbeKey);
    (void)nvs_commit(handle);
    nvs_close(handle);
    if ((err != ESP_OK) || (readback != kProbeMagic)) {
        ESP_LOGE(kTag, "NVS probe failed: %s", esp_err_to_name(err));
        return false;
    }
    return true;
}

void log_wifi_info(bool safe_to_query) {
    if (!safe_to_query) {
        return;
    }
    // Informational only: no home Wi-Fi at boot is not a firmware failure.
    const bool connected = WifiManager::get_instance().is_connected();
    ESP_LOGI(kTag, "Wi-Fi link: %s (informational, not part of the self-check)",
             connected ? "connected" : "not connected");
}

void self_check_task(void* arg) {
    (void)arg;

    const bool wdt_added = (esp_task_wdt_add(nullptr) == ESP_OK);
    if (!wdt_added) {
        ESP_LOGW(kTag, "task watchdog not available for self-check");
    }

    const bool pending = running_image_pending();
    ESP_LOGI(kTag, "self-check window %u ms, rollback pending: %s",
             static_cast<unsigned>(kWindowMs), pending ? "yes" : "no");
    if (kForcedFail) {
        ESP_LOGW(kTag, "self-test failure requested by configuration");
    }

    NetworkProcessor& np = NetworkProcessor::get_instance();
    const uint32_t net_start = np.net_heartbeat();
    const uint32_t hw_start = np.hw_heartbeat();
    bool net_alive = false;
    bool hw_alive = false;
    const bool nvs_ok = nvs_roundtrip();
    const int64_t start_us = esp_timer_get_time();

    SelfCheckDecision decision = SelfCheckDecision::WAIT;
    SelfCheckInput input = {};

    while (true) {
        if (wdt_added) {
            (void)esp_task_wdt_reset();
        }

        const uint32_t elapsed_ms =
            static_cast<uint32_t>((esp_timer_get_time() - start_us) / 1000);

        net_alive = net_alive || (np.net_heartbeat() != net_start);
        hw_alive = hw_alive || (np.hw_heartbeat() != hw_start);

        input.nvs_ok = nvs_ok;
        input.core_tasks_ok = np.tasks_created() && net_alive && hw_alive;
        input.udp_ok = np.udp_ready();
#if CONFIG_ZYPHER_ENABLE_TLS
        input.tls_ok = TlsTcpServer::get_instance().is_listening();
#else
        input.tls_ok = true;
#endif
#if CONFIG_ZYPHER_ENABLE_BLE
        input.ble_ok = ZypherBle::BleServer::get_instance().is_ready();
#else
        input.ble_ok = true;
#endif
        input.forced_fail = kForcedFail;
        input.elapsed_ms = elapsed_ms;
        input.window_ms = kWindowMs;

        decision = ZypherOta::evaluate_self_check(input);
        if (decision != SelfCheckDecision::WAIT) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(kPollMs));
    }

    if (wdt_added) {
        (void)esp_task_wdt_delete(nullptr);
    }

    log_wifi_info(input.core_tasks_ok);

    if (decision == SelfCheckDecision::CONFIRM) {
        if (pending) {
            const esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
            if (err == ESP_OK) {
                ESP_LOGI(kTag, "OTA image confirmed, rollback cancelled");
            } else {
                ESP_LOGE(kTag, "confirm failed: %s; restarting", esp_err_to_name(err));
                esp_restart();
            }
        } else {
            ESP_LOGI(kTag, "image is not pending verification, nothing to confirm");
        }
    } else {
        ESP_LOGE(kTag,
                 "self-check failed: nvs=%s tasks=%s udp=%s tls=%s ble=%s forced=%s",
                 input.nvs_ok ? "ok" : "FAIL", input.core_tasks_ok ? "ok" : "FAIL",
                 input.udp_ok ? "ok" : "FAIL", input.tls_ok ? "ok" : "FAIL",
                 input.ble_ok ? "ok" : "FAIL", input.forced_fail ? "yes" : "no");
        if (pending) {
            ESP_LOGE(kTag, "rolling back to the previous image");
            const esp_err_t err = esp_ota_mark_app_invalid_rollback_and_reboot();
            ESP_LOGE(kTag, "rollback mark failed: %s; restarting", esp_err_to_name(err));
            esp_restart();
        }
        ESP_LOGE(kTag, "no pending OTA image to roll back; continuing in degraded mode");
    }

    vTaskDelete(nullptr);
}

} // namespace

namespace ZypherOta {

bool start_self_check() {
    if (xTaskCreate(&self_check_task, "ota_selfcheck", kStackBytes, nullptr, kTaskPriority,
                    nullptr) != pdPASS) {
        ESP_LOGE(kTag, "failed to create self-check task");
        if (running_image_pending()) {
            ESP_LOGE(kTag, "pending image cannot be confirmed, restarting for rollback");
            esp_restart();
        }
        return false;
    }
    ESP_LOGI(kTag, "self-check task started");
    return true;
}

} // namespace ZypherOta
