/**
 * Application entry point for the Zypher ESP32-S3 board.
 * Starts NVS, the runtime policy, Wi-Fi, the network task and the optional
 * TLS and BLE transports.
 */

#include "esp_log.h"
#include "esp_netif.h"
#include "nvs_flash.h"

#include "device_identity.hpp"
#include "gpio_manager.hpp"
#include "temp_sensor_manager.hpp"
#include "network_processor.hpp"
#include "ota/ota_selfcheck.hpp"
#include "policy_store.hpp"

#if CONFIG_ZYPHER_ENABLE_TLS
#include "security/credential_store.hpp"
#include "transport/tls_tcp_server.hpp"
#endif
#if CONFIG_ZYPHER_ENABLE_BLE
#include "radio_policy.hpp"
#include "transport/ble_server.hpp"
#endif

/**
 * @brief System main entry point.
 * Runs on Core 0 after bootloader initialization.
 */
extern "C" void app_main() {
    ESP_LOGI("SYSTEM", "--- Booting Zypher ESP32-S3 Instance ---");

    // Reading the stamp here keeps it in the linked image: signing tools use
    // it to learn the true version of the binary (see device_identity.cpp).
    ESP_LOGI("SYSTEM", "Firmware v%u.%u.%u",
             static_cast<unsigned>(DeviceIdentity::kFirmwareVersion >> 16),
             static_cast<unsigned>((DeviceIdentity::kFirmwareVersion >> 8) & 0xFFU),
             static_cast<unsigned>(DeviceIdentity::kBuildStamp.version & 0xFFU));

    /**
     * @section NVS
     * Initialize Non-Volatile Storage (NVS) required for Wi-Fi stack
     * and potential configuration storage.
     */
    esp_err_t ret = nvs_flash_init();
    if ((ret == ESP_ERR_NVS_NO_FREE_PAGES) || (ret == ESP_ERR_NVS_NEW_VERSION_FOUND)) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    /**
     * @section POLICY
     * Runtime transport policy: Kconfig defaults overridden by NVS.
     */
    PolicyStore::get_instance().initialize();

    /**
     * @section NETSTACK
     * lwIP must exist before any socket is created: the TLS listener runs on
     * its own task and calls socket() immediately, while the Wi-Fi manager
     * (which also calls this) starts later from the net task. esp_netif_init()
     * is idempotent, so the second call is harmless.
     */
    ESP_ERROR_CHECK(esp_netif_init());

    /**
     * @section DRIVERS
     * Initialize hardware abstraction layers.
     */
    GpioManager::get_instance().initialize();
    TempSensorManager::get_instance().initialize();

#if CONFIG_ZYPHER_ENABLE_TLS
    /**
     * @section SECURE TRANSPORT
     * A missing/broken certificate is non-fatal: plain UDP keeps running.
     */
    if (CredentialStore::get_instance().initialize()) {
        if (!TlsTcpServer::get_instance().start(CONFIG_ZYPHER_SECURE_PORT)) {
            ESP_LOGE("SYSTEM", "TLS listener failed to start");
        }
    } else {
        ESP_LOGE("SYSTEM", "TLS disabled: credentials unavailable");
    }
#endif

#if CONFIG_ZYPHER_ENABLE_BLE
    /**
     * @section BLE TRANSPORT
     * Advertising starts on its own task; a failure keeps Wi-Fi running.
     */
    if (!ZypherBle::BleServer::get_instance().start()) {
        ESP_LOGE("SYSTEM", "BLE server failed to start");
    }
    /**
     * @section RADIO POLICY
     * Resting state: both radios are on, either transport can be used.
     */
    ZypherRadio::RadioPolicy::get_instance().initialize();
#endif

    /**
     * @section TASKS
     * Launch the network processor state machine.
     * This call returns immediately while tasks run in background.
     */
    if (!NetworkProcessor::get_instance().start_tasks()) {
        ESP_LOGE("SYSTEM", "core tasks not created, device is degraded");
    }

    ESP_LOGI("SYSTEM", "Initialization completed. System stable.");

    /**
     * @section OTA SELF-CHECK
     * A new OTA image stays unconfirmed until the self-check passes. On
     * failure (or a hang before confirmation) the chip restarts and the
     * bootloader returns to the previous image.
     */
    if (!ZypherOta::start_self_check()) {
        ESP_LOGE("SYSTEM", "OTA self-check task not started");
    }
}
