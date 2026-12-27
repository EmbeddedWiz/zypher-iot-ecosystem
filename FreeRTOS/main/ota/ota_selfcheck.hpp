/**
 * @file ota_selfcheck.hpp
 * @brief Post-boot self-check that confirms a new OTA image.
 *
 * A new OTA image runs in ESP_OTA_IMG_PENDING_VERIFY until it calls
 * esp_ota_mark_app_valid_cancel_rollback(). The self-check task waits for
 * the configured window, then checks:
 *   - NVS write/read round trip;
 *   - both core tasks are running (net and hardware loop counters move);
 *   - the plain UDP socket is bound;
 *   - the TLS listener is ready (when TLS is built);
 *   - the BLE server is synced and advertising (when BLE is built).
 *
 * The Wi-Fi link state is logged for diagnostics only: no home network at
 * boot is not a firmware failure. On a failed check the pending image is
 * marked invalid and the chip restarts, so the bootloader returns to the
 * previous image. An image that hangs before confirmation is reset by the
 * task watchdog and rolled back by the bootloader in the same way.
 */

#pragma once

namespace ZypherOta {

/**
 * @brief Start the self-check task.
 * @return false when the task could not be created.
 */
bool start_self_check();

} // namespace ZypherOta
