/**
 * @file OtaPolicy.kt
 * @brief Selection rules for picking a device to update over Wi-Fi.
 */

package com.embeddedwiz.mcunix.network

import com.embeddedwiz.mcunix.Esp32S3Control
import com.embeddedwiz.mcunix.SmartDeviceControl

object OtaPolicy {
    /** @brief Devices that can receive OTA right now (Wi-Fi is required). */
    fun candidates(devices: List<SmartDeviceControl>): List<Esp32S3Control> =
        devices.filterIsInstance<Esp32S3Control>().filter {
            it.supportsOta && it.wifiOnline && it.ipAddress.isNotEmpty() && it.linkKind != "BT"
        }

    /** @brief True while an image is queued or uploading to this device. */
    fun isBusy(device: Esp32S3Control): Boolean =
        device.otaState.startsWith("uploading") || device.otaState.startsWith("queued")

    /**
     * @brief Pick the device to update without asking the user twice.
     *
     * Prefer an already authenticated TLS device; otherwise use the single
     * visible ESP32. With several plain devices the choice is left to the
     * user, so a tap on a firmware image only saves the file.
     */
    fun pickTarget(devices: List<SmartDeviceControl>): Esp32S3Control? {
        val idle = candidates(devices).filter { !isBusy(it) }
        return idle.firstOrNull { it.isConnected && it.isSecure && it.linkKind != "BT" }
            ?: idle.singleOrNull()
    }
}
