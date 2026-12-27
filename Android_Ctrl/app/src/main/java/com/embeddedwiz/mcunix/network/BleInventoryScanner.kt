/**
 * @file BleInventoryScanner.kt
 * @brief BLE advertisement scanner that merges nodes into the inventory.
 */

package com.embeddedwiz.mcunix.network

import android.content.Context
import com.embeddedwiz.mcunix.Esp32S3Control
import com.embeddedwiz.mcunix.SmartDeviceControl
import com.embeddedwiz.mcunix.transport.ble.BleAd
import com.embeddedwiz.mcunix.transport.ble.BleScanner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * @class BleInventoryScanner
 * @brief Wraps BleScanner and updates the shared device inventory on Main.
 */
class BleInventoryScanner(
    private val context: Context,
    private val scope: CoroutineScope,
    private val devices: MutableList<SmartDeviceControl>
) {
    private var scanner: BleScanner? = null

    /** @brief Start scanning; safe to call when already running. */
    fun start() {
        if (scanner == null) {
            scanner = BleScanner(context) { address, ad, rssi ->
                onAdvertisement(address, ad, rssi)
            }
        }
        scanner?.start()
    }

    /** @brief Stop scanning. */
    fun stop() {
        scanner?.stop()
    }

    /**
     * @brief Merges one BLE advertisement into the device inventory.
     * Runs on the Main dispatcher because the inventory is Compose state.
     */
    private fun onAdvertisement(address: String, ad: BleAd, rssi: Int) {
        scope.launch(Dispatchers.Main) {
            val now = System.currentTimeMillis()
            val dev = devices.firstOrNull { it.id == ad.serial }
            if (dev == null) {
                val created = Esp32S3Control(ad.serial, "Zypher " + ad.serial)
                created.ipAddress = ""
                created.bleAddress = address
                created.capabilities = ad.capabilities
                created.firmwareVersion = ad.firmwareVersion
                created.deviceType = ad.deviceType
                created.hasBleInterface = true
                created.bleOnline = true
                created.bleLastSeen = now
                created.lastSeen = now
                created.isOnline = true
                devices.add(created)
            } else {
                dev.lastSeen = now
                dev.isOnline = true
                (dev as? Esp32S3Control)?.apply {
                    bleAddress = address
                    hasBleInterface = true
                    bleOnline = true
                    bleLastSeen = now
                    capabilities = ad.capabilities
                    firmwareVersion = ad.firmwareVersion
                    deviceType = ad.deviceType
                }
            }
        }
    }
}
