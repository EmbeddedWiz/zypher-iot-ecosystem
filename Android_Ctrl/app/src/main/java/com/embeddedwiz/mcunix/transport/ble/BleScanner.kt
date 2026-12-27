/**
 * @file BleScanner.kt
 * @brief Scans for Zypher BLE advertisers and reports address + parsed ad.
 */

package com.embeddedwiz.mcunix.transport.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.util.Log

/**
 * Filters by the Zypher service UUID; only devices that also carry our
 * manufacturer data are reported. Callback runs on a binder thread.
 *
 * Scanning is restarted a few times when the Bluetooth stack reports a
 * failure (for example after a transient registration error), then left
 * stopped until the caller asks again (for example on the next resume).
 */
class BleScanner(
    context: Context,
    private val onAd: (address: String, ad: BleAd, rssi: Int) -> Unit
) {
    private val appContext = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var scanning = false
    @Volatile
    private var wantScan = false
    @Volatile
    private var retryCount = 0
    private var retryRunnable: Runnable? = null

    private val callback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            // A result means the scan is really running; allow retries again.
            retryCount = 0
            val address = result.device?.address ?: return
            val data = result.scanRecord?.getManufacturerSpecificData(BleIds.MANUFACTURER_ID)
            val ad = BleAdvertisementParser.parseManufacturerData(data) ?: return
            onAd(address, ad, result.rssi)
        }

        override fun onScanFailed(errorCode: Int) {
            mainHandler.post { handleScanFailed(errorCode) }
        }
    }

    fun start() {
        runOnMain {
            wantScan = true
            retryCount = 0
            cancelRetry()
            startInternal()
        }
    }

    fun stop() {
        runOnMain {
            wantScan = false
            retryCount = 0
            cancelRetry()
            stopInternal()
        }
    }

    @SuppressLint("MissingPermission")
    private fun startInternal() {
        if (!wantScan || scanning) return
        val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = manager?.adapter ?: return
        if (!adapter.isEnabled) return
        val scanner = adapter.bluetoothLeScanner ?: return
        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(BleIds.SERVICE))
            .build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        try {
            scanner.startScan(listOf(filter), settings, callback)
            scanning = true
        } catch (e: SecurityException) {
            Log.w(TAG, "BLE scan not permitted: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopInternal() {
        if (!scanning) return
        scanning = false
        val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = manager?.adapter ?: return
        try {
            adapter.bluetoothLeScanner?.stopScan(callback)
        } catch (e: SecurityException) {
            Log.w(TAG, "BLE scan stop not permitted: ${e.message}")
        }
    }

    private fun handleScanFailed(errorCode: Int) {
        scanning = false
        if (!wantScan) return
        if (retryCount >= MAX_RETRIES) {
            Log.w(TAG, "BLE scan failed: $errorCode, giving up after $MAX_RETRIES retries")
            return
        }
        retryCount++
        val delayMs = RETRY_BASE_DELAY_MS shl (retryCount - 1)
        Log.w(TAG, "BLE scan failed: $errorCode, retry $retryCount in $delayMs ms")
        cancelRetry()
        val retry = Runnable { retryRunnable = null; startInternal() }
        retryRunnable = retry
        mainHandler.postDelayed(retry, delayMs)
    }

    private fun cancelRetry() {
        retryRunnable?.let { mainHandler.removeCallbacks(it) }
        retryRunnable = null
    }

    private fun runOnMain(action: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            action()
        } else {
            mainHandler.post(action)
        }
    }

    private companion object {
        const val TAG = "ZypherBleScan"
        const val MAX_RETRIES = 3
        const val RETRY_BASE_DELAY_MS = 1_000L
    }
}
