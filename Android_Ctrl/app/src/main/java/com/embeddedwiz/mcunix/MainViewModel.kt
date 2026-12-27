/**
 * @file MainViewModel.kt
 * @brief Screen state and coordinator for the device inventory.
 *
 * The activity keeps the window and permissions. This view model holds the
 * inventory, the selected transport, the firmware helper state and wires the
 * network classes together. It survives configuration changes and stops the
 * network work when the activity finishes.
 */

package com.embeddedwiz.mcunix

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.embeddedwiz.mcunix.network.BleInventoryScanner
import com.embeddedwiz.mcunix.network.NetworkEngine
import com.embeddedwiz.mcunix.network.OtaPolicy
import com.embeddedwiz.mcunix.network.SessionManager
import com.embeddedwiz.mcunix.ota.FirmwareImage
import com.embeddedwiz.mcunix.ota.FirmwareOtaClient
import com.embeddedwiz.mcunix.ota.PcFirmwareInfo
import com.embeddedwiz.mcunix.transport.TransportMode
import com.embeddedwiz.mcunix.transport.TransportSettings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainViewModel(application: Application) : AndroidViewModel(application) {

    /** Reactive inventory of discovered hardware nodes */
    val devices = mutableStateListOf<SmartDeviceControl>()

    /** Persisted transport preference (SharedPreferences) */
    private val transportSettings = TransportSettings(application)

    /**
     * PC firmware helper state. Kept on the view model instead of a device so
     * downloading a firmware file never depends on an active ESP session.
     */
    var pcFirmwareHost by mutableStateOf(transportSettings.pcFirmwareHost)
        private set
    var pcFirmwareList by mutableStateOf<List<PcFirmwareInfo>>(emptyList())
        private set
    var pcFirmwareStatus by mutableStateOf("")
        private set
    var pcFirmwareBusy by mutableStateOf(false)
        private set

    /** Compose-observed transport selection */
    var transportMode by mutableStateOf(transportSettings.mode)
        private set

    /** Incremented when the activity must show the Bluetooth permission dialog */
    var blePermissionRequest by mutableIntStateOf(0)
        private set

    /** BLE advertisement scanner, active while Bluetooth permissions are granted */
    private var bleScanner: BleInventoryScanner? = null

    /** Device waiting for the runtime Bluetooth permission before connecting */
    private var pendingBleConnect: Esp32S3Control? = null

    /** Secure flag for the pending BLE connect */
    private var pendingBleSecure: Boolean = false

    private val sessionManager = SessionManager(
        context = application,
        scope = viewModelScope,
        onRefreshService = { refreshControlService() },
        onPcFirmwareStatus = { status -> pcFirmwareStatus = status }
    )

    private val networkEngine = NetworkEngine(
        context = application,
        scope = viewModelScope,
        devices = devices,
        sessions = sessionManager,
        onRefreshService = { refreshControlService() }
    )

    init {
        /** Initialize the asynchronous network coordinator */
        networkEngine.start()
        syncBleScanner()
    }

    /**
     * @brief Handle the runtime Bluetooth permission result.
     *
     * Connects the device that was waiting for the permission when granted,
     * or reports the denial on its row.
     */
    fun onBlePermissionResult(results: Map<String, Boolean>) {
        val granted = results.isNotEmpty() && results.values.all { it }
        val pending = pendingBleConnect
        val pendingSecure = pendingBleSecure
        pendingBleConnect = null
        if (granted) {
            // The scanner could not start before the grant, so start it now.
            syncBleScanner()
            if (pending != null && !pending.isConnected) {
                pending.isConnecting = true
                pending.lastError = ""
                sessionManager.connectBle(pending, pendingSecure)
            }
        } else if (pending != null) {
            pending.isConnecting = false
            if (pending.activeInterface == InventoryLink.BT.id) pending.activeInterface = ""
            pending.lastError = "Bluetooth permission denied"
            refreshControlService()
        }
    }

    /** @brief Accept or release control for the tapped inventory row. */
    fun onConnectClick(row: DeviceRow) {
        val device = row.device as? Esp32S3Control ?: return
        // A TLS handshake + OTP round trip takes 2-4 s, and a plain CAPTURE
        // round trip is not instant either. Block the button and show progress
        // until the session is up (or the attempt times out).
        device.isConnecting = true
        device.lastError = ""
        when (row.link) {
            InventoryLink.BT -> {
                device.activeInterface = InventoryLink.BT.id
                device.bleLastSeen = System.currentTimeMillis()
                when {
                    device.bleAddress.isEmpty() -> {
                        device.isConnecting = false
                        device.activeInterface = ""
                        device.lastError = "no BLE address yet (still scanning)"
                        refreshControlService()
                    }
                    !hasBlePermissions() -> {
                        pendingBleConnect = device
                        pendingBleSecure = transportMode == TransportMode.BT_SECURE
                        requestBlePermissions()
                    }
                    else -> sessionManager.connectBle(
                        device,
                        transportMode == TransportMode.BT_SECURE
                    )
                }
            }
            InventoryLink.IP -> {
                device.activeInterface = InventoryLink.IP.id
                device.wifiLastSeen = System.currentTimeMillis()
                if (useTlsForIp(device, transportMode)) {
                    sessionManager.connectTls(device)
                } else {
                    networkEngine.sendCapturePacket(device)
                    networkEngine.armUdpConnectTimeout(device)
                }
            }
        }
    }

    /** @brief Release the active session of the tapped inventory row. */
    fun onDisconnectClick(row: DeviceRow) {
        val device = row.device as? Esp32S3Control ?: return
        if (device.isConnected && device.activeInterface == row.link.id) {
            if (sessionManager.hasSession(device.id)) {
                sessionManager.disconnectSecure(device)
            } else {
                networkEngine.sendReleasePacket(device)
            }
        }
    }

    /** @brief Save the transport selection and update the BLE scanner. */
    fun onTransportChange(mode: TransportMode) {
        transportMode = mode
        transportSettings.mode = mode
        syncBleScanner()
        if (mode.isBle && !hasBlePermissions()) {
            requestBlePermissions()
        }
    }

    /** @brief Save the PC firmware server address while typing. */
    fun onPcHostChange(value: String) {
        pcFirmwareHost = value
        transportSettings.pcFirmwareHost = value
    }

    /** @brief Refresh the PC image list when the settings screen opens. */
    fun onSettingsOpened() {
        if (pcFirmwareHost.isNotBlank()) {
            loadPcFirmwareList(pcFirmwareHost)
        }
    }

    /** @brief Load the list of signed images from the PC helper server. */
    fun loadPcFirmwareList(host: String) {
        val trimmed = host.trim()
        if (trimmed.isEmpty()) {
            pcFirmwareStatus = "Set PC server IP or name first"
            return
        }
        if (pcFirmwareBusy) return
        pcFirmwareBusy = true
        pcFirmwareStatus = "Loading list from $trimmed ..."
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val images = FirmwareOtaClient.listFromPc(trimmed)
                withContext(Dispatchers.Main) {
                    pcFirmwareList = images
                    pcFirmwareStatus = if (images.isEmpty()) {
                        "No signed images on the PC"
                    } else {
                        ""
                    }
                    pcFirmwareBusy = false
                }
            } catch (e: Exception) {
                Log.e(AppConfig.LOG_TAG, "PC firmware list failed: ${e.message}")
                withContext(Dispatchers.Main) {
                    pcFirmwareStatus = "List failed: ${e.message ?: e.javaClass.simpleName}"
                    pcFirmwareBusy = false
                }
            }
        }
    }

    /** @brief Download one signed image and deliver it. */
    fun fetchFromPc(info: PcFirmwareInfo) {
        val trimmed = pcFirmwareHost.trim()
        if (trimmed.isEmpty()) {
            pcFirmwareStatus = "Set PC server IP or name first"
            return
        }
        if (pcFirmwareBusy) return
        pcFirmwareBusy = true
        pcFirmwareStatus = "Downloading v${info.versionString} ..."
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val image = FirmwareOtaClient.fetchFromPc(
                    getApplication<Application>(),
                    trimmed,
                    imageId = info.id
                )
                deliverFirmware(image, saveCopy = true)
            } catch (e: Exception) {
                Log.e(AppConfig.LOG_TAG, "PC firmware fetch failed: ${e.message}")
                withContext(Dispatchers.Main) {
                    pcFirmwareStatus = "Download failed: ${e.message ?: e.javaClass.simpleName}"
                    pcFirmwareBusy = false
                }
            }
        }
    }

    /**
     * @brief Read and verify firmware files picked from phone storage.
     *
     * The picker returns the .bin and its .ota.json sidecar. Parsing happens
     * off the main thread; the session reader performs the actual upload so
     * two coroutines never share the TLS stream.
     */
    fun onFirmwareFilesPicked(uris: List<Uri>) {
        if (uris.isEmpty()) return
        pcFirmwareBusy = true
        pcFirmwareStatus = "Reading phone files ..."
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val image = FirmwareOtaClient.loadFromDocuments(getApplication<Application>(), uris)
                deliverFirmware(image, saveCopy = false)
            } catch (e: Exception) {
                Log.e(AppConfig.LOG_TAG, "OTA selection rejected: ${e.message}")
                withContext(Dispatchers.Main) {
                    val reason = e.message ?: e.javaClass.simpleName
                    pcFirmwareStatus = "File rejected: $reason"
                    pcFirmwareBusy = false
                }
            }
        }
    }

    /**
     * @brief Save a verified image and, when a device is available, upload it.
     *
     * Called on Dispatchers.IO. A missing device is not an error: the image
     * simply stays in Downloads/Zypher until a device is visible again.
     */
    private suspend fun deliverFirmware(image: FirmwareImage, saveCopy: Boolean) {
        var savedPath: String? = null
        if (saveCopy) {
            savedPath = FirmwareOtaClient.saveToDownloads(getApplication<Application>(), image)
            if (savedPath != null) {
                Log.i(AppConfig.LOG_TAG, "firmware copy saved: $savedPath")
            } else {
                Log.w(AppConfig.LOG_TAG, "firmware copy not saved")
            }
        }
        val target = withContext(Dispatchers.Main) { OtaPolicy.pickTarget(devices) }
        withContext(Dispatchers.Main) {
            if (target == null) {
                pcFirmwareStatus = if (savedPath != null) {
                    "Saved v${image.versionString} to $savedPath"
                } else {
                    "Saved v${image.versionString}. No ESP32 on Wi-Fi to install now."
                }
            } else {
                sessionManager.installFirmware(target, image)
                pcFirmwareStatus = "Saved v${image.versionString}; updating ${target.name} ..."
            }
            pcFirmwareBusy = false
        }
    }

    /**
     * @brief Keep the process alive while at least one node is connected.
     *
     * Android evicts cached processes and lets Wi-Fi power-save after the UI
     * leaves the foreground, which silently kills the network engine and makes
     * the ESP watchdog drop the session. A connected-device foreground service
     * plus its wake/wifi locks prevents that. Idempotent: safe to call after
     * every state transition.
     */
    private fun refreshControlService() {
        val connected = devices.filter { it.isConnected }
        if (connected.isNotEmpty()) {
            // The high-performance Wi-Fi lock matters only for IP sessions.
            val wifiSession = connected.any {
                (it as? Esp32S3Control)?.activeInterface == InventoryLink.IP.id
            }
            ControlService.start(
                getApplication<Application>(),
                "Connected: " + connected.joinToString { it.name },
                wifiSession
            )
        } else {
            ControlService.stop(getApplication<Application>())
        }
    }

    /** @brief Runtime permissions needed to scan and connect over BLE. */
    fun requiredBlePermissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

    /** @brief True when all BLE runtime permissions are already granted. */
    fun hasBlePermissions(): Boolean {
        val app = getApplication<Application>()
        return requiredBlePermissions().all {
            app.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }
    }

    private fun requestBlePermissions() {
        blePermissionRequest++
    }

    /**
     * @brief Starts or stops the BLE scanner.
     *
     * The scanner runs whenever Bluetooth permissions are granted, not only
     * in BT modes: the inventory shows an IP row and a BT row for the same
     * node, so the BT interface must be visible while an IP mode is active.
     */
    private fun syncBleScanner() {
        if (!hasBlePermissions()) {
            bleScanner?.stop()
            return
        }
        if (bleScanner == null) {
            bleScanner = BleInventoryScanner(getApplication<Application>(), viewModelScope, devices)
        }
        bleScanner?.start()
    }

    /** @brief Restart the BLE scan when the user turns Bluetooth on and returns. */
    fun onUiResume() {
        if (hasBlePermissions()) {
            bleScanner?.stop()
            syncBleScanner()
        }
    }

    /** @brief Stop scanning while the activity is not visible to save battery. */
    fun onUiStop() {
        bleScanner?.stop()
    }

    override fun onCleared() {
        super.onCleared()
        bleScanner?.stop()
        bleScanner = null
        networkEngine.stop()
        sessionManager.closeAll()
    }
}
