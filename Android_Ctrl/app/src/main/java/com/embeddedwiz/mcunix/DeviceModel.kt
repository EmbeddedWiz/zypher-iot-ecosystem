/**
 * @file DeviceModel.kt
 * @brief Domain models for the Zypher IoT Ecosystem.
 *
 * Implements a reactive data model for remote hardware devices.
 * Uses Jetpack Compose state management to ensure seamless UI-hardware synchronization.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.ota.PcFirmwareInfo
import com.embeddedwiz.mcunix.ui.device.DevicePanel
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Settings
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.vector.ImageVector

/**
 * @enum InventoryLink
 * @brief One transport row of the inventory.
 *
 * IP is the transport over the Wi-Fi adapter (UDP or TLS protocol); BT is
 * the transport over the BLE adapter. Labels follow that separation so the
 * table does not call Wi-Fi a transport.
 */
enum class InventoryLink(val id: String, val transportLabel: String, val adapterLabel: String) {
    IP("IP", "IP", "Wi-Fi"),
    BT("BT", "BT", "BLE")
}

/** @brief One table row: a device seen over one transport. */
data class DeviceRow(
    val key: String,
    val device: SmartDeviceControl,
    val link: InventoryLink
)

/** @brief Stable row key: same serial over IP and BT are two different rows. */
fun deviceRowKey(serial: String, link: InventoryLink): String = "$serial|${link.id}"

/**
 * @class SmartDeviceControl
 * @brief Abstract base class for all controllable hardware units.
 *
 * Encapsulates common network properties and lifecycle states.
 * Reactive properties (mutableStateOf) ensure the UI updates automatically upon telemetry arrival.
 */
abstract class SmartDeviceControl(
    val id: String,           /**< Unique Hardware Serial Number / UID */
    val initialName: String,  /**< Factory-assigned display name */
    val deviceClass: String   /**< Hardware capability identifier (e.g., "ESP32S3") */
) {
    /** Networking Identifiers */
    var ipAddress by mutableStateOf("")
    var macAddress by mutableStateOf("")
    
    /** Lifecycle Management */
    var lastSeen by mutableLongStateOf(0L)  /**< Timestamp of the last received datagram (ms) */
    var isOnline by mutableStateOf(false)   /**< Availability status in the local network */
    var isConnected by mutableStateOf(false) /**< Active cryptographic session status */
    var isConnecting by mutableStateOf(false) /**< Handshake in flight (button shows "Connecting ...") */
    
    var name by mutableStateOf(initialName)

    /** visual representation */
    abstract val icon: ImageVector

    /** 
     * @brief Renders the specialized control dashboard for the specific hardware class.
     * Implemented by concrete subclasses to provide hardware-specific UX.
     */
    @Composable
    abstract fun ControlPanel()
}

/**
 * @class Esp32S3Control
 * @brief Specialized implementation for ESP32-S3 based LED controllers.
 *
 * Manages the specific feature set of the Zypher S3 firmware:
 * 1. Challenge-Response security tokens.
 * 2. Real-time telemetry (CPU Temp, Uptime, GPIO events).
 * 3. 24-bit RGB channel mapping.
 */
class Esp32S3Control(id: String, name: String) : SmartDeviceControl(id, name, "ESP32S3-WROOM-1.0") {
    override val icon = Icons.Default.Settings 

    /** Security & Handshake state */
    var challengeNonce by mutableLongStateOf(0L) /**< Random nonce received via Discovery */
    var sessionToken by mutableLongStateOf(0L)   /**< Computed cryptographic token for current session */
    var sessionNonce by mutableLongStateOf(0L)   /**< Fresh nonce from SECURE_HELLO */
    /**
     * Token of the last established session. It is kept across a link loss
     * and proves continuity in a RESUME packet.
     */
    var resumeToken by mutableLongStateOf(0L)

    /** Discovery v2 capabilities */
    var protocolVersion by mutableIntStateOf(1)
    var capabilities by mutableIntStateOf(0)
    var securePort by mutableIntStateOf(ZypherProtocol.SECURE_PORT)
    var firmwareVersion by mutableIntStateOf(0)
    var certFingerprint by mutableStateOf<ByteArray?>(null)

    /** Discovery v3: device type and the service class string from the module */
    var deviceType by mutableIntStateOf(ZypherProtocol.DeviceType.UNKNOWN)
    var serviceClass by mutableStateOf("")

    /** Relay state (RELAY devices only; other types ignore it) */
    var relayOn by mutableStateOf(false)

    /**
     * True once the device reported its retained actuator state for this
     * session. CONTROL TX stays paused until then, so the app cannot
     * overwrite the device with its local defaults on reconnect.
     */
    var stateSynced by mutableStateOf(false)

    /** Session start time; a short fallback for legacy firmware without state. */
    var sessionStartedAt by mutableLongStateOf(0L)

    /**
     * @brief Adopt the actuator state reported by the device.
     * Applied once per session, before CONTROL frames start flowing.
     */
    fun applyReportedState(status: Int, r: Int, g: Int, b: Int) {
        if (stateSynced) return
        relayOn = status != 0
        this.r = r / 255f
        this.g = g / 255f
        this.b = b / 255f
        stateSynced = true
    }

    /** @brief Human-readable type name for the registry and the panel title. */
    val deviceTypeLabel: String
        get() = when (deviceType) {
            ZypherProtocol.DeviceType.LED_CONTROLLER -> "LED"
            ZypherProtocol.DeviceType.RELAY -> "RELAY"
            ZypherProtocol.DeviceType.MOTOR -> "MOTOR"
            ZypherProtocol.DeviceType.MICROPHONE -> "MIC"
            else -> "UNKNOWN"
        }

    /** Secure transport status (shown in the UI) */
    var isSecure by mutableStateOf(false)
    var negotiatedProtocol by mutableStateOf("")
    var cipherSuite by mutableStateOf("")
    var certPinOk by mutableStateOf(false)
    var lastError by mutableStateOf("")

    /** BLE inventory fields (from the scan response advertisement) */
    var bleAddress by mutableStateOf("")
    /** BLE hardware MAC of the ESP (from the BLE discovery frame) */
    var bleMac by mutableStateOf("")
    /** Active link kind: "UDP", "TLS" or "BT"; empty when not connected. */
    var linkKind by mutableStateOf("")

    /**
     * Interface inventory. Wi-Fi and BLE are adapters, IP and BT are
     * transports, so one physical node can appear in the table twice with
     * the same serial: one row per interface, each with its own address,
     * hardware MAC, online state and measured latency.
     */
    var hasWifiInterface by mutableStateOf(false)
    var wifiOnline by mutableStateOf(false)
    var wifiLastSeen by mutableLongStateOf(0L)
    var wifiMac by mutableStateOf("")
    var hasBleInterface by mutableStateOf(false)
    var bleOnline by mutableStateOf(false)
    var bleLastSeen by mutableLongStateOf(0L)
    /** Interface of the current connection attempt/session: "IP" or "BT". */
    var activeInterface by mutableStateOf("")

    /** Last measured round-trip time per transport, in ms; -1 = not measured. */
    var ipLatencyMs by mutableLongStateOf(-1L)
    var btLatencyMs by mutableLongStateOf(-1L)

    /** Secure OTA progress / result shown under the upload button */
    var otaState by mutableStateOf("")

    /** Signed images offered by the PC helper; empty until the list is loaded */
    var pcFirmwareList by mutableStateOf<List<PcFirmwareInfo>>(emptyList())

    val supportsTls: Boolean
        get() = (capabilities and ZypherProtocol.Capability.TLS_TCP) != 0
    val supportsOtp: Boolean
        get() = (capabilities and ZypherProtocol.Capability.OTP) != 0
    val supportsOta: Boolean
        get() = (capabilities and ZypherProtocol.Capability.OTA) != 0
    val supportsBle: Boolean
        get() = (capabilities and ZypherProtocol.Capability.BLE_GATT) != 0

    val firmwareVersionString: String
        get() = "%d.%d.%03d".format(
            (firmwareVersion shr 16) and 0xFF,
            (firmwareVersion shr 8) and 0xFF,
            firmwareVersion and 0xFF
        )

    /** Hardware Telemetry (Inbound) */
    var coreTemp by mutableStateOf("0.0 °C")
    var bootButtonPressed by mutableStateOf(false)
    var uptime by mutableLongStateOf(0L)

    /** Hardware Commands (Outbound) */
    var r by mutableFloatStateOf(0.0f)
    var g by mutableFloatStateOf(0.0f)
    var b by mutableFloatStateOf(0.0f)

    /**
     * @brief AUSTERE DESIGN PHILOSOPHY:
     * The Control Panel follows an "Industrial Dashboard" aesthetic -
     * high information density, high contrast, and minimal decorative elements.
     */
    @Composable
    override fun ControlPanel() {
        DevicePanel(this)
    }
}
