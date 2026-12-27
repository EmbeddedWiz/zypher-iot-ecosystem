/**
 * @file NetworkEngine.kt
 * @brief Plain UDP network engine: discovery, control and node supervision.
 *
 * Runs three coroutine pipelines on one shared DatagramSocket. Secure
 * sessions (TLS and BLE) are owned by SessionManager; this class only
 * forwards CONTROL frames to them and reads their state for supervision.
 */

package com.embeddedwiz.mcunix.network

import android.content.Context
import android.net.wifi.WifiManager
import android.util.Log
import com.embeddedwiz.mcunix.AppConfig
import com.embeddedwiz.mcunix.Esp32S3Control
import com.embeddedwiz.mcunix.InventoryLink
import com.embeddedwiz.mcunix.SmartDeviceControl
import com.embeddedwiz.mcunix.ZypherProtocol
import com.embeddedwiz.mcunix.security.OtpSigner
import com.embeddedwiz.mcunix.transport.ble.BleGattSession
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

class NetworkEngine(
    private val context: Context,
    private val scope: CoroutineScope,
    private val devices: MutableList<SmartDeviceControl>,
    private val sessions: SessionManager,
    private val onRefreshService: () -> Unit
) {
    /** Keeps the radio sensitive to incoming UDP broadcast datagrams */
    private var multicastLock: WifiManager.MulticastLock? = null

    /** Persistent UDP socket shared across all coroutine pipelines */
    private var mainSocket: DatagramSocket? = null

    companion object {
        /**
         * @brief Process-wide reference to the discovery socket.
         *
         * A recreated instance can start its network engine before the
         * previous one has released the port. The static reference lets
         * the new instance close the stale socket first.
         */
        @Volatile
        private var discoverySocket: DatagramSocket? = null
    }

    /** Send time (nanoTime) of the last UDP CAPTURE/RESUME per serial, for link latency */
    private val udpRequestStartNs = ConcurrentHashMap<String, Long>()

    /** Last time the BT latency column was refreshed per serial (throttle, ms) */
    private val btLatencyUpdatedAt = ConcurrentHashMap<String, Long>()

    /**
     * @brief Acquire the multicast lock and start the network pipelines.
     */
    fun start() {
        if (multicastLock == null) {
            val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE)
                as WifiManager
            multicastLock = wifi.createMulticastLock("zypher_udp_lock").apply {
                setReferenceCounted(true)
                acquire()
            }
        }
        scope.launch(Dispatchers.IO) {
            // A recreated instance can race with the previous one: its
            // coroutines may bind after the old instance stopped. Close any
            // previous socket first and enable address reuse, so a stale
            // binding never blocks discovery.
            discoverySocket?.close()
            val socket = try {
                DatagramSocket(null).apply {
                    reuseAddress = true
                    broadcast = true
                    soTimeout = 1000
                    bind(InetSocketAddress(ZypherProtocol.BROADCAST_PORT))
                }
            } catch (e: Exception) {
                Log.e(
                    AppConfig.LOG_TAG,
                    "Discovery socket bind failed on port ${ZypherProtocol.BROADCAST_PORT}: " +
                        "${e.javaClass.simpleName}: ${e.message}"
                )
                return@launch
            }
            discoverySocket = socket
            mainSocket = socket

            try {
                // coroutineScope keeps the parent alive while the pipelines
                // run, so the socket is closed exactly once when they end.
                coroutineScope { runNetworkPipelines(socket) }
            } finally {
                socket.close()
                if (mainSocket === socket) mainSocket = null
                if (discoverySocket === socket) discoverySocket = null
            }
        }
    }

    /**
     * @brief Close the UDP socket and release the multicast lock.
     */
    fun stop() {
        val socket = mainSocket
        socket?.close()
        // Clear the static pointer only if it still refers to this engine,
        // so a newer instance keeps its own socket.
        if (socket != null && discoverySocket === socket) {
            discoverySocket = null
        }
        mainSocket = null
        multicastLock?.let {
            if (it.isHeld) it.release()
        }
        multicastLock = null
    }

    /**
     * @brief CONCURRENCY ARCHITECTURE:
     * To maintain sub-10ms UI responsiveness, the networking engine is divided
     * into three non-blocking pipelines using Kotlin Coroutines.
     */
    private suspend fun CoroutineScope.runNetworkPipelines(socket: DatagramSocket) {
        run {
            val rxBuffer = ByteArray(512)

            /**
             * PIPELINE 1: INBOUND RX
             * Continuously monitors the socket for Discovery and Telemetry frames.
             * Implements strict buffer isolation for thread safety.
             */
            launch {
                while (isActive) {
                    try {
                        val packet = DatagramPacket(rxBuffer, rxBuffer.size)
                        socket.receive(packet)

                        // Buffer copying ensures state consistency during parsing
                        val payload = packet.data.copyOfRange(0, packet.length)
                        if (payload.isEmpty()) continue

                        val type = payload[0]
                        val ip = packet.address.hostAddress ?: continue

                        when (type) {
                            ZypherProtocol.PacketType.DISCOVERY.id -> {
                                val info = PacketCodec.parseDiscovery(payload) ?: continue

                                withContext(Dispatchers.Main) {
                                    val dev = devices.find { it.id == info.serial }
                                        ?: Esp32S3Control(info.serial, info.name).also {
                                            devices.add(it)
                                        }

                                    val now = System.currentTimeMillis()
                                    val previousIp = dev.ipAddress
                                    dev.ipAddress = ip
                                    dev.isOnline = true
                                    dev.lastSeen = now
                                    (dev as? Esp32S3Control)?.apply {
                                        if (previousIp.isNotEmpty() && previousIp != ip) {
                                            ipLatencyMs = -1L
                                        }
                                        hasWifiInterface = true
                                        wifiOnline = true
                                        wifiLastSeen = now
                                        wifiMac = info.mac
                                        protocolVersion = info.protocolVersion
                                        capabilities = info.capabilities
                                        securePort = info.securePort
                                        firmwareVersion = info.firmwareVersion
                                        certFingerprint = info.fingerprint
                                        serviceClass = info.serviceClass
                                        deviceType = info.deviceType
                                        // Security: Only update challenge when session is idle
                                        if (!dev.isConnected) {
                                            challengeNonce = info.nonce
                                        }
                                    }
                                }
                            }

                            ZypherProtocol.PacketType.TELEMETRY.id -> {
                                val info = PacketCodec.parseTelemetry(payload)
                                withContext(Dispatchers.Main) {
                                    val dev = devices.find { it.ipAddress == ip }
                                    if (dev is Esp32S3Control) {
                                        val now = System.currentTimeMillis()
                                        dev.lastSeen = now
                                        dev.isOnline = true
                                        dev.hasWifiInterface = true
                                        dev.wifiOnline = true
                                        dev.wifiLastSeen = now

                                        if (info != null) {
                                            dev.uptime = info.uptime
                                            dev.coreTemp = String.format(
                                                Locale.US, "%.1f °C", info.temperature
                                            )
                                            dev.bootButtonPressed = info.buttonPressed

                                            if (info.status != null) {
                                                dev.applyReportedState(
                                                    info.status, info.red, info.green, info.blue
                                                )
                                            } else {
                                                dev.stateSynced = true
                                            }
                                        }
                                    }
                                }
                            }

                            ZypherProtocol.PacketType.CAPTURE_ACK.id -> {
                                withContext(Dispatchers.Main) {
                                    val now = System.currentTimeMillis()
                                    val dev = devices.find { it.ipAddress == ip }
                                    dev?.isConnecting = false
                                    dev?.isConnected = true
                                    (dev as? Esp32S3Control)?.apply {
                                        // Plain CAPTURE_ACK carries no token: the
                                        // session token is the computed response
                                        // already stored in sessionToken.
                                        resumeToken = sessionToken
                                        stateSynced = false
                                        sessionStartedAt = now
                                        linkKind = "UDP"
                                        activeInterface = InventoryLink.IP.id
                                        hasWifiInterface = true
                                        wifiOnline = true
                                        wifiLastSeen = now
                                        // Round trip of the CAPTURE/RESUME that this
                                        // ACK answers: a real link latency, measured
                                        // on traffic that was already on the wire.
                                        val startNs = udpRequestStartNs.remove(this.id)
                                        if (startNs != null) {
                                            ipLatencyMs = ((System.nanoTime() - startNs) /
                                                1_000_000L).coerceAtLeast(0L)
                                        }
                                    }
                                    onRefreshService()
                                }
                            }

                            ZypherProtocol.PacketType.RELEASE_ACK.id -> {
                                withContext(Dispatchers.Main) {
                                    val dev = devices.find { it.ipAddress == ip }
                                    dev?.isConnecting = false
                                    if (dev is Esp32S3Control) {
                                        dev.isConnected = false
                                        // The release is final: no resume.
                                        dev.sessionToken = 0L
                                        dev.resumeToken = 0L
                                        dev.linkKind = ""
                                        if (dev.activeInterface == InventoryLink.IP.id) {
                                            dev.activeInterface = ""
                                        }
                                    }
                                    onRefreshService()
                                }
                            }
                        }
                    } catch (e: Exception) {
                        if (e !is java.net.SocketTimeoutException) {
                            Log.e(AppConfig.LOG_TAG, "RX Pipeline error")
                        }
                    }
                }
            }

            /**
             * PIPELINE 2: OUTBOUND TX
             * Periodically pushes control payloads to captured nodes.
             * Throttled to 80ms to balance responsiveness and hardware stack load.
             */
            launch {
                while (isActive) {
                    val targets = withContext(Dispatchers.Main) {
                        devices.filter { it.isConnected && it is Esp32S3Control }
                            .map { it as Esp32S3Control }
                    }

                    targets.forEach { dev ->
                        // Firmware upload owns the link: interleaving CONTROL
                        // frames would only add traffic while flash is busy.
                        if (sessions.isOtaInFlight(dev.id)) return@forEach
                        // Wait for the device's retained state before the first
                        // CONTROL frame; legacy firmware without the state tail
                        // falls through after a short grace period.
                        if (!dev.stateSynced &&
                            System.currentTimeMillis() - dev.sessionStartedAt < 3000L) {
                            return@forEach
                        }
                        dev.stateSynced = true
                        try {
                            // RELAY devices use the status bit as the relay
                            // state; other types keep it "active".
                            val statusBit = if (dev.deviceType == ZypherProtocol.DeviceType.RELAY) {
                                if (dev.relayOn) 1 else 0
                            } else {
                                1
                            }
                            val payload = PacketCodec.controlPayload(
                                masterId = OtpSigner.MASTER_ID,
                                sessionToken = dev.sessionToken,
                                statusBit = statusBit,
                                red = (dev.r * 255).toInt(),
                                green = (dev.g * 255).toInt(),
                                blue = (dev.b * 255).toInt()
                            )

                            val secure = sessions.secureSession(dev.id)
                            when {
                                secure != null && !secure.isClosed() -> {
                                    secure.sendFrame(ZypherProtocol.PacketType.CONTROL.id, payload)
                                    // The BLE writer waits for the ATT Write Response,
                                    // so this CONTROL already timed a link round trip.
                                    val ble = secure as? BleGattSession
                                    if (ble != null) {
                                        val rtt = ble.lastRttMs
                                        val nowMs = System.currentTimeMillis()
                                        val last = btLatencyUpdatedAt[dev.id] ?: 0L
                                        if (rtt >= 0L && nowMs - last >= 500L) {
                                            btLatencyUpdatedAt[dev.id] = nowMs
                                            withContext(Dispatchers.Main) {
                                                dev.btLatencyMs = rtt
                                            }
                                        }
                                    }
                                }
                                dev.activeInterface == InventoryLink.IP.id &&
                                    dev.ipAddress.isNotEmpty() -> {
                                    val p = DatagramPacket(
                                        payload, payload.size,
                                        InetSocketAddress(
                                            dev.ipAddress, ZypherProtocol.BROADCAST_PORT
                                        )
                                    )
                                    socket.send(p)
                                }
                                else -> { /* session dropping */ }
                            }
                        } catch (e: Exception) {
                            Log.e(AppConfig.LOG_TAG, "TX Pipeline error")
                        }
                    }
                    delay(AppConfig.CONTROL_TICK_MS)
                }
            }

            /**
             * PIPELINE 3: NODE SUPERVISION
             * Periodically audits the node inventory to prune offline or unresponsive devices.
             */
            launch {
                while (isActive) {
                    delay(2000L)
                    val now = System.currentTimeMillis()
                    withContext(Dispatchers.Main) {
                        val iterator = devices.iterator()
                        while (iterator.hasNext()) {
                            val d = iterator.next()

                            // An OTA upload can run for tens of seconds without
                            // telemetry updates; it must not be treated as a
                            // silent node. The reader loop owns the session.
                            if (sessions.isOtaInFlight(d.id)) continue

                            val esp = d as? Esp32S3Control
                            if (esp == null) {
                                // Plain base device without interface fields.
                                val delta = now - d.lastSeen
                                if (delta > AppConfig.REMOVE_TIMEOUT_MS) {
                                    sessions.closeForDevice(d.id)
                                    iterator.remove()
                                } else if (delta > AppConfig.OFFLINE_TIMEOUT_MS) {
                                    d.isOnline = false
                                    d.isConnecting = false
                                }
                                continue
                            }

                            // Each transport ages independently: a BLE session
                            // pauses Wi-Fi (radio policy), so the IP row goes
                            // away while the BT row stays alive, and vice versa.
                            if (esp.hasWifiInterface) {
                                val delta = now - esp.wifiLastSeen
                                if (delta > AppConfig.OFFLINE_TIMEOUT_MS) {
                                    esp.wifiOnline = false
                                    esp.ipLatencyMs = -1L
                                    if (esp.isConnected &&
                                        esp.activeInterface == InventoryLink.IP.id
                                    ) {
                                        // Link loss, not a release: keep the
                                        // token so the next connect can RESUME.
                                        esp.isConnected = false
                                        esp.isConnecting = false
                                        esp.isSecure = false
                                        esp.linkKind = ""
                                        esp.activeInterface = ""
                                        sessions.closeForDevice(d.id)
                                    }
                                }
                                if (delta > AppConfig.REMOVE_TIMEOUT_MS) {
                                    esp.hasWifiInterface = false
                                    esp.wifiOnline = false
                                    esp.ipAddress = ""
                                    esp.wifiMac = ""
                                    esp.ipLatencyMs = -1L
                                }
                            }
                            if (esp.hasBleInterface) {
                                val delta = now - esp.bleLastSeen
                                if (delta > AppConfig.OFFLINE_TIMEOUT_MS) {
                                    esp.bleOnline = false
                                    esp.btLatencyMs = -1L
                                    if (esp.isConnected &&
                                        esp.activeInterface == InventoryLink.BT.id
                                    ) {
                                        esp.isConnected = false
                                        esp.isConnecting = false
                                        esp.isSecure = false
                                        esp.linkKind = ""
                                        esp.activeInterface = ""
                                        sessions.closeForDevice(d.id)
                                    }
                                }
                                if (delta > AppConfig.REMOVE_TIMEOUT_MS) {
                                    esp.hasBleInterface = false
                                    esp.bleOnline = false
                                    esp.bleMac = ""
                                    esp.btLatencyMs = -1L
                                }
                            }
                            esp.isOnline = esp.wifiOnline || esp.bleOnline

                            if (!esp.hasWifiInterface && !esp.hasBleInterface) {
                                if (esp.isConnecting) {
                                    esp.isConnecting = false
                                    esp.activeInterface = ""
                                }
                                if (esp.isConnected) {
                                    esp.isConnected = false
                                    esp.isSecure = false
                                    esp.linkKind = ""
                                    esp.activeInterface = ""
                                    sessions.closeForDevice(d.id)
                                }
                                iterator.remove()
                            }
                        }
                        onRefreshService()
                    }
                }
            }
        }
    }

    /**
     * @brief Drop the "Connecting ..." state if a plain CAPTURE gets no answer.
     *
     * UDP has no handshake timeout of its own: a lost CAPTURE or a stale IP
     * would otherwise leave the button blocked forever. TLS resolves through
     * its own connect() exceptions.
     */
    fun armUdpConnectTimeout(device: SmartDeviceControl) {
        scope.launch {
            delay(5_000L)
            if (device.isConnecting && !device.isConnected) {
                device.isConnecting = false
                (device as? Esp32S3Control)?.let {
                    it.lastError = "no CAPTURE_ACK (check Wi-Fi/IP)"
                    if (it.activeInterface == InventoryLink.IP.id) it.activeInterface = ""
                }
                Log.w(AppConfig.LOG_TAG, "UDP connect timeout for ${device.id}")
            }
        }
    }

    /** @brief Send RESUME (when a token exists) or CAPTURE over plain UDP. */
    fun sendCapturePacket(device: Esp32S3Control) {
        scope.launch(Dispatchers.IO) {
            try {
                val socket = mainSocket ?: return@launch

                // A token from a previous session means the phone lost the
                // link, not the device. RESUME re-attaches without waiting
                // for the 10 s watchdog; a stale token is simply rejected.
                val resumeToken = device.resumeToken
                if (resumeToken != 0L) {
                    val resume = PacketCodec.resumePayload(
                        OtpSigner.MASTER_ID, resumeToken
                    )
                    udpRequestStartNs[device.id] = System.nanoTime()
                    socket.send(
                        DatagramPacket(
                            resume, resume.size,
                            InetSocketAddress(
                                device.ipAddress, ZypherProtocol.BROADCAST_PORT
                            )
                        )
                    )
                    Log.i(AppConfig.LOG_TAG, "RESUME sent to ${device.id}")

                    // Give the ACK time to arrive. If none comes, fall back
                    // to a normal CAPTURE below.
                    delay(400L)
                    if (device.isConnected) return@launch
                }

                val response = ZypherProtocol.computeResponse(
                    device.challengeNonce, ZypherProtocol.PRE_SHARED_SECRET
                )
                device.sessionToken = response

                val payload = PacketCodec.capturePayload(OtpSigner.MASTER_ID, response)
                val packet = DatagramPacket(
                    payload, payload.size,
                    InetSocketAddress(device.ipAddress, ZypherProtocol.BROADCAST_PORT)
                )

                udpRequestStartNs[device.id] = System.nanoTime()
                socket.send(packet)
            } catch (e: Exception) {
                Log.e(AppConfig.LOG_TAG, "Handshake request failure")
            }
        }
    }

    /** @brief Send the plain UDP RELEASE frame. */
    fun sendReleasePacket(device: Esp32S3Control) {
        scope.launch(Dispatchers.IO) {
            try {
                val socket = mainSocket ?: return@launch
                val payload = PacketCodec.releasePayload(
                    OtpSigner.MASTER_ID, device.sessionToken
                )
                val packet = DatagramPacket(
                    payload, payload.size,
                    InetSocketAddress(device.ipAddress, ZypherProtocol.BROADCAST_PORT)
                )
                socket.send(packet)
            } catch (e: Exception) {
                Log.e(AppConfig.LOG_TAG, "Release request failure")
            }
        }
    }
}
