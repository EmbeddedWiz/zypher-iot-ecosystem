/**
 * @file SessionManager.kt
 * @brief Secure session lifecycle: TLS, BLE, OTP and OTA uploads.
 *
 * Owns the active control transports keyed by device serial. The network
 * engine reads them for CONTROL frames and the UI triggers connect, release
 * and firmware uploads through this class.
 */

package com.embeddedwiz.mcunix.network

import android.content.Context
import android.util.Log
import com.embeddedwiz.mcunix.AppConfig
import com.embeddedwiz.mcunix.Esp32S3Control
import com.embeddedwiz.mcunix.InventoryLink
import com.embeddedwiz.mcunix.ZypherProtocol
import com.embeddedwiz.mcunix.framing.FrameCodec
import com.embeddedwiz.mcunix.ota.FirmwareImage
import com.embeddedwiz.mcunix.ota.FirmwareOtaClient
import com.embeddedwiz.mcunix.security.DeviceProofVerifier
import com.embeddedwiz.mcunix.security.OtpSigner
import com.embeddedwiz.mcunix.security.ZypherCaTrust
import com.embeddedwiz.mcunix.transport.ControlTransport
import com.embeddedwiz.mcunix.transport.TlsTcpSession
import com.embeddedwiz.mcunix.transport.TransportKind
import com.embeddedwiz.mcunix.transport.ble.BleGattSession
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

class SessionManager(
    private val context: Context,
    private val scope: CoroutineScope,
    private val onRefreshService: () -> Unit,
    private val onPcFirmwareStatus: (String) -> Unit
) {
    /** Active TLS and BLE sessions keyed by device serial */
    private val secureSessions = ConcurrentHashMap<String, ControlTransport>()

    /** Validated OTA images queued by the UI and consumed by the session reader */
    private val pendingOtaUploads = ConcurrentHashMap<String, FirmwareImage>()

    /** Devices currently uploading firmware: CONTROL traffic is paused for them */
    private val otaInFlight: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** @brief True when a secure or BLE transport is open for this serial. */
    fun hasSession(deviceId: String): Boolean = secureSessions.containsKey(deviceId)

    /** @brief Active transport for the TX pipeline, or null when plain UDP. */
    fun secureSession(deviceId: String): ControlTransport? = secureSessions[deviceId]

    /** @brief True while an OTA upload runs on the device link. */
    fun isOtaInFlight(deviceId: String): Boolean = deviceId in otaInFlight

    /** @brief Close and forget the session for this serial, if any. */
    fun closeForDevice(deviceId: String) {
        secureSessions.remove(deviceId)?.close()
    }

    /** @brief Close every open session when the view model is cleared. */
    fun closeAll() {
        secureSessions.values.forEach { session ->
            try {
                session.close()
            } catch (_: Exception) {
            }
        }
        secureSessions.clear()
    }

    /**
     * @brief Secure session bootstrap: CA-pinned TLS handshake, SECURE_HELLO,
     *        OTP_CAPTURE signed by the master key, CAPTURE_ACK with the session
     *        token, then a blocking reader that consumes framed telemetry.
     */
    fun connectTls(device: Esp32S3Control) {
        if (device.ipAddress.isEmpty()) {
            device.lastError = "no IP address yet"
            return
        }

        scope.launch(Dispatchers.IO) {
            var session: TlsTcpSession? = null
            try {
                val ca = ZypherCaTrust.loadCa(context)
                val factory = ZypherCaTrust.sslSocketFactory(ca)
                val tls = TlsTcpSession(
                    factory = factory,
                    host = device.ipAddress,
                    port = device.securePort,
                    expectedSerial = device.id,
                    expectedFingerprint = device.certFingerprint
                )
                session = tls
                tls.connect()

                val hello = tls.readFrame()
                val helloInfo = if (hello.type == ZypherProtocol.PacketType.SECURE_HELLO.id) {
                    PacketCodec.parseSecureHello(hello.payload)
                } else {
                    null
                }
                if (helloInfo == null) {
                    throw IOException("unexpected first frame 0x%02X".format(hello.type))
                }
                val nonce = helloInfo.nonce

                // Stage 5: prove possession of the pinned master key. The device
                // verifies the signature over serial+nonce+master_id and answers
                // CAPTURE_ACK with a random token that authorizes CONTROL/RELEASE.
                val otp = OtpSigner.signCapture(context, device.id, nonce)
                val otpStartNs = System.nanoTime()
                tls.sendFrame(ZypherProtocol.PacketType.OTP_CAPTURE.id, otp)

                val ack = tls.readFrame()
                val otpRttMs = ((System.nanoTime() - otpStartNs) / 1_000_000L)
                    .coerceAtLeast(0L)
                val sessionToken = if (ack.type == ZypherProtocol.PacketType.CAPTURE_ACK.id) {
                    PacketCodec.parseCaptureAckToken(ack.payload)
                } else {
                    null
                }
                if (sessionToken == null) {
                    throw IOException(
                        "OTP rejected: unexpected reply 0x%02X".format(ack.type)
                    )
                }

                secureSessions[device.id] = tls

                withContext(Dispatchers.Main) {
                    val now = System.currentTimeMillis()
                    device.sessionNonce = nonce
                    device.sessionToken = sessionToken
                    device.resumeToken = sessionToken
                    device.negotiatedProtocol = tls.negotiatedProtocol
                    device.cipherSuite = tls.cipherSuite
                    device.certPinOk = true
                    device.isSecure = true
                    device.linkKind = "TLS"
                    device.isConnected = true
                    device.isConnecting = false
                    device.activeInterface = InventoryLink.IP.id
                    device.hasWifiInterface = true
                    device.wifiOnline = true
                    device.wifiLastSeen = now
                    device.ipLatencyMs = otpRttMs
                    device.stateSynced = false
                    device.sessionStartedAt = now
                    device.lastError = ""
                    device.lastSeen = now
                    onRefreshService()
                }
                Log.i(
                    AppConfig.LOG_TAG,
                    "TLS session to ${device.id} authenticated, nonce=$nonce, " +
                        "sid=${helloInfo.sessionId.size}B"
                )

                readSecureLoop(device, tls)
            } catch (e: Exception) {
                Log.e(AppConfig.LOG_TAG, "TLS connect failed: ${e.message}")
                session?.close()
                secureSessions.remove(device.id)
                pendingOtaUploads.remove(device.id)
                // A cancelled scope (activity died) must not leave the
                // connect state half-set: the restored screen would show a
                // disabled button forever.
                withContext(NonCancellable + Dispatchers.Main) {
                    device.isConnected = false
                    device.isSecure = false
                    device.isConnecting = false
                    device.sessionToken = 0L
                    device.linkKind = ""
                    if (device.activeInterface == InventoryLink.IP.id) {
                        device.activeInterface = ""
                    }
                    device.lastError = e.message ?: e.javaClass.simpleName
                    if (device.otaState.startsWith("queued") ||
                        device.otaState.startsWith("uploading")
                    ) {
                        device.otaState = "Update failed: ${device.lastError}"
                    }
                    onRefreshService()
                }
            }
        }
    }

    /**
     * @brief Wait for CAPTURE_ACK and return the session token it carries.
     *
     * Both BLE modes generate the token on the device side, so the master
     * reads it from the frame instead of deriving it like plain UDP does.
     */
    private fun waitForCaptureAck(session: ControlTransport, timeoutMs: Long = 3000L): Long {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline && !session.isClosed()) {
            val frame = try {
                session.readFrame()
            } catch (_: java.net.SocketTimeoutException) {
                continue
            }
            if (frame.type == ZypherProtocol.PacketType.CAPTURE_ACK.id) {
                val token = PacketCodec.parseCaptureAckToken(frame.payload)
                if (token != null) return token
            }
            // Discovery rotations and telemetry may race with the handshake.
            if (frame.type != ZypherProtocol.PacketType.DISCOVERY.id &&
                frame.type != ZypherProtocol.PacketType.TELEMETRY.id
            ) {
                throw IOException(
                    "capture rejected: unexpected reply 0x%02X".format(frame.type)
                )
            }
        }
        if (session.isClosed()) throw IOException("BLE link closed")
        throw IOException("no CAPTURE_ACK")
    }

    /**
     * @brief BLE session bootstrap for both BT PLAIN and BT SECURE.
     *
     * BT PLAIN: the device sends DISCOVERY with a fresh challenge over the
     * plain TX characteristic; the master answers CAPTURE with the legacy
     * PSK response. BT SECURE: the link is bonded first, then the device
     * proves its identity (CA + serial + nonce signature) and the master
     * signs the SECURE_HELLO nonce with the OTP key.
     */
    fun connectBle(device: Esp32S3Control, secureMode: Boolean) {
        if (device.bleAddress.isEmpty()) {
            device.isConnecting = false
            if (device.activeInterface == InventoryLink.BT.id) device.activeInterface = ""
            device.lastError = "no BLE address yet"
            onRefreshService()
            return
        }
        scope.launch(Dispatchers.IO) {
            var session: BleGattSession? = null
            try {
                val ble = BleGattSession(context, device.bleAddress, secure = secureMode)
                session = ble
                if (!ble.connect()) {
                    throw IOException(ble.lastError.ifEmpty { "BLE connect failed" })
                }

                val nonce: Long
                val sessionToken: Long
                if (secureMode) {
                    // Device proof: the ESP signs our random nonce with its
                    // certificate key; anything short of a valid chain and
                    // signature aborts the connection.
                    val proofNonce = ByteArray(32)
                    SecureRandom().nextBytes(proofNonce)
                    val proofReq = ByteArray(33)
                    proofReq[0] = ZypherProtocol.PacketType.DEVICE_PROOF_REQ.id
                    System.arraycopy(proofNonce, 0, proofReq, 1, proofNonce.size)
                    ble.sendFrame(ZypherProtocol.PacketType.DEVICE_PROOF_REQ.id, proofReq)

                    // SECURE_HELLO and DEVICE_PROOF_RESP may arrive in either order.
                    var helloNonce: Long? = null
                    var proofPayload: ByteArray? = null
                    val deadline = System.currentTimeMillis() + 3000L
                    while ((helloNonce == null || proofPayload == null) &&
                        System.currentTimeMillis() < deadline && !ble.isClosed()
                    ) {
                        val frame = try {
                            ble.readFrame()
                        } catch (_: java.net.SocketTimeoutException) {
                            continue
                        }
                        when (frame.type) {
                            ZypherProtocol.PacketType.SECURE_HELLO.id -> {
                                val info = PacketCodec.parseSecureHello(frame.payload)
                                    ?: throw IOException("short SECURE_HELLO")
                                helloNonce = info.nonce
                            }
                            ZypherProtocol.PacketType.DEVICE_PROOF_RESP.id -> {
                                proofPayload = frame.payload
                            }
                        }
                    }
                    val helloValue = helloNonce ?: throw IOException("no SECURE_HELLO")
                    val proof = proofPayload ?: throw IOException("no DEVICE_PROOF_RESP")

                    val caDer = ZypherCaTrust.loadCa(context).encoded
                    val parsedProof = DeviceProofVerifier.parseResponse(proof)
                        ?: throw IOException("bad device proof frame")
                    DeviceProofVerifier.verify(
                        caDer, device.id, proofNonce, parsedProof.first, parsedProof.second
                    ) ?: throw IOException("device proof rejected")

                    nonce = helloValue
                    val otp = OtpSigner.signCapture(context, device.id, nonce)
                    ble.sendFrame(ZypherProtocol.PacketType.OTP_CAPTURE.id, otp)
                    sessionToken = waitForCaptureAck(ble)
                } else {
                    val discoveryDeadline = System.currentTimeMillis() + 3000L
                    var discovery: FrameCodec.Frame? = null
                    while (discovery == null && System.currentTimeMillis() < discoveryDeadline &&
                        !ble.isClosed()
                    ) {
                        discovery = try {
                            ble.readFrame()
                        } catch (_: java.net.SocketTimeoutException) {
                            continue
                        }
                    }
                    if (discovery == null) throw IOException("no BLE discovery frame")
                    if (discovery.type != ZypherProtocol.PacketType.DISCOVERY.id) {
                        throw IOException(
                            "unexpected first frame 0x%02X".format(discovery.type)
                        )
                    }
                    val info = PacketCodec.parseDiscovery(discovery.payload)
                        ?: throw IOException(
                            "unexpected first frame 0x%02X".format(discovery.type)
                        )
                    withContext(Dispatchers.Main) {
                        device.serviceClass = info.serviceClass
                        device.bleMac = info.mac
                        device.protocolVersion = info.protocolVersion
                        device.capabilities = info.capabilities
                        device.securePort = info.securePort
                        device.firmwareVersion = info.firmwareVersion
                        device.certFingerprint = info.fingerprint
                        device.deviceType = info.deviceType
                        device.challengeNonce = info.nonce
                    }
                    nonce = info.nonce
                    val response = ZypherProtocol.computeResponse(
                        nonce, ZypherProtocol.PRE_SHARED_SECRET
                    )
                    val cap = PacketCodec.capturePayload(OtpSigner.MASTER_ID, response)
                    ble.sendFrame(ZypherProtocol.PacketType.CAPTURE.id, cap)
                    sessionToken = waitForCaptureAck(ble)
                }

                secureSessions[device.id] = ble
                withContext(Dispatchers.Main) {
                    val now = System.currentTimeMillis()
                    device.sessionNonce = nonce
                    device.sessionToken = sessionToken
                    device.resumeToken = sessionToken
                    if (secureMode) {
                        device.negotiatedProtocol = "BLE"
                        device.cipherSuite = "LE Secure Connections"
                        device.certPinOk = true
                        device.isSecure = true
                    } else {
                        device.negotiatedProtocol = ""
                        device.cipherSuite = ""
                        device.certPinOk = false
                        device.isSecure = false
                    }
                    device.linkKind = "BT"
                    device.isConnected = true
                    device.isConnecting = false
                    device.activeInterface = InventoryLink.BT.id
                    device.hasBleInterface = true
                    device.bleOnline = true
                    device.bleLastSeen = now
                    device.stateSynced = false
                    device.sessionStartedAt = now
                    device.lastError = ""
                    device.lastSeen = now
                    onRefreshService()
                }
                Log.i(
                    AppConfig.LOG_TAG,
                    "BLE ${if (secureMode) "secure" else "plain"} session to ${device.id} " +
                        "authenticated"
                )
                readSecureLoop(device, ble)
            } catch (e: Exception) {
                Log.e(AppConfig.LOG_TAG, "BLE connect failed: ${e.message}")
                session?.close()
                secureSessions.remove(device.id)
                withContext(NonCancellable + Dispatchers.Main) {
                    device.isConnected = false
                    device.isSecure = false
                    device.isConnecting = false
                    device.sessionToken = 0L
                    device.linkKind = ""
                    if (device.activeInterface == InventoryLink.BT.id) {
                        device.activeInterface = ""
                    }
                    device.lastError = e.message ?: e.javaClass.simpleName
                    onRefreshService()
                }
            }
        }
    }

    /** @brief Consume framed telemetry until the peer closes or an error occurs. */
    private suspend fun readSecureLoop(device: Esp32S3Control, session: ControlTransport) {
        val isBle = session.kind == TransportKind.BLE_GATT
        val linkId = if (isBle) InventoryLink.BT.id else InventoryLink.IP.id
        try {
            while (currentCoroutineContext().isActive && !session.isClosed()) {
                // An OTA upload runs on this same coroutine so only one reader
                // ever touches the stream; it drains OTA_STATUS frames itself.
                val queued = pendingOtaUploads.remove(device.id)
                if (queued != null) {
                    runOtaUpload(device, session, queued)
                    continue
                }

                val frame = try {
                    session.readFrame()
                } catch (_: java.net.SocketTimeoutException) {
                    continue
                }

                if (frame.type == ZypherProtocol.PacketType.TELEMETRY.id &&
                    frame.payload.size >= 12
                ) {
                    val info = PacketCodec.parseTelemetry(frame.payload)
                    if (info != null) {
                        withContext(Dispatchers.Main) {
                            val now = System.currentTimeMillis()
                            device.uptime = info.uptime
                            device.coreTemp = String.format(
                                Locale.US, "%.1f °C", info.temperature
                            )
                            device.bootButtonPressed = info.buttonPressed
                            device.lastSeen = now
                            if (isBle) {
                                device.hasBleInterface = true
                                device.bleOnline = true
                                device.bleLastSeen = now
                            } else {
                                device.hasWifiInterface = true
                                device.wifiOnline = true
                                device.wifiLastSeen = now
                            }
                            if (info.status != null) {
                                device.applyReportedState(
                                    info.status, info.red, info.green, info.blue
                                )
                            } else {
                                device.stateSynced = true
                            }
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(AppConfig.LOG_TAG, "TLS reader stopped: ${e.message}")
        } finally {
            secureSessions.remove(device.id)
            session.close()
            // Same as the connect path: the scope may already be cancelled.
            withContext(NonCancellable + Dispatchers.Main) {
                device.isConnected = false
                device.isSecure = false
                device.isConnecting = false
                device.linkKind = ""
                if (device.activeInterface == linkId) device.activeInterface = ""
                onRefreshService()
            }
        }
    }

    /** @brief Stream a signed image; the device reboots into it on success. */
    private suspend fun runOtaUpload(
        device: Esp32S3Control,
        session: ControlTransport,
        image: FirmwareImage
    ) {
        otaInFlight.add(device.id)
        try {
            withContext(Dispatchers.Main) { device.otaState = "uploading 0%" }
            FirmwareOtaClient.upload(session, image) { percent ->
                withContext(Dispatchers.Main) {
                    device.otaState = "uploading $percent%"
                    device.lastSeen = System.currentTimeMillis()
                }
            }
            withContext(Dispatchers.Main) {
                device.otaState = "installed v${image.versionString}, device rebooting"
                device.firmwareVersion = image.version
                onPcFirmwareStatus(
                    "Installed v${image.versionString} on ${device.name}; device rebooting"
                )
            }
        } catch (e: Exception) {
            Log.e(AppConfig.LOG_TAG, "OTA failed: ${e.message}")
            withContext(Dispatchers.Main) {
                device.otaState = "OTA failed: ${e.message ?: e.javaClass.simpleName}"
                onPcFirmwareStatus("Update failed: ${e.message ?: e.javaClass.simpleName}")
            }
        } finally {
            otaInFlight.remove(device.id)
        }
    }

    /** @brief Send the authenticated release frame, then drop the TLS socket. */
    fun disconnectSecure(device: Esp32S3Control) {
        val session = secureSessions.remove(device.id) ?: return
        val linkId = if (session.kind == TransportKind.BLE_GATT) {
            InventoryLink.BT.id
        } else {
            InventoryLink.IP.id
        }
        scope.launch(Dispatchers.IO) {
            try {
                val payload = PacketCodec.releasePayload(
                    OtpSigner.MASTER_ID, device.sessionToken
                )
                session.sendFrame(ZypherProtocol.PacketType.RELEASE.id, payload)
            } catch (e: Exception) {
                Log.w(AppConfig.LOG_TAG, "TLS release failed: ${e.message}")
            }
            session.close()
            withContext(Dispatchers.Main) {
                device.isConnected = false
                device.isSecure = false
                device.sessionToken = 0L
                device.resumeToken = 0L
                device.linkKind = ""
                if (device.activeInterface == linkId) device.activeInterface = ""
                onRefreshService()
            }
        }
    }

    /**
     * @brief Queue a verified image for upload and connect TLS if needed.
     *
     * Any signed version is accepted, older or newer, so the operator can
     * roll back if a new build proves faulty.
     */
    fun installFirmware(target: Esp32S3Control, image: FirmwareImage) {
        pendingOtaUploads[target.id] = image
        target.otaState = "queued v${image.versionString}"
        if (target.isConnected && target.isSecure && target.linkKind != "BT") {
            // The reader loop picks the queued image up on its next tick.
            return
        }
        if (target.isConnecting) return
        target.isConnecting = true
        target.lastError = ""
        connectTls(target)
    }
}
