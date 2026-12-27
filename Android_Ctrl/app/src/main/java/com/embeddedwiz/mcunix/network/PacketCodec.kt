/**
 * @file PacketCodec.kt
 * @brief Pure parsers and builders for the Zypher wire packets.
 *
 * The network engine and the session manager use these functions instead
 * of inline ByteBuffer code, so the layout can be tested on the JVM
 * without a device or a socket.
 */

package com.embeddedwiz.mcunix.network

import com.embeddedwiz.mcunix.ZypherProtocol
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** @brief Discovery fields carried by UDP and BLE announcements. */
data class DiscoveryInfo(
    val name: String,
    val serviceClass: String,
    val serial: String,
    val mac: String,
    val nonce: Long,
    val protocolVersion: Int,
    val capabilities: Int,
    val securePort: Int,
    val firmwareVersion: Int,
    val fingerprint: ByteArray?,
    val deviceType: Int
)

/** @brief Telemetry fields; status is null when the v2 tail is absent. */
data class TelemetryInfo(
    val uptime: Long,
    val temperature: Float,
    val buttonPressed: Boolean,
    val status: Int?,
    val red: Int,
    val green: Int,
    val blue: Int
)

/** @brief Fields of the first frame inside a secure channel. */
data class SecureHelloInfo(
    val protocolVersion: Int,
    val flags: Int,
    val nonce: Long,
    val sessionId: ByteArray
)

object PacketCodec {
    /** @brief Legacy discovery size: type + four text fields + nonce. */
    const val DISCOVERY_MIN_SIZE = 75

    /** @brief Minimum telemetry size: type + uptime + temp + button. */
    const val TELEMETRY_MIN_SIZE = 10

    /** @brief Size with the two core loads but without the state tail. */
    const val TELEMETRY_STATE_SIZE = 16

    const val CAPTURE_ACK_MIN_SIZE = 9
    const val SECURE_HELLO_MIN_SIZE = 20

    /**
     * @brief Parse a UDP or BLE discovery payload (v1, v2 or v3).
     * @return null when the payload is shorter than the legacy packet.
     */
    fun parseDiscovery(payload: ByteArray): DiscoveryInfo? {
        if (payload.size < DISCOVERY_MIN_SIZE) return null
        val data = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        data.get() // packet type
        val name = readFixedString(data, 16)
        val service = readFixedString(data, 16)
        val serial = readFixedString(data, 16)
        val mac = readFixedString(data, 18)
        val nonce = if (data.remaining() >= 8) data.long else 0L

        // v2 tail (append-only): absent on legacy firmware.
        val protocolVersion = if (data.remaining() >= 1) data.get().toInt() and 0xFF else 1
        val capabilities = if (data.remaining() >= 1) data.get().toInt() and 0xFF else 0
        val securePort = if (data.remaining() >= 2) {
            data.short.toInt() and 0xFFFF
        } else {
            ZypherProtocol.SECURE_PORT
        }
        val firmwareVersion = if (data.remaining() >= 4) data.int else 0
        val fingerprint = if (data.remaining() >= 8) {
            ByteArray(8).also { data.get(it) }
        } else {
            null
        }
        // v3 tail: absent on v2 firmware.
        val deviceType = if (data.remaining() >= 1) {
            data.get().toInt() and 0xFF
        } else {
            ZypherProtocol.DeviceType.UNKNOWN
        }
        return DiscoveryInfo(
            name = name,
            serviceClass = service,
            serial = serial,
            mac = mac,
            nonce = nonce,
            protocolVersion = protocolVersion,
            capabilities = capabilities,
            securePort = if (securePort in 1..65535) {
                securePort
            } else {
                ZypherProtocol.SECURE_PORT
            },
            firmwareVersion = firmwareVersion,
            fingerprint = fingerprint,
            deviceType = deviceType
        )
    }

    /**
     * @brief Parse a telemetry payload.
     * @return null when the payload is shorter than the minimum frame.
     */
    fun parseTelemetry(payload: ByteArray): TelemetryInfo? {
        if (payload.size < TELEMETRY_MIN_SIZE) return null
        val data = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        data.get() // packet type
        val uptime = data.int.toUInt().toLong()
        val temperature = data.float
        val button = data.get().toInt() == 1

        // Core loads, then the v2 state tail (absent on older firmware).
        if (payload.size >= TELEMETRY_STATE_SIZE) {
            data.get()
            data.get()
            val status = data.get().toInt() and 0xFF
            val red = data.get().toInt() and 0xFF
            val green = data.get().toInt() and 0xFF
            val blue = data.get().toInt() and 0xFF
            return TelemetryInfo(uptime, temperature, button, status, red, green, blue)
        }
        return TelemetryInfo(uptime, temperature, button, null, 0, 0, 0)
    }

    /** @brief Return the session token carried by CAPTURE_ACK, or null. */
    fun parseCaptureAckToken(payload: ByteArray): Long? {
        if (payload.size < CAPTURE_ACK_MIN_SIZE) return null
        val data = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        data.get() // packet type
        return data.long
    }

    /** @brief Parse SECURE_HELLO fields, or null when the frame is short. */
    fun parseSecureHello(payload: ByteArray): SecureHelloInfo? {
        if (payload.size < SECURE_HELLO_MIN_SIZE) return null
        val data = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        data.get() // packet type
        val version = data.get().toInt() and 0xFF
        val flags = data.short.toInt() and 0xFFFF
        val nonce = data.long
        val sessionId = ByteArray(8).also { data.get(it) }
        return SecureHelloInfo(version, flags, nonce, sessionId)
    }

    /** @brief Build the 29-byte CONTROL payload; channels are 0..255. */
    fun controlPayload(
        masterId: String,
        sessionToken: Long,
        statusBit: Int,
        red: Int,
        green: Int,
        blue: Int
    ): ByteArray =
        ByteBuffer.allocate(29).order(ByteOrder.LITTLE_ENDIAN)
            .put(ZypherProtocol.PacketType.CONTROL.id)
            .put(masterIdBytes(masterId))
            .putLong(sessionToken)
            .put(statusBit.toByte())
            .put(red.toByte())
            .put(green.toByte())
            .put(blue.toByte())
            .array()

    /** @brief Build the 25-byte CAPTURE payload. */
    fun capturePayload(masterId: String, response: Long): ByteArray =
        ownerPayload(ZypherProtocol.PacketType.CAPTURE.id, masterId, response)

    /** @brief Build the 25-byte RELEASE payload. */
    fun releasePayload(masterId: String, token: Long): ByteArray =
        ownerPayload(ZypherProtocol.PacketType.RELEASE.id, masterId, token)

    /** @brief Build the 25-byte RESUME payload. */
    fun resumePayload(masterId: String, token: Long): ByteArray =
        ownerPayload(ZypherProtocol.PacketType.RESUME.id, masterId, token)

    private fun ownerPayload(type: Byte, masterId: String, value: Long): ByteArray =
        ByteBuffer.allocate(25).order(ByteOrder.LITTLE_ENDIAN)
            .put(type)
            .put(masterIdBytes(masterId))
            .putLong(value)
            .array()

    /** @brief Zero-padded fixed-size master id, like the C struct field. */
    private fun masterIdBytes(masterId: String): ByteArray =
        ZypherProtocol.fixedString(masterId, 16)

    private fun readFixedString(buffer: ByteBuffer, length: Int): String {
        val bytes = ByteArray(length)
        buffer.get(bytes)
        return String(bytes).takeWhile { it != '\u0000' }
    }
}
