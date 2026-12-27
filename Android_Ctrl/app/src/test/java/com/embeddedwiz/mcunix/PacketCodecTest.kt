/**
 * @file PacketCodecTest.kt
 * @brief Golden-vector tests for the network packet parsers and builders.
 *
 * These tests pin the byte layout that was inline in MainActivity before
 * the network code was moved into separate classes.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.network.PacketCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PacketCodecTest {

    private fun discoveryHeader(
        name: String,
        service: String,
        serial: String,
        mac: String,
        nonce: Long
    ): ByteArray {
        val buf = ByteBuffer.allocate(75).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(ZypherProtocol.PacketType.DISCOVERY.id)
        buf.put(ZypherProtocol.fixedString(name, 16))
        buf.put(ZypherProtocol.fixedString(service, 16))
        buf.put(ZypherProtocol.fixedString(serial, 16))
        buf.put(ZypherProtocol.fixedString(mac, 18))
        buf.putLong(nonce)
        return buf.array()
    }

    private fun discoveryV2(): ByteArray {
        val buf = ByteBuffer.allocate(91).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(discoveryHeader(
            "Zypher-ESP32-S3", "LED_CTRL", "SN-ESP541-01", "AA:BB:CC:DD:EE:FF",
            0x1122334455667788L
        ))
        buf.put(2)
        buf.put(0x3F)
        buf.putShort(8443.toShort())
        buf.putInt(0x010402)
        buf.put(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
        return buf.array()
    }

    private fun discoveryV3(): ByteArray =
        discoveryV2() + byteArrayOf(ZypherProtocol.DeviceType.RELAY.toByte())

    @Test
    fun parseLegacyDiscoveryUsesDefaults() {
        val payload = discoveryHeader(
            "Zypher-ESP32-S3", "LED_CTRL", "SN-ESP541-01", "AA:BB:CC:DD:EE:FF",
            0x1122334455667788L
        )
        val info = PacketCodec.parseDiscovery(payload)
        assertNotNull(info)
        info!!
        assertEquals("Zypher-ESP32-S3", info.name)
        assertEquals("LED_CTRL", info.serviceClass)
        assertEquals("SN-ESP541-01", info.serial)
        assertEquals("AA:BB:CC:DD:EE:FF", info.mac)
        assertEquals(0x1122334455667788L, info.nonce)
        assertEquals(1, info.protocolVersion)
        assertEquals(0, info.capabilities)
        assertEquals(ZypherProtocol.SECURE_PORT, info.securePort)
        assertEquals(0, info.firmwareVersion)
        assertNull(info.fingerprint)
        assertEquals(ZypherProtocol.DeviceType.UNKNOWN, info.deviceType)
    }

    @Test
    fun parseDiscoveryV2ReadsTail() {
        val info = PacketCodec.parseDiscovery(discoveryV2())
        assertNotNull(info)
        info!!
        assertEquals(2, info.protocolVersion)
        assertEquals(0x3F, info.capabilities)
        assertEquals(8443, info.securePort)
        assertEquals(0x010402, info.firmwareVersion)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8), info.fingerprint)
        assertEquals(ZypherProtocol.DeviceType.UNKNOWN, info.deviceType)
    }

    @Test
    fun parseDiscoveryV3ReadsDeviceType() {
        val info = PacketCodec.parseDiscovery(discoveryV3())
        assertNotNull(info)
        assertEquals(ZypherProtocol.DeviceType.RELAY, info!!.deviceType)
        assertEquals(0x010402, info.firmwareVersion)
    }

    @Test
    fun parseDiscoveryRejectsShortAndNormalizesZeroPort() {
        assertNull(PacketCodec.parseDiscovery(ByteArray(74)))
        assertNull(PacketCodec.parseDiscovery(ByteArray(0)))

        val buf = ByteBuffer.allocate(91).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(discoveryHeader("Node", "SVC", "SN1", "MAC", 42L))
        buf.put(2)
        buf.put(0x01)
        buf.putShort(0)
        buf.putInt(0x010200)
        buf.put(byteArrayOf(9, 9, 9, 9, 9, 9, 9, 9))
        val info = PacketCodec.parseDiscovery(buf.array())
        assertNotNull(info)
        assertEquals(ZypherProtocol.SECURE_PORT, info!!.securePort)
        assertEquals(1, info.capabilities)
    }

    @Test
    fun parseTelemetryWithoutTailSetsStateSyncedPath() {
        val buf = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(ZypherProtocol.PacketType.TELEMETRY.id)
        buf.putInt(0xFFFFFFFE.toInt())
        buf.putFloat(36.5f)
        buf.put(1)
        buf.put(10)
        buf.put(20)
        val info = PacketCodec.parseTelemetry(buf.array())
        assertNotNull(info)
        info!!
        assertEquals(4294967294L, info.uptime)
        assertEquals(36.5f, info.temperature, 0.0001f)
        assertTrue(info.buttonPressed)
        assertNull(info.status)
        assertEquals(0, info.red)
        assertEquals(0, info.green)
        assertEquals(0, info.blue)
    }

    @Test
    fun parseTelemetryWithV2TailReadsReportedState() {
        val buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(ZypherProtocol.PacketType.TELEMETRY.id)
        buf.putInt(120)
        buf.putFloat(41.25f)
        buf.put(0)
        buf.put(1)
        buf.put(2)
        buf.put(1)
        buf.put(200.toByte())
        buf.put(100)
        buf.put(50)
        val info = PacketCodec.parseTelemetry(buf.array())
        assertNotNull(info)
        info!!
        assertEquals(120L, info.uptime)
        assertEquals(41.25f, info.temperature, 0.0001f)
        assertFalse(info.buttonPressed)
        assertEquals(1, info.status)
        assertEquals(200, info.red)
        assertEquals(100, info.green)
        assertEquals(50, info.blue)
    }

    @Test
    fun parseTelemetryMinimumLengthAndShortReject() {
        val buf = ByteBuffer.allocate(10).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(ZypherProtocol.PacketType.TELEMETRY.id)
        buf.putInt(7)
        buf.putFloat(20.0f)
        buf.put(0)
        val info = PacketCodec.parseTelemetry(buf.array())
        assertNotNull(info)
        assertEquals(7L, info!!.uptime)
        assertNull(info.status)
        assertNull(PacketCodec.parseTelemetry(ByteArray(9)))
    }

    @Test
    fun parseCaptureAckToken() {
        val buf = ByteBuffer.allocate(9).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(ZypherProtocol.PacketType.CAPTURE_ACK.id)
        buf.putLong(0x0102030405060708L)
        assertEquals(0x0102030405060708L, PacketCodec.parseCaptureAckToken(buf.array()))
        assertNull(PacketCodec.parseCaptureAckToken(ByteArray(8)))
        assertNull(PacketCodec.parseCaptureAckToken(ByteArray(0)))
    }

    @Test
    fun parseSecureHello() {
        val buf = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(ZypherProtocol.PacketType.SECURE_HELLO.id)
        buf.put(2)
        buf.putShort(0)
        buf.putLong(0x1122334455667788L)
        buf.put(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
        val hello = PacketCodec.parseSecureHello(buf.array())
        assertNotNull(hello)
        hello!!
        assertEquals(2, hello.protocolVersion)
        assertEquals(0, hello.flags)
        assertEquals(0x1122334455667788L, hello.nonce)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8), hello.sessionId)
        assertNull(PacketCodec.parseSecureHello(ByteArray(19)))
    }

    @Test
    fun controlPayloadMatchesWireLayout() {
        val msg = PacketCodec.controlPayload(
            masterId = "Android-Node-01",
            sessionToken = 0x0102030405060708L,
            statusBit = 1,
            red = 0xC8,
            green = 100,
            blue = 50
        )
        assertEquals(29, msg.size)
        assertEquals(ZypherProtocol.PacketType.CONTROL.id, msg[0])
        assertArrayEquals(ZypherProtocol.fixedString("Android-Node-01", 16), msg.copyOfRange(1, 17))
        assertEquals(0x08.toByte(), msg[17])
        assertEquals(0x07.toByte(), msg[18])
        assertEquals(0x01.toByte(), msg[24])
        assertEquals(1.toByte(), msg[25])
        assertEquals(0xC8.toByte(), msg[26])
        assertEquals(100.toByte(), msg[27])
        assertEquals(50.toByte(), msg[28])
    }

    @Test
    fun ownerPayloadsMatchWireLayout() {
        val capture = PacketCodec.capturePayload("Android-Node-01", 0x1122334455667788L)
        assertEquals(25, capture.size)
        assertEquals(ZypherProtocol.PacketType.CAPTURE.id, capture[0])
        assertArrayEquals(ZypherProtocol.fixedString("Android-Node-01", 16), capture.copyOfRange(1, 17))
        assertEquals(0x88.toByte(), capture[17])
        assertEquals(0x77.toByte(), capture[18])
        assertEquals(0x11.toByte(), capture[24])

        val release = PacketCodec.releasePayload("Android-Node-01", 42L)
        assertEquals(25, release.size)
        assertEquals(ZypherProtocol.PacketType.RELEASE.id, release[0])
        assertEquals(42L, ByteBuffer.wrap(release, 17, 8).order(ByteOrder.LITTLE_ENDIAN).long)

        val resume = PacketCodec.resumePayload("Android-Node-01", 43L)
        assertEquals(25, resume.size)
        assertEquals(ZypherProtocol.PacketType.RESUME.id, resume[0])
        assertEquals(43L, ByteBuffer.wrap(resume, 17, 8).order(ByteOrder.LITTLE_ENDIAN).long)
    }

    @Test
    fun masterIdIsTruncatedToSixteenBytes() {
        val msg = PacketCodec.releasePayload("Master-Identifier-Too-Long", 1L)
        assertArrayEquals(
            "Master-Identifie".toByteArray(Charsets.UTF_8),
            msg.copyOfRange(1, 17)
        )
    }
}
