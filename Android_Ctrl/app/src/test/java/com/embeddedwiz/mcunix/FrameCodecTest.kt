/**
 * @file FrameCodecTest.kt
 * @brief Golden-vector tests mirroring tests/host/test_framing.cpp.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.framing.FrameCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.InputStream

class FrameCodecTest {

    @Test
    fun encodeControlHeaderMatchesGoldenVector() {
        val out = FrameCodec.encodeHeader(29, ZypherProtocol.PacketType.CONTROL.id)
        assertArrayEquals(byteArrayOf(0x1D, 0x00, 0x03, 0x00), out)
    }

    @Test
    fun encodeOtaDataHeaderMatchesGoldenVector() {
        val out = FrameCodec.encodeHeader(2055, ZypherProtocol.PacketType.OTA_DATA.id)
        assertArrayEquals(byteArrayOf(0x07, 0x08, 0x0B, 0x00), out)
    }

    @Test
    fun decodeRoundtrip() {
        val bytes = FrameCodec.encodeHeader(FrameCodec.MAX_PAYLOAD, ZypherProtocol.PacketType.OTA_BEGIN.id, 0x05)
        val header = FrameCodec.decodeHeader(bytes)
        assertEquals(FrameCodec.MAX_PAYLOAD, header!!.payloadLen)
        assertEquals(ZypherProtocol.PacketType.OTA_BEGIN.id, header.type)
        assertEquals(0x05.toByte(), header.flags)
    }

    @Test
    fun decodeRejectsShortZeroAndOversize() {
        assertNull(FrameCodec.decodeHeader(byteArrayOf(0x01, 0x00, 0x03)))
        assertNull(FrameCodec.decodeHeader(byteArrayOf(0x00, 0x00, 0x03, 0x00)))
        assertNull(FrameCodec.decodeHeader(byteArrayOf(0x01, 0x10, 0x0B, 0x00)))   // 4097
        assertNull(FrameCodec.decodeHeader(byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0x0B, 0x00)))
    }

    @Test
    fun readFrameHandlesOneBytePerRead() {
        val header = FrameCodec.encodeHeader(3, ZypherProtocol.PacketType.CONTROL.id)
        val payload = byteArrayOf(0x11, 0x22, 0x33)
        val stream = TrickleInputStream(header + payload)

        val frame = FrameCodec.readFrame(stream)
        assertEquals(ZypherProtocol.PacketType.CONTROL.id, frame.type)
        assertArrayEquals(payload, frame.payload)
    }

    @Test
    fun readFrameRejectsTruncatedPayload() {
        val header = FrameCodec.encodeHeader(5, ZypherProtocol.PacketType.CONTROL.id)
        val stream = ByteArrayInputStream(header + byteArrayOf(0x01, 0x02))
        try {
            FrameCodec.readFrame(stream)
            fail("expected EOFException")
        } catch (expected: EOFException) {
            // expected
        }
    }

    @Test
    fun readFullyRespectsSlice() {
        val input = ByteArrayInputStream(byteArrayOf(0x01, 0x02, 0x03, 0x04))
        val dst = ByteArray(4)
        assertTrue(FrameCodec.readFully(input, dst, 1, 2))
        assertArrayEquals(byteArrayOf(0x00, 0x01, 0x02, 0x00), dst)
        val shortInput = ByteArrayInputStream(byteArrayOf(0x05))
        assertFalse(FrameCodec.readFully(shortInput, dst, 0, 2))
    }

    @Test
    fun otpSignMessageLayoutMatchesCpp() {
        val msg = ZypherProtocol.buildOtpSignMessage("SN-ESP541-01", 0x1122334455667788L, "Android-Node-01")
        assertEquals(53, msg.size)
        assertArrayEquals("ZYPHER-OTP-v1".toByteArray(Charsets.US_ASCII), msg.copyOfRange(0, 13))
        assertArrayEquals(ZypherProtocol.fixedString("SN-ESP541-01", 16), msg.copyOfRange(13, 29))
        // nonce is little-endian at offset 29
        assertEquals(0x88.toByte(), msg[29])
        assertEquals(0x77.toByte(), msg[30])
        assertEquals(0x66.toByte(), msg[31])
        assertArrayEquals(ZypherProtocol.fixedString("Android-Node-01", 16), msg.copyOfRange(37, 53))
    }

    @Test
    fun firmwareSignMessageLayoutMatchesCpp() {
        val digest = ByteArray(32).also { it[0] = 0xAB.toByte(); it[31] = 0xCD.toByte() }
        val msg = ZypherProtocol.buildFirmwareSignMessage(798384, 0x00010002, digest)
        assertEquals(52, msg.size)
        assertArrayEquals("ZYPHER-FW-v1".toByteArray(Charsets.US_ASCII), msg.copyOfRange(0, 12))
        // total_size LE at 12, image_version LE at 16
        assertEquals(0xB0.toByte(), msg[12]) // 798384 = 0x000C2EB0
        assertEquals(0x2E.toByte(), msg[13])
        assertEquals(0x0C.toByte(), msg[14])
        assertEquals(0x00.toByte(), msg[15])
        assertEquals(0x02.toByte(), msg[16])
        assertEquals(0x00.toByte(), msg[17])
        assertEquals(0x01.toByte(), msg[18])
        assertEquals(0x00.toByte(), msg[19])
        assertArrayEquals(digest, msg.copyOfRange(20, 52))
    }

    /** Returns at most one byte per read() to exercise read-exact loops. */
    private class TrickleInputStream(private val data: ByteArray) : InputStream() {
        private var pos = 0
        override fun read(): Int = if (pos < data.size) data[pos++].toInt() and 0xFF else -1
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (pos >= data.size) return -1
            if (len == 0) return 0
            b[off] = data[pos++]
            return 1
        }
    }
}
