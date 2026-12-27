/**
 * @file BleFrameAssemblerTest.kt
 * @brief Tests for the BLE byte-stream frame reassembler.
 *
 * Mirrors the C++ test_frame_assembler cases.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.framing.FrameCodec
import com.embeddedwiz.mcunix.transport.ble.BleFrameAssembler
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test

class BleFrameAssemblerTest {

    private fun frame(payload: ByteArray, type: Byte, flags: Byte = 0): ByteArray =
        FrameCodec.encodeHeader(payload.size, type, flags) + payload

    @Test
    fun wholeFrameInOneFeed() {
        val payload = byteArrayOf(10, 20, 30, 40, 50)
        val input = frame(payload, 0x03, 0x01)
        val assembler = BleFrameAssembler()
        val result = assembler.feed(input)
        assertNotNull(result)
        assertEquals(0x03.toByte(), result!!.type)
        assertEquals(0x01.toByte(), result.flags)
        assertArrayEquals(payload, result.payload)
    }

    @Test
    fun headerSplit() {
        val payload = byteArrayOf(7, 8, 9)
        val input = frame(payload, 0x04)
        val assembler = BleFrameAssembler()
        assertNull(assembler.feed(input, 0, 2))
        val result = assembler.feed(input, 2, input.size - 2)
        assertNotNull(result)
        assertEquals(0x04.toByte(), result!!.type)
        assertArrayEquals(payload, result.payload)
    }

    @Test
    fun payloadByteByByte() {
        val payload = byteArrayOf(1, 2, 3, 4, 5, 6)
        val input = frame(payload, 0x09)
        val assembler = BleFrameAssembler()
        var frames = 0
        var last: FrameCodec.Frame? = null
        for (i in input.indices) {
            val result = assembler.feed(input, i, 1)
            if (result != null) {
                frames++
                last = result
            } else if (i + 1 < input.size) {
                assertNull(result)
            }
        }
        assertEquals(1, frames)
        assertEquals(0x09.toByte(), last!!.type)
        assertArrayEquals(payload, last.payload)
    }

    @Test
    fun twoFramesInOneChunk() {
        val first = frame(byteArrayOf(0xAA.toByte(), 0xBB.toByte()), 0x03)
        val second = frame(byteArrayOf(0xCC.toByte(), 0xDD.toByte(), 0xEE.toByte()), 0x04)
        val chunk = first + second
        val assembler = BleFrameAssembler()
        val r1 = assembler.feed(chunk)
        assertNotNull(r1)
        assertEquals(0x03.toByte(), r1!!.type)
        assertArrayEquals(byteArrayOf(0xAA.toByte(), 0xBB.toByte()), r1.payload)
        val r2 = assembler.feed(ByteArray(0))
        assertNotNull(r2)
        assertEquals(0x04.toByte(), r2!!.type)
        assertArrayEquals(byteArrayOf(0xCC.toByte(), 0xDD.toByte(), 0xEE.toByte()), r2.payload)
        assertNull(assembler.feed(ByteArray(0)))
    }

    @Test
    fun zeroPayloadIsError() {
        val header = byteArrayOf(0x00, 0x00, 0x03, 0x00)
        try {
            BleFrameAssembler().feed(header)
            fail("expected MalformedFrameException")
        } catch (e: FrameCodec.MalformedFrameException) {
            // expected
        }
    }

    @Test
    fun oversizePayloadIsError() {
        val header = byteArrayOf(0x88.toByte(), 0x13, 0x0B, 0x00) // 5000
        try {
            BleFrameAssembler().feed(header)
            fail("expected MalformedFrameException")
        } catch (e: FrameCodec.MalformedFrameException) {
            // expected
        }
    }

    @Test
    fun maxFrameAllChunkSizes() {
        val payload = ByteArray(FrameCodec.MAX_PAYLOAD) { (it and 0xFF).toByte() }
        val input = frame(payload, 0x0B)
        for (step in 1..64) {
            val assembler = BleFrameAssembler()
            var frames = 0
            var last: FrameCodec.Frame? = null
            var off = 0
            while (off < input.size) {
                val n = minOf(step, input.size - off)
                val r = assembler.feed(input, off, n)
                if (r != null) {
                    frames++
                    last = r
                }
                off += n
            }
            while (true) {
                val r = assembler.feed(ByteArray(0))
                if (r == null) break
                frames++
                last = r
            }
            assertEquals(1, frames)
            assertEquals(0x0B.toByte(), last!!.type)
            assertArrayEquals(payload, last.payload)
        }
    }

    @Test
    fun twoMaxFramesInOneChunk() {
        val first = frame(ByteArray(FrameCodec.MAX_PAYLOAD) { 0x5A }, 0x03)
        val second = frame(ByteArray(FrameCodec.MAX_PAYLOAD) { 0xA5.toByte() }, 0x04, 0x01)
        val assembler = BleFrameAssembler()
        val r1 = assembler.feed(first + second)
        assertNotNull(r1)
        assertEquals(0x03.toByte(), r1!!.type)
        assertEquals(0x5A.toByte(), r1.payload[0])
        assertEquals(0x5A.toByte(), r1.payload[FrameCodec.MAX_PAYLOAD - 1])
        val r2 = assembler.feed(ByteArray(0))
        assertNotNull(r2)
        assertEquals(0x04.toByte(), r2!!.type)
        assertEquals(0x01.toByte(), r2.flags)
        assertEquals(0xA5.toByte(), r2.payload[0])
        assertEquals(0xA5.toByte(), r2.payload[FrameCodec.MAX_PAYLOAD - 1])
        assertNull(assembler.feed(ByteArray(0)))
    }

    @Test
    fun resetDropsPartialBytes() {
        val payload = byteArrayOf(5, 6, 7)
        val input = frame(payload, 0x03)
        val assembler = BleFrameAssembler()
        assertNull(assembler.feed(input, 0, 5))
        val tail = input.copyOfRange(5, input.size)
        assembler.reset()
        // The old partial bytes are gone: the tail alone is incomplete, not a frame.
        assertNull(assembler.feed(tail))
        assembler.reset()
        val result = assembler.feed(input)
        assertNotNull(result)
        assertArrayEquals(payload, result!!.payload)
    }
}
