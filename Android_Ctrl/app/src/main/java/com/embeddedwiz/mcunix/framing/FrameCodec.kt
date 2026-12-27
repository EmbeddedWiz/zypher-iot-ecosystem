/**
 * @file FrameCodec.kt
 * @brief Length-prefixed framing for TLS/DTLS, mirror of common/include/framing.hpp.
 *
 * Wire layout:
 *
 *   +----------------+-----------+--------+---------------------+
 *   | payload_len LE | type (1)  | flags  | payload_len bytes   |
 *   | (2 bytes)      |           | (1)    | (packed packet)     |
 *   +----------------+-----------+--------+---------------------+
 *
 * One DTLS datagram contains exactly one frame. On TCP the payload may be
 * split across reads, so always go through readFrame()/readFully().
 */

package com.embeddedwiz.mcunix.framing

import java.io.EOFException
import java.io.IOException
import java.io.InputStream

object FrameCodec {
    const val HEADER_SIZE = 4
    const val MAX_PAYLOAD = 4096
    const val FLAG_NONE: Byte = 0

    /** Decoded 4-byte prefix. */
    data class Header(val payloadLen: Int, val type: Byte, val flags: Byte)

    /** One decoded frame. Compare payload with contentEquals(). */
    class Frame(val type: Byte, val flags: Byte, val payload: ByteArray) {
        override fun toString(): String =
            "Frame(type=0x%02X, flags=0x%02X, payload=%d)".format(type, flags, payload.size)
    }

    /** Thrown when a length or type makes the stream unreadable. */
    class MalformedFrameException(message: String) : IOException(message)

    /** Serialize a frame header in little-endian order. */
    fun encodeHeader(payloadLen: Int, type: Byte, flags: Byte = FLAG_NONE): ByteArray {
        require(payloadLen in 1..MAX_PAYLOAD) {
            "payloadLen must be 1..$MAX_PAYLOAD, got $payloadLen"
        }
        return byteArrayOf(
            (payloadLen and 0xFF).toByte(),
            ((payloadLen ushr 8) and 0xFF).toByte(),
            type,
            flags
        )
    }

    /** Parse and validate a header; returns null on short/zero/oversized input. */
    fun decodeHeader(buf: ByteArray, offset: Int = 0): Header? {
        if (offset < 0 || buf.size - offset < HEADER_SIZE) return null
        val len = (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)
        if (len == 0 || len > MAX_PAYLOAD) return null
        return Header(len, buf[offset + 2], buf[offset + 3])
    }

    /**
     * Read exactly `length` bytes or return false on EOF.
     * InputStream.read() is allowed to return short counts; loop until done.
     */
    fun readFully(input: InputStream, dest: ByteArray, offset: Int = 0, length: Int = dest.size - offset): Boolean {
        require(offset >= 0 && length >= 0 && offset + length <= dest.size) { "invalid slice" }
        var done = 0
        while (done < length) {
            val n = input.read(dest, offset + done, length - done)
            if (n < 0) return false
            done += n
        }
        return true
    }

    /** Read one complete frame; throws EOFException / MalformedFrameException. */
    fun readFrame(input: InputStream): Frame {
        val headerBytes = ByteArray(HEADER_SIZE)
        if (!readFully(input, headerBytes)) {
            throw EOFException("stream closed while reading frame header")
        }
        val header = decodeHeader(headerBytes)
            ?: throw MalformedFrameException(
                "invalid frame header: " + headerBytes.joinToString(" ") { "0x%02X".format(it) }
            )

        val payload = ByteArray(header.payloadLen)
        if (!readFully(input, payload)) {
            throw EOFException("stream closed while reading ${header.payloadLen} payload bytes")
        }
        return Frame(header.type, header.flags, payload)
    }
}
