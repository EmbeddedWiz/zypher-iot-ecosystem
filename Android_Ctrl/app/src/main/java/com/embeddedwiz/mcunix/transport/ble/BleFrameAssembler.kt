/**
 * @file BleFrameAssembler.kt
 * @brief Byte-stream frame reassembly for the BLE transport.
 *
 * A GATT write or notification can carry a fragment of a frame, or several
 * frames at once. This buffer turns the byte stream back into frames; the
 * session never sees fragments. Mirrors the ESP FrameAssembler.
 */

package com.embeddedwiz.mcunix.transport.ble

import com.embeddedwiz.mcunix.framing.FrameCodec

class BleFrameAssembler {
    private val buffer = ByteArray(FrameCodec.HEADER_SIZE + FrameCodec.MAX_PAYLOAD)
    private var count = 0

    /**
     * Append bytes and return one complete frame per call.
     * Returns null when more bytes are needed. Leftover bytes stay buffered.
     * Throws MalformedFrameException on a bad header or buffer overflow.
     *
     * A chunk may contain the end of one frame and the start of the next.
     * Only as many bytes as fit are copied at once, so a valid max-size
     * frame is not rejected because extra bytes follow it in the same chunk.
     */
    fun feed(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): FrameCodec.Frame? {
        require(offset >= 0 && length >= 0 && offset + length <= data.size) { "invalid slice" }

        var pos = 0
        while (true) {
            val space = buffer.size - count
            if (space > 0 && pos < length) {
                val n = minOf(length - pos, space)
                data.copyInto(buffer, count, offset + pos, offset + pos + n)
                count += n
                pos += n
            }

            if (count < FrameCodec.HEADER_SIZE) {
                if (pos < length) {
                    throw FrameCodec.MalformedFrameException("reassembly buffer overflow")
                }
                return null
            }
            val header = FrameCodec.decodeHeader(buffer)
                ?: throw FrameCodec.MalformedFrameException("invalid frame header")
            val frameLength = FrameCodec.HEADER_SIZE + header.payloadLen
            if (count < frameLength) {
                if (pos < length && space > 0) continue
                if (pos < length) {
                    throw FrameCodec.MalformedFrameException("reassembly buffer overflow")
                }
                return null
            }

            val payload = buffer.copyOfRange(FrameCodec.HEADER_SIZE, frameLength)
            val rest = count - frameLength
            if (rest > 0) {
                buffer.copyInto(buffer, 0, frameLength, count)
            }
            count = rest

            val left = length - pos
            if (left > 0) {
                if (rest + left > buffer.size) {
                    throw FrameCodec.MalformedFrameException("reassembly buffer overflow")
                }
                data.copyInto(buffer, rest, offset + pos, offset + pos + left)
                count = rest + left
            }
            return FrameCodec.Frame(header.type, header.flags, payload)
        }
    }

    fun reset() {
        count = 0
    }
}
