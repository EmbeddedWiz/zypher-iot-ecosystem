/**
 * @file framing.hpp
 * @brief Length-prefixed framing for the secure (TLS/DTLS) transport.
 *
 * Both TCP and DTLS carry the same frames:
 *
 *   +----------------+-----------+--------+---------------------+
 *   | payload_len LE | type (1)  | flags  | payload_len bytes   |
 *   | (uint16)       |           | (1)    | (packed packet)     |
 *   +----------------+-----------+--------+---------------------+
 *
 * - TCP: `payload_len` may arrive in several reads; callers MUST read the
 *   header first and then exactly `payload_len` bytes (read_exact loop).
 * - DTLS: one datagram contains exactly one frame; no reassembly.
 * - `payload_len` counts the packet struct including its leading packet_type
 *   byte, so the frame payload is laid out exactly like a legacy datagram.
 *
 * The Kotlin mirror lives in `framing/FrameCodec.kt`; the golden vectors in
 * `tests/host/test_framing.cpp` must match both implementations.
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace ZypherFraming {

    /** @brief Encoded header length in bytes. */
    constexpr size_t HEADER_SIZE = 4U;

    /**
     * @brief Maximum accepted payload.
     * Bounded by the largest packet (OtaDataPacket = 2055 bytes) with headroom
     * for future extensions.
     */
    constexpr uint16_t MAX_PAYLOAD = 4096U;

    /**
     * @brief Header flags (currently reserved, must be sent as 0).
     */
    constexpr uint8_t FLAG_NONE = 0x00U;

    /**
     * @struct FrameHeader
     * @brief Decoded view of the 4-byte prefix.
     */
    struct FrameHeader {
        uint16_t payload_len; /**< 1..MAX_PAYLOAD */
        uint8_t  type;        /**< ZypherProtocol::PacketType */
        uint8_t  flags;       /**< Reserved */
    };

    /**
     * @brief Serialize a frame header in little-endian byte order.
     * @param out   Destination buffer, at least HEADER_SIZE bytes.
     * @param len   Payload length (1..MAX_PAYLOAD).
     * @param type  Packet type byte.
     * @param flags Reserved flags, pass FLAG_NONE.
     */
    inline void encode_header(uint8_t* out, uint16_t len, uint8_t type, uint8_t flags = FLAG_NONE) {
        out[0] = static_cast<uint8_t>(len & 0xFFU);
        out[1] = static_cast<uint8_t>((len >> 8U) & 0xFFU);
        out[2] = type;
        out[3] = flags;
    }

    /**
     * @brief Parse and validate a frame header.
     *
     * Rejects zero-length and oversized payloads so a single corrupt length
     * cannot make the reader allocate or block for gigabytes. The caller is
     * expected to close the TCP connection / drop the datagram on failure.
     *
     * @param in   Buffer holding at least HEADER_SIZE bytes.
     * @param n    Number of valid bytes in @p in.
     * @param out  Decoded header (untouched on failure).
     * @return true when the header is well formed.
     */
    inline bool decode_header(const uint8_t* in, size_t n, FrameHeader& out) {
        if ((in == nullptr) || (n < HEADER_SIZE)) {
            return false;
        }

        const uint16_t len = static_cast<uint16_t>(in[0]) |
                             static_cast<uint16_t>(static_cast<uint16_t>(in[1]) << 8U);
        if ((len == 0U) || (len > MAX_PAYLOAD)) {
            return false;
        }

        out.payload_len = len;
        out.type = in[2];
        out.flags = in[3];
        return true;
    }

} // namespace ZypherFraming
