/**
 * @file frame_assembler.hpp
 * @brief Byte-stream frame reassembly for the BLE transport.
 *
 * A BLE write or notification can carry a fragment of a frame, or several
 * frames at once. This buffer turns the byte stream back into frames; the
 * frame handler never sees fragments.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "framing.hpp"

namespace ZypherFraming {

    class FrameAssembler {
    public:
        enum class Result : uint8_t { NEED_MORE, FRAME, ERROR };

        /**
         * Append bytes and return one complete frame per call.
         * Call again with len = 0 to drain any leftover frames.
         *
         * A chunk may contain the end of one frame and the start of the
         * next. The input is copied only as far as the buffer has room, so
         * a valid max-size frame is not rejected just because the same
         * chunk carries extra bytes after it.
         */
        Result feed(const uint8_t* data, size_t len, FrameHeader& out_header,
                    uint8_t* out_payload, size_t cap) {
            if (out_payload == nullptr) {
                return Result::ERROR;
            }
            if ((len > 0U) && (data == nullptr)) {
                return Result::ERROR;
            }

            size_t pos = 0U;
            for (;;) {
                const size_t space = sizeof(m_buf) - m_len;
                if ((space > 0U) && (pos < len)) {
                    size_t n = len - pos;
                    if (n > space) {
                        n = space;
                    }
                    std::memcpy(&m_buf[m_len], &data[pos], n);
                    m_len += n;
                    pos += n;
                }

                if (m_len < HEADER_SIZE) {
                    if (pos < len) {
                        return Result::ERROR;
                    }
                    return Result::NEED_MORE;
                }
                FrameHeader hdr{};
                if (!decode_header(m_buf, m_len, hdr)) {
                    return Result::ERROR;
                }
                const size_t frame_len = HEADER_SIZE + size_t(hdr.payload_len);
                if (m_len < frame_len) {
                    if ((pos < len) && (space > 0U)) {
                        continue;
                    }
                    return (pos < len) ? Result::ERROR : Result::NEED_MORE;
                }
                if (cap < hdr.payload_len) {
                    return Result::ERROR;
                }
                std::memcpy(out_payload, &m_buf[HEADER_SIZE], hdr.payload_len);
                const size_t rest = m_len - frame_len;
                if (rest > 0U) {
                    std::memmove(m_buf, &m_buf[frame_len], rest);
                }
                m_len = rest;
                out_header = hdr;

                // Keep the rest of this chunk for the next feed() call.
                const size_t left = len - pos;
                if (left > 0U) {
                    if ((rest + left) > sizeof(m_buf)) {
                        return Result::ERROR;
                    }
                    std::memcpy(&m_buf[rest], &data[pos], left);
                    m_len = rest + left;
                }
                return Result::FRAME;
            }
        }

        void reset() {
            m_len = 0U;
        }

    private:
        uint8_t m_buf[HEADER_SIZE + MAX_PAYLOAD];
        size_t m_len = 0U;
    };

} // namespace ZypherFraming
