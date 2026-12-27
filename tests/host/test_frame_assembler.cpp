/**
 * @file test_frame_assembler.cpp
 * @brief Host tests for the BLE byte-stream frame reassembler.
 *
 * Mirrors the Kotlin BleFrameAssemblerTest cases.
 */

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "framing.hpp"
#include "transport/frame_assembler.hpp"

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

using ZypherFraming::FrameAssembler;
using ZypherFraming::FrameHeader;

static void test_whole_frame_in_one_feed() {
    uint8_t frame[64] = {};
    ZypherFraming::encode_header(frame, 5U, 0x03U, 0x01U);
    const uint8_t payload[5] = {10, 20, 30, 40, 50};
    std::memcpy(&frame[4], payload, sizeof(payload));

    FrameAssembler asm_;
    FrameHeader hdr{};
    uint8_t out[16] = {};
    const FrameAssembler::Result r = asm_.feed(frame, 9U, hdr, out, sizeof(out));
    CHECK(r == FrameAssembler::Result::FRAME);
    CHECK(hdr.payload_len == 5U);
    CHECK(hdr.type == 0x03U);
    CHECK(hdr.flags == 0x01U);
    CHECK(std::memcmp(out, payload, sizeof(payload)) == 0);
}

static void test_header_split() {
    uint8_t header[4] = {};
    ZypherFraming::encode_header(header, 3U, 0x04U, 0x00U);
    uint8_t payload[3] = {7, 8, 9};
    uint8_t frame[7] = {};
    std::memcpy(frame, header, 4U);
    std::memcpy(&frame[4], payload, 3U);

    FrameAssembler asm_;
    FrameHeader hdr{};
    uint8_t out[16] = {};
    CHECK(asm_.feed(frame, 2U, hdr, out, sizeof(out)) == FrameAssembler::Result::NEED_MORE);
    CHECK(asm_.feed(&frame[2], 5U, hdr, out, sizeof(out)) == FrameAssembler::Result::FRAME);
    CHECK(hdr.type == 0x04U);
    CHECK(std::memcmp(out, payload, sizeof(payload)) == 0);
}

static void test_payload_byte_by_byte() {
    uint8_t frame[10] = {};
    ZypherFraming::encode_header(frame, 6U, 0x09U, 0x00U);
    const uint8_t payload[6] = {1, 2, 3, 4, 5, 6};
    std::memcpy(&frame[4], payload, sizeof(payload));

    FrameAssembler asm_;
    FrameHeader hdr{};
    uint8_t out[16] = {};
    int frames = 0;
    for (size_t i = 0; i < sizeof(frame); ++i) {
        const FrameAssembler::Result r = asm_.feed(&frame[i], 1U, hdr, out, sizeof(out));
        if (r == FrameAssembler::Result::FRAME) {
            ++frames;
        }
        if (i + 1U < sizeof(frame)) {
            CHECK(r == FrameAssembler::Result::NEED_MORE);
        }
    }
    CHECK(frames == 1);
    CHECK(hdr.type == 0x09U);
    CHECK(std::memcmp(out, payload, sizeof(payload)) == 0);
}

static void test_two_frames_in_one_chunk() {
    uint8_t first[6] = {};
    ZypherFraming::encode_header(first, 2U, 0x03U, 0x00U);
    first[4] = 0xAA;
    first[5] = 0xBB;
    uint8_t second[7] = {};
    ZypherFraming::encode_header(second, 3U, 0x04U, 0x00U);
    second[4] = 0xCC;
    second[5] = 0xDD;
    second[6] = 0xEE;
    uint8_t chunk[13] = {};
    std::memcpy(chunk, first, sizeof(first));
    std::memcpy(&chunk[6], second, sizeof(second));

    FrameAssembler asm_;
    FrameHeader hdr{};
    uint8_t out[16] = {};
    CHECK(asm_.feed(chunk, sizeof(chunk), hdr, out, sizeof(out)) == FrameAssembler::Result::FRAME);
    CHECK(hdr.type == 0x03U);
    CHECK(out[0] == 0xAAU && out[1] == 0xBBU);
    CHECK(asm_.feed(nullptr, 0U, hdr, out, sizeof(out)) == FrameAssembler::Result::FRAME);
    CHECK(hdr.type == 0x04U);
    CHECK(hdr.payload_len == 3U);
    CHECK(out[0] == 0xCCU && out[1] == 0xDDU && out[2] == 0xEEU);
}

static void test_zero_payload_is_error() {
    const uint8_t header[4] = {0x00, 0x00, 0x03, 0x00};
    FrameAssembler asm_;
    FrameHeader hdr{};
    uint8_t out[16] = {};
    CHECK(asm_.feed(header, sizeof(header), hdr, out, sizeof(out)) == FrameAssembler::Result::ERROR);
}

static void test_oversize_payload_is_error() {
    const uint8_t header[4] = {0x88, 0x13, 0x0B, 0x00}; // 5000
    FrameAssembler asm_;
    FrameHeader hdr{};
    uint8_t out[16] = {};
    CHECK(asm_.feed(header, sizeof(header), hdr, out, sizeof(out)) == FrameAssembler::Result::ERROR);
}

static void test_reset_drops_partial_bytes() {
    uint8_t frame[7] = {};
    ZypherFraming::encode_header(frame, 3U, 0x03U, 0x00U);
    const uint8_t payload[3] = {5, 6, 7};
    std::memcpy(&frame[4], payload, sizeof(payload));

    FrameAssembler asm_;
    FrameHeader hdr{};
    uint8_t out[16] = {};
    CHECK(asm_.feed(frame, 5U, hdr, out, sizeof(out)) == FrameAssembler::Result::NEED_MORE);
    asm_.reset();
    CHECK(asm_.feed(frame, sizeof(frame), hdr, out, sizeof(out)) == FrameAssembler::Result::FRAME);
    CHECK(std::memcmp(out, payload, sizeof(payload)) == 0);
}

static void test_max_frame_all_chunk_sizes() {
    static uint8_t input[ZypherFraming::HEADER_SIZE + ZypherFraming::MAX_PAYLOAD];
    ZypherFraming::encode_header(input, ZypherFraming::MAX_PAYLOAD, 0x0B, 0x00U);
    for (size_t i = 0U; i < ZypherFraming::MAX_PAYLOAD; ++i) {
        input[ZypherFraming::HEADER_SIZE + i] = static_cast<uint8_t>(i & 0xFFU);
    }
    static uint8_t out[ZypherFraming::MAX_PAYLOAD];

    for (size_t step = 1U; step <= 64U; ++step) {
        FrameAssembler asm_;
        FrameHeader hdr{};
        int frames = 0;
        for (size_t off = 0U; off < sizeof(input); off += step) {
            size_t n = sizeof(input) - off;
            if (n > step) {
                n = step;
            }
            const FrameAssembler::Result r = asm_.feed(&input[off], n, hdr, out, sizeof(out));
            if (r == FrameAssembler::Result::FRAME) {
                ++frames;
                CHECK(hdr.payload_len == ZypherFraming::MAX_PAYLOAD);
                CHECK(std::memcmp(out, &input[ZypherFraming::HEADER_SIZE], ZypherFraming::MAX_PAYLOAD) == 0);
            } else {
                CHECK(r == FrameAssembler::Result::NEED_MORE);
            }
        }
        while (asm_.feed(nullptr, 0U, hdr, out, sizeof(out)) == FrameAssembler::Result::FRAME) {
            ++frames;
        }
        CHECK(frames == 1);
    }
}

static void test_two_max_frames_in_one_chunk() {
    const size_t frame_len = ZypherFraming::HEADER_SIZE + ZypherFraming::MAX_PAYLOAD;
    static uint8_t input[frame_len * 2U];
    ZypherFraming::encode_header(input, ZypherFraming::MAX_PAYLOAD, 0x03, 0x00U);
    for (size_t i = 0U; i < ZypherFraming::MAX_PAYLOAD; ++i) {
        input[ZypherFraming::HEADER_SIZE + i] = 0x5AU;
    }
    ZypherFraming::encode_header(&input[frame_len], ZypherFraming::MAX_PAYLOAD, 0x04, 0x01U);
    for (size_t i = 0U; i < ZypherFraming::MAX_PAYLOAD; ++i) {
        input[frame_len + ZypherFraming::HEADER_SIZE + i] = 0xA5U;
    }
    static uint8_t out[ZypherFraming::MAX_PAYLOAD];

    FrameAssembler asm_;
    FrameHeader hdr{};
    CHECK(asm_.feed(input, sizeof(input), hdr, out, sizeof(out)) == FrameAssembler::Result::FRAME);
    CHECK(hdr.type == 0x03U);
    CHECK(out[0] == 0x5AU && out[ZypherFraming::MAX_PAYLOAD - 1U] == 0x5AU);

    CHECK(asm_.feed(nullptr, 0U, hdr, out, sizeof(out)) == FrameAssembler::Result::FRAME);
    CHECK(hdr.type == 0x04U);
    CHECK(hdr.flags == 0x01U);
    CHECK(out[0] == 0xA5U && out[ZypherFraming::MAX_PAYLOAD - 1U] == 0xA5U);
    CHECK(asm_.feed(nullptr, 0U, hdr, out, sizeof(out)) == FrameAssembler::Result::NEED_MORE);
}

static void test_null_output_is_error() {
    uint8_t frame[7] = {};
    ZypherFraming::encode_header(frame, 3U, 0x03U, 0x00U);
    FrameAssembler asm_;
    FrameHeader hdr{};
    CHECK(asm_.feed(frame, sizeof(frame), hdr, nullptr, 0U) == FrameAssembler::Result::ERROR);
}

int main() {
    test_whole_frame_in_one_feed();
    test_header_split();
    test_payload_byte_by_byte();
    test_two_frames_in_one_chunk();
    test_zero_payload_is_error();
    test_oversize_payload_is_error();
    test_reset_drops_partial_bytes();
    test_max_frame_all_chunk_sizes();
    test_two_max_frames_in_one_chunk();
    test_null_output_is_error();

    if (g_failures == 0) {
        std::printf("test_frame_assembler: OK\n");
        return 0;
    }
    std::printf("test_frame_assembler: %d failure(s)\n", g_failures);
    return 1;
}
