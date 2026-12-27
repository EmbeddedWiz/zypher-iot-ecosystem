/**
 * @file test_framing.cpp
 * @brief Host-side golden-vector tests for common/include/framing.hpp.
 *
 * These vectors are mirrored in Kotlin (framing/FrameCodec.kt). Any change to
 * the wire format must update both sides and these expectations.
 */

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "framing.hpp"

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

static void test_encode_control_header() {
    // CONTROL frame: 29-byte payload, type 0x03, flags 0.
    uint8_t out[ZypherFraming::HEADER_SIZE] = {};
    ZypherFraming::encode_header(out, 29U, 0x03U, ZypherFraming::FLAG_NONE);

    const uint8_t golden[4] = {0x1D, 0x00, 0x03, 0x00};
    CHECK(std::memcmp(out, golden, sizeof(golden)) == 0);
}

static void test_encode_oba_data_header() {
    // OTA_DATA frame: 2055-byte payload, type 0x0B -> 0x0807.
    uint8_t out[ZypherFraming::HEADER_SIZE] = {};
    ZypherFraming::encode_header(out, 2055U, 0x0BU);

    const uint8_t golden[4] = {0x07, 0x08, 0x0B, 0x00};
    CHECK(std::memcmp(out, golden, sizeof(golden)) == 0);
}

static void test_decode_roundtrip() {
    uint8_t out[ZypherFraming::HEADER_SIZE] = {};
    ZypherFraming::encode_header(out, 4096U, 0x0AU, 0x05U);

    ZypherFraming::FrameHeader hdr{};
    CHECK(ZypherFraming::decode_header(out, sizeof(out), hdr));
    CHECK(hdr.payload_len == 4096U);
    CHECK(hdr.type == 0x0AU);
    CHECK(hdr.flags == 0x05U);
}

static void test_decode_rejects_short_header() {
    const uint8_t in[3] = {0x01, 0x00, 0x03};
    ZypherFraming::FrameHeader hdr{};
    CHECK(!ZypherFraming::decode_header(in, sizeof(in), hdr));
    CHECK(!ZypherFraming::decode_header(nullptr, 4U, hdr));
}

static void test_decode_rejects_zero_length() {
    const uint8_t in[4] = {0x00, 0x00, 0x03, 0x00};
    ZypherFraming::FrameHeader hdr{};
    CHECK(!ZypherFraming::decode_header(in, sizeof(in), hdr));
}

static void test_decode_rejects_oversize() {
    // 4097 = 0x1001 -> bytes 0x01 0x10.
    const uint8_t in[4] = {0x01, 0x10, 0x0B, 0x00};
    ZypherFraming::FrameHeader hdr{};
    CHECK(!ZypherFraming::decode_header(in, sizeof(in), hdr));

    // 0xFFFF must also be rejected.
    const uint8_t max_in[4] = {0xFF, 0xFF, 0x0B, 0x00};
    CHECK(!ZypherFraming::decode_header(max_in, sizeof(max_in), hdr));
}

static void test_decode_accepts_boundary() {
    const uint8_t in[4] = {0x00, 0x10, 0x0B, 0x00}; // 4096
    ZypherFraming::FrameHeader hdr{};
    CHECK(ZypherFraming::decode_header(in, sizeof(in), hdr));
    CHECK(hdr.payload_len == 4096U);
}

int main() {
    test_encode_control_header();
    test_encode_oba_data_header();
    test_decode_roundtrip();
    test_decode_rejects_short_header();
    test_decode_rejects_zero_length();
    test_decode_rejects_oversize();
    test_decode_accepts_boundary();

    if (g_failures == 0) {
        std::printf("test_framing: OK\n");
        return 0;
    }
    std::printf("test_framing: %d failure(s)\n", g_failures);
    return 1;
}
