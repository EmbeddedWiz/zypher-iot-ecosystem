/**
 * @file test_core_gtest.cpp
 * @brief GoogleTest cover for the host-testable core modules.
 *
 * These tests mirror the most important verification plan items:
 * - T-01: frame assembler boundaries and back-to-back max frames;
 * - T-02: framing malformed headers and flags;
 * - T-04: session lease identity, stale release and concurrent claims;
 * - T-08: plain watchdog stays quiet while a secure lease is active.
 */

#include <atomic>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "framing.hpp"
#include "session_registry.hpp"
#include "transport/frame_assembler.hpp"
#include "watchdog_policy.hpp"

namespace ZypherSession {
// Test-only access to the id counter, so the overflow path can be reached.
struct SessionRegistryTestPeer {
    static void set_next(SessionRegistry& registry, uint64_t next) {
        registry.m_next = next;
    }
    static void set_exhausted(SessionRegistry& registry, bool exhausted) {
        registry.m_exhausted = exhausted;
    }
};
} // namespace ZypherSession

namespace {

using ZypherFraming::FrameAssembler;
using ZypherFraming::FrameHeader;
using ZypherSession::Lease;
using ZypherSession::OwnerKind;
using ZypherSession::SessionRegistry;
using ZypherSession::SessionRegistryTestPeer;

void reset_registry() {
    SessionRegistry& registry = SessionRegistry::instance();
    const Lease current = registry.current();
    if (current) {
        (void)registry.release(current);
    }
    SessionRegistryTestPeer::set_next(registry, 1U);
    SessionRegistryTestPeer::set_exhausted(registry, false);
}

void fill_master(uint8_t out[16], uint8_t value) {
    std::memset(out, value, 16U);
}

} // namespace

TEST(FramingTest, HeaderRoundTripKeepsFlags) {
    uint8_t bytes[ZypherFraming::HEADER_SIZE] = {};
    ZypherFraming::encode_header(bytes, 4096U, 0x0AU, 0x05U);

    FrameHeader header{};
    ASSERT_TRUE(ZypherFraming::decode_header(bytes, sizeof(bytes), header));
    EXPECT_EQ(header.payload_len, 4096U);
    EXPECT_EQ(header.type, 0x0AU);
    EXPECT_EQ(header.flags, 0x05U);
}

TEST(FramingTest, RejectsShortZeroAndOversizeHeaders) {
    FrameHeader header{};
    const uint8_t short_header[3] = {0x01, 0x00, 0x03};
    EXPECT_FALSE(ZypherFraming::decode_header(short_header, sizeof(short_header), header));
    EXPECT_FALSE(ZypherFraming::decode_header(nullptr, 4U, header));

    const uint8_t zero[4] = {0x00, 0x00, 0x03, 0x00};
    EXPECT_FALSE(ZypherFraming::decode_header(zero, sizeof(zero), header));

    const uint8_t oversize[4] = {0x01, 0x10, 0x0B, 0x00}; // 4097
    EXPECT_FALSE(ZypherFraming::decode_header(oversize, sizeof(oversize), header));
}

// T-01: a max-size frame arrives with every chunk size from 1 to 64 bytes.
TEST(FrameAssemblerTest, MaxFrameSplitAtEveryChunkSize) {
    static uint8_t input[ZypherFraming::HEADER_SIZE + ZypherFraming::MAX_PAYLOAD];
    static uint8_t output[ZypherFraming::MAX_PAYLOAD];

    ZypherFraming::encode_header(input, ZypherFraming::MAX_PAYLOAD, 0x0BU, 0x00U);
    for (size_t i = 0U; i < ZypherFraming::MAX_PAYLOAD; ++i) {
        input[ZypherFraming::HEADER_SIZE + i] = static_cast<uint8_t>(i & 0xFFU);
    }

    for (size_t step = 1U; step <= 64U; ++step) {
        FrameAssembler assembler;
        FrameHeader header{};
        int frames = 0;

        for (size_t offset = 0U; offset < sizeof(input); offset += step) {
            size_t count = sizeof(input) - offset;
            if (count > step) {
                count = step;
            }
            const FrameAssembler::Result result =
                assembler.feed(&input[offset], count, header, output, sizeof(output));
            if (result == FrameAssembler::Result::FRAME) {
                ++frames;
                EXPECT_EQ(header.payload_len, ZypherFraming::MAX_PAYLOAD);
                EXPECT_EQ(std::memcmp(output, &input[ZypherFraming::HEADER_SIZE],
                                      ZypherFraming::MAX_PAYLOAD), 0);
            } else {
                EXPECT_EQ(result, FrameAssembler::Result::NEED_MORE);
            }
        }

        while (assembler.feed(nullptr, 0U, header, output, sizeof(output)) ==
               FrameAssembler::Result::FRAME) {
            ++frames;
        }
        EXPECT_EQ(frames, 1);
    }
}

// T-01: two max frames in one chunk must not overflow the internal buffer.
TEST(FrameAssemblerTest, TwoMaxFramesInOneChunkDrainInOrder) {
    const size_t frame_len = ZypherFraming::HEADER_SIZE + ZypherFraming::MAX_PAYLOAD;
    static uint8_t input[frame_len * 2U];
    static uint8_t output[ZypherFraming::MAX_PAYLOAD];

    ZypherFraming::encode_header(input, ZypherFraming::MAX_PAYLOAD, 0x03U, 0x00U);
    for (size_t i = 0U; i < ZypherFraming::MAX_PAYLOAD; ++i) {
        input[ZypherFraming::HEADER_SIZE + i] = 0x5AU;
    }
    ZypherFraming::encode_header(&input[frame_len], ZypherFraming::MAX_PAYLOAD, 0x04U, 0x01U);
    for (size_t i = 0U; i < ZypherFraming::MAX_PAYLOAD; ++i) {
        input[frame_len + ZypherFraming::HEADER_SIZE + i] = 0xA5U;
    }

    FrameAssembler assembler;
    FrameHeader header{};
    ASSERT_EQ(assembler.feed(input, sizeof(input), header, output, sizeof(output)),
              FrameAssembler::Result::FRAME);
    EXPECT_EQ(header.type, 0x03U);
    EXPECT_EQ(output[0], 0x5AU);
    EXPECT_EQ(output[ZypherFraming::MAX_PAYLOAD - 1U], 0x5AU);

    ASSERT_EQ(assembler.feed(nullptr, 0U, header, output, sizeof(output)),
              FrameAssembler::Result::FRAME);
    EXPECT_EQ(header.type, 0x04U);
    EXPECT_EQ(header.flags, 0x01U);
    EXPECT_EQ(output[0], 0xA5U);

    EXPECT_EQ(assembler.feed(nullptr, 0U, header, output, sizeof(output)),
              FrameAssembler::Result::NEED_MORE);
}

TEST(FrameAssemblerTest, NullOutputIsError) {
    uint8_t frame[7] = {};
    ZypherFraming::encode_header(frame, 3U, 0x03U, 0x00U);
    FrameAssembler assembler;
    FrameHeader header{};
    EXPECT_EQ(assembler.feed(frame, sizeof(frame), header, nullptr, 0U),
              FrameAssembler::Result::ERROR);
}

// T-04: stale release and wrong identity must not touch the current owner.
TEST(SessionRegistryTest, LeaseIdentityAndStaleRelease) {
    reset_registry();
    SessionRegistry& registry = SessionRegistry::instance();

    uint8_t master_a[16] = {};
    uint8_t master_b[16] = {};
    fill_master(master_a, 0xA5U);
    fill_master(master_b, 0x5AU);

    const Lease first = registry.try_claim(OwnerKind::SECURE_TLS, 0x1111ULL, master_a);
    ASSERT_TRUE(first);
    EXPECT_TRUE(registry.has_secure_owner());
    EXPECT_TRUE(registry.validate_owner(first, 0x1111ULL, master_a));
    EXPECT_FALSE(registry.validate_owner(first, 0x2222ULL, master_a));
    EXPECT_FALSE(registry.validate_owner(first, 0x1111ULL, master_b));

    const Lease second = registry.try_claim(OwnerKind::SECURE_BLE, 0x3333ULL, master_b);
    EXPECT_FALSE(second);

    ASSERT_TRUE(registry.release(first));
    const Lease newer = registry.try_claim(OwnerKind::SECURE_BLE, 0x3333ULL, master_b);
    ASSERT_TRUE(newer);
    EXPECT_GT(newer.id, first.id);

    EXPECT_FALSE(registry.release(first));
    EXPECT_TRUE(registry.validate_owner(newer, 0x3333ULL, master_b));
    EXPECT_TRUE(registry.release(newer));
    EXPECT_FALSE(registry.has_secure_owner());
}

// T-04: concurrent claim/release keeps at most one owner.
TEST(SessionRegistryTest, ConcurrentClaimsKeepOneOwner) {
    reset_registry();
    SessionRegistry& registry = SessionRegistry::instance();

    constexpr int kThreads = 4;
    constexpr int kIterations = 5000;
    std::atomic<int> failures{0};

    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(kThreads));
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&registry, &failures, t]() {
            uint8_t master[16] = {};
            master[0] = static_cast<uint8_t>(t);
            master[1] = 0x5AU;

            for (int i = 0; i < kIterations; ++i) {
                const uint64_t token =
                    (static_cast<uint64_t>(t) << 32U) | static_cast<uint64_t>(i);
                const Lease lease = registry.try_claim(OwnerKind::SECURE_TLS, token, master);
                if (!lease) {
                    continue;
                }
                if (!registry.validate_owner(lease, token, master)) {
                    failures.fetch_add(1);
                }
                if (!registry.release(lease)) {
                    failures.fetch_add(1);
                }
            }
        });
    }
    for (std::thread& thread : threads) {
        thread.join();
    }

    EXPECT_EQ(failures.load(), 0);
    EXPECT_FALSE(registry.has_secure_owner());
}

// T-08: a secure owner keeps the plain watchdog quiet regardless of timeout.
TEST(WatchdogPolicyTest, PlainWatchdogStaysQuietWhileSecureActive) {
    using ZypherSafety::plain_watchdog_expired;

    EXPECT_FALSE(plain_watchdog_expired(true, true, 20000U, 5000U, 10000U));
    EXPECT_FALSE(plain_watchdog_expired(false, false, 20000U, 5000U, 10000U));
    EXPECT_FALSE(plain_watchdog_expired(false, true, 14999U, 5000U, 10000U));
    EXPECT_TRUE(plain_watchdog_expired(false, true, 15000U, 5000U, 10000U));
    EXPECT_TRUE(plain_watchdog_expired(false, true, 20000U, 5000U, 10000U));
}
