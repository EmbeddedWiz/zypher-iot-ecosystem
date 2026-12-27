/**
 * @file discovery_rules.hpp
 * @brief Pure rules for the plain UDP discovery announcements.
 *
 * The challenge rotation and the discovery packet layout live here, apart
 * from the network task and ESP headers, so host tests can lock the
 * behaviour that used to be inline in NetworkProcessor.
 */

#pragma once

#include <cstddef>
#include <cstdint>

#include "protocol.hpp"

namespace ZypherNet {

/** Number of previous challenges kept for a slightly stale CAPTURE. */
constexpr size_t kChallengeHistory = 2U;

/**
 * @brief Current challenge and the previous rounds.
 *
 * The app freezes its challenge while it believes the session is up. When
 * it notices the link loss, one or two rotations may already have happened,
 * and the CAPTURE it sends carries a slightly stale nonce. Keeping the last
 * two rounds covers that window (about 9 s at the 3 s discovery period).
 */
struct ChallengeState {
    uint64_t current = 0U;
    uint64_t prev[kChallengeHistory] = {};

    /** Shift the history and make @p fresh the current challenge. */
    void rotate(uint64_t fresh);
};

/** True when @p response matches the current or either previous challenge. */
bool challenge_response_valid(const ChallengeState& state,
                              uint64_t response,
                              uint64_t secret);

/** Input fields of one discovery announcement. */
struct DiscoveryFields {
    const char* board_name = nullptr;
    const char* service_class = nullptr;
    const char* serial_number = nullptr;
    const char* mac_address = nullptr;
    uint8_t protocol_version = ZypherProtocol::PROTOCOL_VERSION;
    uint8_t capability_flags = 0U;
    uint16_t secure_port = ZypherProtocol::DEFAULT_SECURE_PORT;
    uint32_t firmware_version = 0U;
    /** First 8 bytes of the server certificate SHA-256, or null. */
    const uint8_t* cert_fp_8 = nullptr;
    uint8_t device_type = 0U;
};

/**
 * @brief Fill a discovery packet the same way the announcement did.
 *
 * Text fields are copied with a bound and always end with a NUL byte.
 */
void fill_discovery_packet(ZypherProtocol::DiscoveryPacket& packet,
                           const DiscoveryFields& fields,
                           uint64_t challenge);

} // namespace ZypherNet
