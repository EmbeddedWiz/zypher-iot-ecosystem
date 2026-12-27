/**
 * @file discovery_rules.cpp
 * @brief Implementation of the plain UDP discovery rules.
 */

#include "net/discovery_rules.hpp"

#include <cstring>

namespace ZypherNet {

namespace {

/** Bounded string copy that always leaves a NUL terminator. */
void copy_text(char* dest, const char* src, size_t n) {
    if (n == 0U) {
        return;
    }
    size_t i = 0U;
    if (src != nullptr) {
        while ((i + 1U < n) && (src[i] != '\0')) {
            dest[i] = src[i];
            ++i;
        }
    }
    dest[i] = '\0';
}

} // namespace

void ChallengeState::rotate(uint64_t fresh) {
    for (size_t i = kChallengeHistory - 1U; i > 0U; --i) {
        prev[i] = prev[i - 1U];
    }
    prev[0] = current;
    current = fresh;
}

bool challenge_response_valid(const ChallengeState& state,
                              uint64_t response,
                              uint64_t secret) {
    bool ok = (response == ZypherProtocol::compute_response(state.current, secret));
    for (size_t i = 0U; (!ok) && (i < kChallengeHistory); ++i) {
        if (state.prev[i] != 0U) {
            ok = (response == ZypherProtocol::compute_response(state.prev[i], secret));
        }
    }
    return ok;
}

void fill_discovery_packet(ZypherProtocol::DiscoveryPacket& packet,
                           const DiscoveryFields& fields,
                           uint64_t challenge) {
    packet = ZypherProtocol::DiscoveryPacket{};
    packet.packet_type = static_cast<uint8_t>(
        ZypherProtocol::PacketType::DISCOVERY_ANNOUNCEMENT);
    copy_text(packet.board_name, fields.board_name, sizeof(packet.board_name));
    copy_text(packet.service_class, fields.service_class, sizeof(packet.service_class));
    copy_text(packet.serial_number, fields.serial_number, sizeof(packet.serial_number));
    copy_text(packet.mac_address, fields.mac_address, sizeof(packet.mac_address));
    packet.protocol_version = fields.protocol_version;
    packet.capability_flags = fields.capability_flags;
    packet.secure_port = fields.secure_port;
    packet.firmware_version = fields.firmware_version;
    if (fields.cert_fp_8 != nullptr) {
        std::memcpy(packet.cert_fp_8, fields.cert_fp_8, sizeof(packet.cert_fp_8));
    } else {
        std::memset(packet.cert_fp_8, 0, sizeof(packet.cert_fp_8));
    }
    packet.device_type = fields.device_type;
    packet.challenge_nonce = challenge;
}

} // namespace ZypherNet
