/**
 * @file test_net_rules.cpp
 * @brief Host tests for the plain UDP rules used by NetworkProcessor.
 *
 * These tests pin the behaviour that was inline in network_processor.hpp
 * before the implementation was split into separate files.
 */

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "net/discovery_rules.hpp"
#include "net/plain_session_rules.hpp"
#include "net/telemetry_rules.hpp"
#include "protocol.hpp"

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

static void test_challenge_rotation() {
    using ZypherNet::ChallengeState;

    ChallengeState state;
    CHECK(state.current == 0U);
    CHECK(state.prev[0] == 0U);
    CHECK(state.prev[1] == 0U);

    state.rotate(100U);
    CHECK(state.current == 100U);
    CHECK(state.prev[0] == 0U);
    CHECK(state.prev[1] == 0U);

    state.rotate(200U);
    CHECK(state.current == 200U);
    CHECK(state.prev[0] == 100U);
    CHECK(state.prev[1] == 0U);

    state.rotate(300U);
    CHECK(state.current == 300U);
    CHECK(state.prev[0] == 200U);
    CHECK(state.prev[1] == 100U);

    state.rotate(400U);
    CHECK(state.current == 400U);
    CHECK(state.prev[0] == 300U);
    CHECK(state.prev[1] == 200U);
}

static void test_challenge_response_window() {
    using ZypherNet::ChallengeState;
    using ZypherNet::challenge_response_valid;
    using ZypherProtocol::compute_response;

    const uint64_t secret = 0x5A5A5A5A12345678ULL;
    ChallengeState state;

    // Before the first discovery rotation the current challenge is zero,
    // so a response to zero matches the current slot.
    CHECK(challenge_response_valid(state, compute_response(0U, secret), secret));

    state.rotate(100U);
    CHECK(challenge_response_valid(state, compute_response(100U, secret), secret));
    // The previous slot still holds zero and must be ignored.
    CHECK(!challenge_response_valid(state, compute_response(0U, secret), secret));

    state.rotate(200U);
    state.rotate(300U);
    CHECK(challenge_response_valid(state, compute_response(300U, secret), secret));
    CHECK(challenge_response_valid(state, compute_response(200U, secret), secret));
    CHECK(challenge_response_valid(state, compute_response(100U, secret), secret));

    state.rotate(400U);
    CHECK(challenge_response_valid(state, compute_response(400U, secret), secret));
    CHECK(challenge_response_valid(state, compute_response(300U, secret), secret));
    CHECK(challenge_response_valid(state, compute_response(200U, secret), secret));
    CHECK(!challenge_response_valid(state, compute_response(100U, secret), secret));
    CHECK(!challenge_response_valid(state, compute_response(400U, secret + 1U), secret));
    CHECK(!challenge_response_valid(state, 0U, secret));
}

static void test_fill_discovery_packet() {
    using ZypherNet::DiscoveryFields;
    using ZypherNet::fill_discovery_packet;

    ZypherProtocol::DiscoveryPacket packet;
    DiscoveryFields fields;
    fields.board_name = "Zypher-Board-With-Long-Name";
    fields.service_class = "LED_CTRL";
    fields.serial_number = "SN-ESP541-01";
    fields.mac_address = "AA:BB:CC:DD:EE:FF";
    fields.protocol_version = 2U;
    fields.capability_flags = 0x1FU;
    fields.secure_port = 9443U;
    fields.firmware_version = 0x010402U;
    const uint8_t fp[8] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    fields.cert_fp_8 = fp;
    fields.device_type = 2U;

    fill_discovery_packet(packet, fields, 0x1122334455667788ULL);

    CHECK(packet.packet_type ==
          static_cast<uint8_t>(ZypherProtocol::PacketType::DISCOVERY_ANNOUNCEMENT));
    CHECK(std::strcmp(packet.board_name, "Zypher-Board-Wi") == 0);
    CHECK(packet.board_name[15] == '\0');
    CHECK(std::strcmp(packet.service_class, "LED_CTRL") == 0);
    CHECK(std::strcmp(packet.serial_number, "SN-ESP541-01") == 0);
    CHECK(std::strcmp(packet.mac_address, "AA:BB:CC:DD:EE:FF") == 0);
    CHECK(packet.challenge_nonce == 0x1122334455667788ULL);
    CHECK(packet.protocol_version == 2U);
    CHECK(packet.capability_flags == 0x1FU);
    CHECK(packet.secure_port == 9443U);
    CHECK(packet.firmware_version == 0x010402U);
    CHECK(std::memcmp(packet.cert_fp_8, fp, sizeof(fp)) == 0);
    CHECK(packet.device_type == 2U);

    // Null strings and a null fingerprint must produce empty fields.
    ZypherProtocol::DiscoveryPacket empty;
    std::strcpy(empty.board_name, "dirty");
    std::strcpy(empty.service_class, "dirty");
    std::strcpy(empty.serial_number, "dirty");
    std::strcpy(empty.mac_address, "dirty");
    DiscoveryFields blanks;
    fill_discovery_packet(empty, blanks, 7U);
    CHECK(empty.board_name[0] == '\0');
    CHECK(empty.service_class[0] == '\0');
    CHECK(empty.serial_number[0] == '\0');
    CHECK(empty.mac_address[0] == '\0');
    CHECK(empty.protocol_version == ZypherProtocol::PROTOCOL_VERSION);
    CHECK(empty.secure_port == ZypherProtocol::DEFAULT_SECURE_PORT);
    CHECK(empty.firmware_version == 0U);
    CHECK(empty.device_type == 0U);
    for (size_t i = 0U; i < 8U; ++i) {
        CHECK(empty.cert_fp_8[i] == 0U);
    }
    CHECK(empty.challenge_nonce == 7U);
}

static void test_capture_allowed() {
    using ZypherNet::capture_allowed;
    const uint64_t takeover = 2000U;

    // Secure owner blocks every plain capture.
    CHECK(!capture_allowed(true, true, true, false, 1000U, 0U, takeover));
    CHECK(!capture_allowed(true, true, false, true, 9000U, 1000U, takeover));
    // Plain disabled by policy.
    CHECK(!capture_allowed(false, false, true, false, 1000U, 0U, takeover));
    CHECK(!capture_allowed(false, false, false, true, 9000U, 1000U, takeover));

    // Free device accepts a capture.
    CHECK(capture_allowed(false, true, true, false, 1000U, 0U, takeover));
    // Another master owns it and the device just saw traffic.
    CHECK(!capture_allowed(false, true, false, true, 2999U, 1000U, takeover));
    // Old master is silent for exactly the takeover window.
    CHECK(capture_allowed(false, true, false, true, 3000U, 1000U, takeover));
    CHECK(capture_allowed(false, true, false, true, 5000U, 1000U, takeover));
    // Not waiting and not in control: nothing to take over.
    CHECK(!capture_allowed(false, true, false, false, 9000U, 1000U, takeover));
}

static void test_control_and_release_allowed() {
    using ZypherNet::control_allowed;
    using ZypherNet::release_allowed;

    CHECK(control_allowed(false, true, 11U, 11U, true, true));
    CHECK(!control_allowed(true, true, 11U, 11U, true, true));
    CHECK(!control_allowed(false, false, 11U, 11U, true, true));
    CHECK(!control_allowed(false, true, 12U, 11U, true, true));
    CHECK(!control_allowed(false, true, 11U, 11U, false, true));
    CHECK(!control_allowed(false, true, 11U, 11U, true, false));

    CHECK(release_allowed(false, true, 11U, 11U, true, true));
    CHECK(!release_allowed(true, true, 11U, 11U, true, true));
    CHECK(!release_allowed(false, false, 11U, 11U, true, true));
    CHECK(!release_allowed(false, true, 12U, 11U, true, true));
    CHECK(!release_allowed(false, true, 11U, 11U, false, true));
    CHECK(!release_allowed(false, true, 11U, 11U, true, false));
}

static void test_resume_allowed() {
    using ZypherNet::resume_allowed;

    CHECK(resume_allowed(false, true, true, 11U, 11U, true));
    CHECK(!resume_allowed(true, true, true, 11U, 11U, true));
    CHECK(!resume_allowed(false, false, true, 11U, 11U, true));
    CHECK(!resume_allowed(false, true, false, 11U, 11U, true));
    CHECK(!resume_allowed(false, true, true, 12U, 11U, true));
    CHECK(!resume_allowed(false, true, true, 11U, 11U, false));
}

static void test_telemetry_due() {
    using ZypherNet::telemetry_due;
    const uint64_t interval = 2000U;

    CHECK(!telemetry_due(5000U, 4000U, false, false, interval));
    CHECK(telemetry_due(6000U, 4000U, false, false, interval));
    CHECK(telemetry_due(9000U, 4000U, false, false, interval));
    // A button change sends at once, in both directions.
    CHECK(telemetry_due(4100U, 4000U, true, false, interval));
    CHECK(telemetry_due(4100U, 4000U, false, true, interval));
    CHECK(!telemetry_due(4100U, 4000U, true, true, interval));
    // A change exactly when the interval is reached is still one send.
    CHECK(telemetry_due(6000U, 4000U, true, false, interval));
}

int main() {
    test_challenge_rotation();
    test_challenge_response_window();
    test_fill_discovery_packet();
    test_capture_allowed();
    test_control_and_release_allowed();
    test_resume_allowed();
    test_telemetry_due();

    if (g_failures == 0) {
        std::printf("test_net_rules: OK\n");
        return 0;
    }
    std::printf("test_net_rules: %d failure(s)\n", g_failures);
    return 1;
}
