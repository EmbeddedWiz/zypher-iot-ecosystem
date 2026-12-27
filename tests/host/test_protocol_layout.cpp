/**
 * @file test_protocol_layout.cpp
 * @brief Verifies protocol v2 sizes and offsets shared with Kotlin.
 *
 * `static_assert`s in protocol.hpp already enforce sizes at compile time; this
 * test adds the append-only offset contract and signable-message layout, and
 * fails at build time if someone reorders the v2 tail.
 */

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "protocol.hpp"

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

static void test_discovery_tail_is_append_only() {
    using ZypherProtocol::DiscoveryPacket;

    // Legacy parsers consume exactly these 75 bytes.
    CHECK(offsetof(DiscoveryPacket, protocol_version) == 75U);
    CHECK(offsetof(DiscoveryPacket, capability_flags) == 76U);
    CHECK(offsetof(DiscoveryPacket, secure_port) == 77U);
    CHECK(offsetof(DiscoveryPacket, firmware_version) == 79U);
    CHECK(offsetof(DiscoveryPacket, cert_fp_8) == 83U);
    CHECK(offsetof(DiscoveryPacket, device_type) == 91U);
    CHECK(sizeof(DiscoveryPacket) == 92U);
}

static void test_discovery_defaults() {
    ZypherProtocol::DiscoveryPacket pkt{};
    CHECK(pkt.protocol_version == ZypherProtocol::PROTOCOL_VERSION);
    CHECK(pkt.secure_port == ZypherProtocol::DEFAULT_SECURE_PORT);
    CHECK(pkt.capability_flags == 0U);

    const uint8_t caps =
        static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::PLAIN_UDP) |
        static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::TLS_TCP) |
        static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::OTP) |
        static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::OTA);
    CHECK(caps == 0x1BU);
}

static void test_control_layout() {
    using ZypherProtocol::ControlPacket;
    CHECK(offsetof(ControlPacket, master_id) == 1U);
    CHECK(offsetof(ControlPacket, session_token) == 17U);
    CHECK(offsetof(ControlPacket, status_led) == 25U);
    CHECK(offsetof(ControlPacket, led_r) == 26U);
    CHECK(offsetof(ControlPacket, led_g) == 27U);
    CHECK(offsetof(ControlPacket, led_b) == 28U);
    CHECK(sizeof(ControlPacket) == 29U);
}

static void test_telemetry_layout() {
    using ZypherProtocol::TelemetryPacket;

    // Legacy parsers read exactly these 12 bytes.
    CHECK(offsetof(TelemetryPacket, packet_type) == 0U);
    CHECK(offsetof(TelemetryPacket, uptime_seconds) == 1U);
    CHECK(offsetof(TelemetryPacket, cpu_temperature) == 5U);
    CHECK(offsetof(TelemetryPacket, button_state) == 9U);
    CHECK(offsetof(TelemetryPacket, core_0_load) == 10U);
    CHECK(offsetof(TelemetryPacket, core_1_load) == 11U);
    // v2 append-only actuator state.
    CHECK(offsetof(TelemetryPacket, status_led) == 12U);
    CHECK(offsetof(TelemetryPacket, led_r) == 13U);
    CHECK(offsetof(TelemetryPacket, led_g) == 14U);
    CHECK(offsetof(TelemetryPacket, led_b) == 15U);
    CHECK(sizeof(TelemetryPacket) == 16U);
}

static void test_resume_layout() {
    using ZypherProtocol::ResumePacket;

    CHECK(offsetof(ResumePacket, packet_type) == 0U);
    CHECK(offsetof(ResumePacket, master_id) == 1U);
    CHECK(offsetof(ResumePacket, session_token) == 17U);
    CHECK(sizeof(ResumePacket) == 25U);
}

static void test_secure_frames_layout() {
    using ZypherProtocol::CaptureAckPacket;
    using ZypherProtocol::OtpCapturePacket;

    CHECK(offsetof(CaptureAckPacket, session_token) == 1U);
    CHECK(sizeof(CaptureAckPacket) == 9U);

    CHECK(offsetof(OtpCapturePacket, master_id) == 1U);
    CHECK(offsetof(OtpCapturePacket, sig_len) == 17U);
    CHECK(offsetof(OtpCapturePacket, sig) == 18U);
    CHECK(sizeof(OtpCapturePacket) == 90U);

    CaptureAckPacket ack{};
    ack.session_token = 0xDEADBEEFCAFEF00DULL;
    CHECK(ack.packet_type == static_cast<uint8_t>(ZypherProtocol::PacketType::CAPTURE_ACK));
    CHECK(ack.session_token == 0xDEADBEEFCAFEF00DULL);
}

static void test_ota_frames_layout() {
    using ZypherProtocol::OtaBeginPacket;
    using ZypherProtocol::OtaDataPacket;
    using ZypherProtocol::OtaStatusPacket;

    // Offsets used by the Kotlin client when it builds the frames by hand.
    CHECK(offsetof(OtaBeginPacket, total_size) == 1U);
    CHECK(offsetof(OtaBeginPacket, image_version) == 5U);
    CHECK(offsetof(OtaBeginPacket, sha256) == 9U);
    CHECK(offsetof(OtaBeginPacket, sig_len) == 41U);
    CHECK(offsetof(OtaBeginPacket, sig) == 42U);
    CHECK(sizeof(OtaBeginPacket) == 114U);

    CHECK(offsetof(OtaDataPacket, offset) == 1U);
    CHECK(offsetof(OtaDataPacket, len) == 5U);
    CHECK(offsetof(OtaDataPacket, data) == 7U);
    CHECK(OtaDataPacket::MAX_CHUNK == 2048U);
    CHECK(sizeof(OtaDataPacket) == 7U + 2048U);

    CHECK(offsetof(OtaStatusPacket, status) == 1U);
    CHECK(offsetof(OtaStatusPacket, written) == 2U);
    CHECK(offsetof(OtaStatusPacket, error) == 6U);
    CHECK(sizeof(OtaStatusPacket) == 7U);
}

static void test_otp_sign_message_layout() {
    using ZypherProtocol::OtpSignMessage;

    CHECK(offsetof(OtpSignMessage, serial) == 13U);
    CHECK(offsetof(OtpSignMessage, session_nonce) == 29U);
    CHECK(offsetof(OtpSignMessage, master_id) == 37U);
    CHECK(sizeof(OtpSignMessage) == 53U);

    char serial[16] = {};
    char master[16] = {};
    std::memcpy(serial, "SN-ESP541-01", 12U);
    std::memcpy(master, "Android-Node-01", 15U);

    const OtpSignMessage msg = ZypherProtocol::make_otp_sign_message(serial, 0x1122334455667788ULL, master);
    CHECK(std::memcmp(msg.domain, "ZYPHER-OTP-v1", 13U) == 0);
    CHECK(std::memcmp(msg.serial, "SN-ESP541-01", 12U) == 0);
    CHECK(std::memcmp(msg.master_id, "Android-Node-01", 15U) == 0);
    CHECK(msg.session_nonce == 0x1122334455667788ULL);
}

static void test_firmware_sign_message_layout() {
    using ZypherProtocol::FirmwareSignMessage;

    CHECK(offsetof(FirmwareSignMessage, total_size) == 12U);
    CHECK(offsetof(FirmwareSignMessage, image_version) == 16U);
    CHECK(offsetof(FirmwareSignMessage, sha256) == 20U);
    CHECK(sizeof(FirmwareSignMessage) == 52U);

    uint8_t digest[32] = {};
    digest[0] = 0xAB;
    digest[31] = 0xCD;

    const FirmwareSignMessage msg = ZypherProtocol::make_firmware_sign_message(798384U, 0x00010002U, digest);
    CHECK(std::memcmp(msg.domain, "ZYPHER-FW-v1", 12U) == 0);
    CHECK(msg.total_size == 798384U);
    CHECK(msg.image_version == 0x00010002U);
    CHECK(msg.sha256[0] == 0xABU);
    CHECK(msg.sha256[31] == 0xCDU);
}

static_assert(static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::BLE_GATT) == 0x20U);
static_assert(static_cast<uint8_t>(ZypherProtocol::PacketType::DEVICE_PROOF_REQ) == 0x10U);
static_assert(static_cast<uint8_t>(ZypherProtocol::PacketType::DEVICE_PROOF_RESP) == 0x11U);
static_assert(sizeof(ZypherProtocol::DeviceProofReqPacket) == 33U);
static_assert(sizeof(ZypherProtocol::DeviceProofSignMessage) == 61U);

static void test_device_proof_response_layout() {
    const uint8_t cert[] = {'c', 'e', 'r', 't', '!'};
    const uint8_t sig[] = {1, 2, 3};
    uint8_t out[32] = {};
    const size_t n = ZypherProtocol::build_device_proof_response(
        out, sizeof(out), cert, 5U, sig, 3U);
    CHECK(n == 12U);
    const uint8_t expected[] = {0x11, 5, 0, 'c', 'e', 'r', 't', '!', 3, 1, 2, 3};
    CHECK(std::memcmp(out, expected, sizeof(expected)) == 0);
    CHECK(ZypherProtocol::build_device_proof_response(out, 11U, cert, 5U, sig, 3U) == 0U);
}

int main() {
    test_discovery_tail_is_append_only();
    test_discovery_defaults();
    test_control_layout();
    test_telemetry_layout();
    test_resume_layout();
    test_secure_frames_layout();
    test_ota_frames_layout();
    test_otp_sign_message_layout();
    test_firmware_sign_message_layout();
    test_device_proof_response_layout();

    if (g_failures == 0) {
        std::printf("test_protocol_layout: OK\n");
        return 0;
    }
    std::printf("test_protocol_layout: %d failure(s)\n", g_failures);
    return 1;
}
