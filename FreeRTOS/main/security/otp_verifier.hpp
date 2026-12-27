/**
 * @file otp_verifier.hpp
 * @brief ECDSA verification of the master's OTP_CAPTURE signature.
 *
 * Signed message (53 bytes, mirrored by Android):
 *   "ZYPHER-OTP-v1" || serial[16] || session_nonce LE64 || master_id[16]
 * hashed with SHA-256 and verified with the pinned master public key.
 */

#pragma once

#include <cstdint>

#include "protocol.hpp"

class OtpVerifier {
public:
    /**
     * @brief Verify one capture packet.
     * @param packet        Decoded OTP_CAPTURE payload.
     * @param session_nonce Nonce the device sent in SECURE_HELLO.
     * @param serial        Device serial; must equal the certificate serial.
     * @return true when the DER signature is valid for this exact context.
     */
    static bool verify(const ZypherProtocol::OtpCapturePacket& packet,
                       uint64_t session_nonce,
                       const char* serial);
};
