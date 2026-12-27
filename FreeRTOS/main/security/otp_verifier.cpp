/**
 * @file otp_verifier.cpp
 * @brief SHA-256 + ECDSA P-256 verification with the pinned master key.
 */

#include "otp_verifier.hpp"

#include <cstring>

#include "esp_log.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

#include "credential_store.hpp"

namespace {
constexpr const char* kTag = "OTP";

// DER-encoded P-256 signatures are 70-72 bytes; accept the RFC 6979 range.
constexpr uint8_t kMinSigLen = 68U;
constexpr uint8_t kMaxSigLen = 72U;
} // namespace

bool OtpVerifier::verify(const ZypherProtocol::OtpCapturePacket& packet,
                         uint64_t session_nonce,
                         const char* serial) {
    if (serial == nullptr) {
        return false;
    }
    if ((packet.sig_len < kMinSigLen) || (packet.sig_len > kMaxSigLen)) {
        ESP_LOGW(kTag, "rejected: bad signature length %u", packet.sig_len);
        return false;
    }

    CredentialStore& creds = CredentialStore::get_instance();
    if (!creds.is_ready()) {
        ESP_LOGE(kTag, "master public key not loaded");
        return false;
    }
    // mbedTLS reports keys parsed from SubjectPublicKeyInfo PEM as the generic
    // MBEDTLS_PK_ECKEY; MBEDTLS_PK_ECDSA is only the explicit subtype. Accept both.
    const mbedtls_pk_type_t key_type = mbedtls_pk_get_type(creds.master_public_key());
    if ((key_type != MBEDTLS_PK_ECKEY) && (key_type != MBEDTLS_PK_ECDSA)) {
        ESP_LOGE(kTag, "pinned master key is not ECDSA (type %d)", static_cast<int>(key_type));
        return false;
    }

    const ZypherProtocol::OtpSignMessage message =
        ZypherProtocol::make_otp_sign_message(serial, session_nonce, packet.master_id);

    uint8_t digest[32] = {};
    const int rc = mbedtls_sha256(reinterpret_cast<const unsigned char*>(&message),
                                  sizeof(message), digest, 0);
    if (rc != 0) {
        ESP_LOGE(kTag, "SHA-256 failed: -0x%04X", static_cast<unsigned>(-rc));
        return false;
    }

    const int verify_rc = mbedtls_pk_verify(creds.master_public_key(), MBEDTLS_MD_SHA256,
                                            digest, sizeof(digest), packet.sig,
                                            packet.sig_len);
    if (verify_rc != 0) {
        ESP_LOGW(kTag, "rejected: invalid master signature (-0x%04X)",
                 static_cast<unsigned>(-verify_rc));
        return false;
    }

    return true;
}
