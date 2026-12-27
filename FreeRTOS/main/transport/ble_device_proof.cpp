/**
 * @file ble_device_proof.cpp
 * @brief SHA-256 + ECDSA P-256 signature over the device proof message.
 */

#include "ble_device_proof.hpp"

#include <cstring>

#include "esp_log.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

#include "security/credential_store.hpp"
#include "device_identity.hpp"
#include "protocol.hpp"

namespace {

constexpr char kTag[] = "BLE_PRF";

// DER-encoded P-256 signatures are 70-72 bytes.
constexpr size_t kMaxSigLen = 72U;

} // namespace

namespace ZypherBleProof {

bool build_response(const uint8_t nonce[32], uint8_t* out, size_t cap, size_t* out_len) {
    if ((nonce == nullptr) || (out == nullptr) || (out_len == nullptr)) {
        return false;
    }

    CredentialStore& creds = CredentialStore::get_instance();
    if (!creds.is_ready()) {
        ESP_LOGW(kTag, "device proof unavailable: credentials not loaded");
        return false;
    }

    ZypherProtocol::DeviceProofSignMessage message{};
    std::memcpy(message.domain, "ZYPHER-DEV-v1",
                ZypherProtocol::DeviceProofSignMessage::DOMAIN_LEN);
    ZypherProtocol::copy_padded(message.serial,
                                ZypherProtocol::DeviceProofSignMessage::SERIAL_LEN,
                                DeviceIdentity::kSerial);
    std::memcpy(message.nonce, nonce, ZypherProtocol::DeviceProofSignMessage::NONCE_LEN);

    uint8_t digest[32] = {};
    const int hash_rc = mbedtls_sha256(reinterpret_cast<const unsigned char*>(&message),
                                       sizeof(message), digest, 0);
    if (hash_rc != 0) {
        ESP_LOGW(kTag, "SHA-256 failed: -0x%04X", static_cast<unsigned>(-hash_rc));
        return false;
    }

    uint8_t sig[MBEDTLS_MPI_MAX_SIZE] = {};
    size_t sig_len = 0;
    const int sign_rc = mbedtls_pk_sign(creds.device_key(), MBEDTLS_MD_SHA256,
                                        digest, sizeof(digest), sig, sizeof(sig),
                                        &sig_len, nullptr, nullptr);
    if ((sign_rc != 0) || (sig_len == 0U) || (sig_len > kMaxSigLen)) {
        ESP_LOGW(kTag, "sign failed: rc -0x%04X len %u", static_cast<unsigned>(-sign_rc),
                 static_cast<unsigned>(sig_len));
        return false;
    }

    mbedtls_x509_crt* cert = creds.device_cert();
    if ((cert == nullptr) || (cert->raw.p == nullptr) || (cert->raw.len == 0U) ||
        (cert->raw.len > 0xFFFFU)) {
        ESP_LOGW(kTag, "device certificate is not loaded");
        return false;
    }

    const size_t len = ZypherProtocol::build_device_proof_response(
        out, cap, cert->raw.p, static_cast<uint16_t>(cert->raw.len), sig,
        static_cast<uint8_t>(sig_len));
    if (len == 0U) {
        ESP_LOGW(kTag, "response does not fit into %u bytes", static_cast<unsigned>(cap));
        return false;
    }

    *out_len = len;
    return true;
}

} // namespace ZypherBleProof
