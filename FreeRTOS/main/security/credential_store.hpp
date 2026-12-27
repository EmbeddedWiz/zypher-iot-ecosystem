/**
 * @file credential_store.hpp
 * @brief Loads the device certificate/key and pinned public keys.
 *
 * Built only when CONFIG_ZYPHER_ENABLE_TLS is set. The default source is the
 * generated C++ arrays in main/certs/zypher_certs_generated.cpp (one image per
 * device). An NVS-backed source can be added later without changing callers.
 *
 * Failure policy: initialize() returns false and logs an error; the secure
 * listeners must then stay disabled while the plain UDP transport keeps
 * working. Boot must never abort because of a missing certificate.
 */

#pragma once

#include <cstdint>

#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>

class CredentialStore {
public:
    static CredentialStore& get_instance() {
        static CredentialStore instance;
        return instance;
    }

    /** @brief Parse all PEM blobs. Idempotent; safe to call once at boot. */
    bool initialize();

    bool is_ready() const { return m_ready; }

    // mbedTLS APIs take non-const pointers; contexts are owned by the store
    // and remain valid for the process lifetime.
    mbedtls_x509_crt* device_cert() const { return const_cast<mbedtls_x509_crt*>(&m_device_cert); }
    mbedtls_pk_context* device_key() const { return const_cast<mbedtls_pk_context*>(&m_device_key); }
    mbedtls_pk_context* master_public_key() const {
        return const_cast<mbedtls_pk_context*>(&m_master_pk);
    }
    mbedtls_pk_context* firmware_public_key() const {
        return const_cast<mbedtls_pk_context*>(&m_firmware_pk);
    }

    /** @brief First 8 bytes of SHA-256(device certificate DER). */
    const uint8_t* cert_fingerprint_first8() const { return m_fingerprint; }

    /** @brief Serial from the generated asset header. */
    const char* serial() const;

private:
    CredentialStore() = default;
    ~CredentialStore();

    mbedtls_x509_crt m_device_cert{};
    mbedtls_pk_context m_device_key{};
    mbedtls_pk_context m_master_pk{};
    mbedtls_pk_context m_firmware_pk{};
    uint8_t m_fingerprint[8]{};
    bool m_ready = false;
};
