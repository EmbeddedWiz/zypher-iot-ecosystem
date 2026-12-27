/**
 * @file credential_store.cpp
 * @brief PEM parsing for the embedded credential set.
 */

#include "credential_store.hpp"

#include <cstring>

#include "esp_log.h"
#include "certs/zypher_certs_generated.hpp"

#if CONFIG_ZYPHER_CERT_SOURCE_NVS
#include "nvs.h"
#endif

namespace {
constexpr const char* kTag = "CRED_STORE";

// +1 to include the trailing NUL; mbedtls PEM parsers accept it.
constexpr size_t pem_len(const char* pem) {
    return std::strlen(pem) + 1U;
}

#if CONFIG_ZYPHER_CERT_SOURCE_NVS
constexpr const char* kNamespace = "zypher_tls";
constexpr size_t kMaxPem = 2048U;

/** @brief Copy an NVS blob into @p dest (NUL-terminated); false when absent. */
bool load_nvs_pem(nvs_handle_t handle, const char* key, char* dest, size_t capacity) {
    size_t length = capacity;
    const esp_err_t err = nvs_get_blob(handle, key, dest, &length);
    if (err != ESP_OK || length == 0U || length >= capacity) {
        return false;
    }
    dest[length] = '\0';
    return true;
}
#endif
} // namespace

CredentialStore::~CredentialStore() {
    mbedtls_pk_free(&m_device_key);
    mbedtls_pk_free(&m_master_pk);
    mbedtls_pk_free(&m_firmware_pk);
    mbedtls_x509_crt_free(&m_device_cert);
}

bool CredentialStore::initialize() {
    if (m_ready) {
        return true;
    }

    mbedtls_x509_crt_init(&m_device_cert);
    mbedtls_pk_init(&m_device_key);
    mbedtls_pk_init(&m_master_pk);
    mbedtls_pk_init(&m_firmware_pk);

    const char* cert_pem = ZypherCerts::kDeviceCertPem;
    const char* key_pem = ZypherCerts::kDeviceKeyPem;
    bool from_nvs = false;

#if CONFIG_ZYPHER_CERT_SOURCE_NVS
    // Optional override: NVS blobs win when present, embedded stays the fallback.
    static char nvs_cert[kMaxPem];
    static char nvs_key[kMaxPem];
    nvs_handle_t handle = 0;
    if (nvs_open(kNamespace, NVS_READONLY, &handle) == ESP_OK) {
        const bool have_cert = load_nvs_pem(handle, "tls_cert", nvs_cert, sizeof(nvs_cert));
        const bool have_key = load_nvs_pem(handle, "tls_key", nvs_key, sizeof(nvs_key));
        nvs_close(handle);
        if (have_cert && have_key) {
            cert_pem = nvs_cert;
            key_pem = nvs_key;
            from_nvs = true;
        } else {
            ESP_LOGW(kTag, "NVS credentials incomplete; using embedded assets");
        }
    }
#endif

    int rc = mbedtls_x509_crt_parse(
        &m_device_cert,
        reinterpret_cast<const unsigned char*>(cert_pem),
        pem_len(cert_pem));
    if (rc != 0) {
        ESP_LOGE(kTag, "device certificate parse failed: -0x%04X", static_cast<unsigned>(-rc));
        return false;
    }

    // Unencrypted PKCS#8 private key: no password, no RNG needed.
    rc = mbedtls_pk_parse_key(
        &m_device_key,
        reinterpret_cast<const unsigned char*>(key_pem),
        pem_len(key_pem),
        nullptr, 0U, nullptr, nullptr);
    if (rc != 0) {
        ESP_LOGE(kTag, "device key parse failed: -0x%04X", static_cast<unsigned>(-rc));
        return false;
    }

    rc = mbedtls_pk_parse_public_key(
        &m_master_pk,
        reinterpret_cast<const unsigned char*>(ZypherCerts::kMasterPublicKeyPem),
        pem_len(ZypherCerts::kMasterPublicKeyPem));
    if (rc != 0) {
        ESP_LOGE(kTag, "master public key parse failed: -0x%04X", static_cast<unsigned>(-rc));
        return false;
    }

    rc = mbedtls_pk_parse_public_key(
        &m_firmware_pk,
        reinterpret_cast<const unsigned char*>(ZypherCerts::kFirmwarePublicKeyPem),
        pem_len(ZypherCerts::kFirmwarePublicKeyPem));
    if (rc != 0) {
        ESP_LOGE(kTag, "firmware public key parse failed: -0x%04X", static_cast<unsigned>(-rc));
        return false;
    }

    std::memcpy(m_fingerprint, ZypherCerts::kServerCertSha256First8, sizeof(m_fingerprint));

    char subject[128] = {};
    (void)mbedtls_x509_dn_gets(subject, sizeof(subject), &m_device_cert.subject);
    ESP_LOGI(kTag, "credentials ready (%s): %s", from_nvs ? "NVS" : "embedded", subject);
    ESP_LOGI(kTag, "cert fp8: %02X%02X%02X%02X%02X%02X%02X%02X",
             m_fingerprint[0], m_fingerprint[1], m_fingerprint[2], m_fingerprint[3],
             m_fingerprint[4], m_fingerprint[5], m_fingerprint[6], m_fingerprint[7]);

    m_ready = true;
    return true;
}

const char* CredentialStore::serial() const {
    return ZypherCerts::kSerial;
}
