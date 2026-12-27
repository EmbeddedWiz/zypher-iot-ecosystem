/**
 * @file ota_service.cpp
 * @brief ECDSA-verified firmware upload into the inactive OTA slot.
 */

#include "ota_service.hpp"

#include <cstddef>
#include <cstring>

#include "esp_log.h"

#include "mbedtls/pk.h"

#include "device_identity.hpp"
#include "security/credential_store.hpp"

namespace {
constexpr const char* kTag = "OTA";
constexpr uint8_t kMinSigLen = 68U;
constexpr uint8_t kMaxSigLen = 72U;

bool verify_manifest_signature(const ZypherProtocol::OtaBeginPacket& manifest) {
    CredentialStore& creds = CredentialStore::get_instance();
    if (!creds.is_ready()) {
        ESP_LOGE(kTag, "firmware public key not loaded");
        return false;
    }
    // SPKI PEM parses as MBEDTLS_PK_ECKEY; MBEDTLS_PK_ECDSA is the explicit subtype.
    const mbedtls_pk_type_t key_type = mbedtls_pk_get_type(creds.firmware_public_key());
    if ((key_type != MBEDTLS_PK_ECKEY) && (key_type != MBEDTLS_PK_ECDSA)) {
        ESP_LOGE(kTag, "pinned firmware key is not ECDSA (type %d)", static_cast<int>(key_type));
        return false;
    }

    const ZypherProtocol::FirmwareSignMessage message =
        ZypherProtocol::make_firmware_sign_message(manifest.total_size,
                                                   manifest.image_version, manifest.sha256);
    uint8_t digest[32] = {};
    if (mbedtls_sha256(reinterpret_cast<const unsigned char*>(&message), sizeof(message),
                       digest, 0) != 0) {
        return false;
    }

    const int rc = mbedtls_pk_verify(creds.firmware_public_key(), MBEDTLS_MD_SHA256, digest,
                                     sizeof(digest), manifest.sig, manifest.sig_len);
    if (rc != 0) {
        ESP_LOGW(kTag, "manifest signature invalid (-0x%04X)", static_cast<unsigned>(-rc));
        return false;
    }
    return true;
}
} // namespace

namespace ZypherOta {

uint8_t OtaService::begin(const ZypherProtocol::OtaBeginPacket& manifest) {
    if (m_active) {
        m_error = ERR_BUSY;
        ESP_LOGW(kTag, "begin rejected: upload already in progress");
        return STATUS_ERROR;
    }
    m_error = ERR_NONE;

    if ((manifest.total_size == 0U) || (manifest.image_version == 0U)) {
        m_error = ERR_ARGS;
        ESP_LOGW(kTag, "begin rejected: bad size/version");
        return STATUS_ERROR;
    }
    // Rollback is allowed on purpose: if a newer build does not work, the
    // operator must be able to flash any signed earlier build again. The
    // signature check below still rejects images not made by our key.
    ESP_LOGI(kTag,
             "begin: running %u.%u.%u, image %u.%u.%u",
             static_cast<unsigned>((DeviceIdentity::kFirmwareVersion >> 16U) & 0xFFU),
             static_cast<unsigned>((DeviceIdentity::kFirmwareVersion >> 8U) & 0xFFU),
             static_cast<unsigned>(DeviceIdentity::kFirmwareVersion & 0xFFU),
             static_cast<unsigned>((manifest.image_version >> 16U) & 0xFFU),
             static_cast<unsigned>((manifest.image_version >> 8U) & 0xFFU),
             static_cast<unsigned>(manifest.image_version & 0xFFU));
    if ((manifest.sig_len < kMinSigLen) || (manifest.sig_len > kMaxSigLen)) {
        m_error = ERR_ARGS;
        ESP_LOGW(kTag, "begin rejected: signature length %u", manifest.sig_len);
        return STATUS_ERROR;
    }

    const esp_partition_t* partition = esp_ota_get_next_update_partition(nullptr);
    if (partition == nullptr) {
        m_error = ERR_ARGS;
        ESP_LOGE(kTag, "no OTA partition (check partitions.csv)");
        return STATUS_ERROR;
    }
    if (manifest.total_size > partition->size) {
        m_error = ERR_ARGS;
        ESP_LOGE(kTag, "image %u exceeds slot %u",
                 static_cast<unsigned>(manifest.total_size),
                 static_cast<unsigned>(partition->size));
        return STATUS_ERROR;
    }

    // Verify the signature before erasing anything.
    if (!verify_manifest_signature(manifest)) {
        m_error = ERR_SIGNATURE;
        return STATUS_ERROR;
    }

    const esp_err_t err = esp_ota_begin(partition, manifest.total_size, &m_handle);
    if (err != ESP_OK) {
        m_error = ERR_WRITE;
        ESP_LOGE(kTag, "esp_ota_begin: %s", esp_err_to_name(err));
        return STATUS_ERROR;
    }
    m_handle_valid = true;

    mbedtls_sha256_init(&m_sha);
    if (mbedtls_sha256_starts(&m_sha, 0) != 0) {
        m_error = ERR_DIGEST;
        abort();
        return STATUS_ERROR;
    }
    m_sha_ready = true;

    m_partition = partition;
    m_expected_size = manifest.total_size;
    m_expected_version = manifest.image_version;
    std::memcpy(m_expected_digest, manifest.sha256, sizeof(m_expected_digest));
    m_written = 0U;
    m_active = true;

    ESP_LOGI(kTag, "upload opened: %u bytes, version %u.%u.%03u -> %s",
             static_cast<unsigned>(m_expected_size),
             static_cast<unsigned>((m_expected_version >> 16U) & 0xFFU),
             static_cast<unsigned>((m_expected_version >> 8U) & 0xFFU),
             static_cast<unsigned>(m_expected_version & 0xFFU), partition->label);
    return STATUS_PROGRESS;
}

uint8_t OtaService::write(uint32_t offset, uint16_t len, const uint8_t* data,
                          uint16_t payload_len) {
    if (!m_active || !m_handle_valid) {
        m_error = ERR_STATE;
        return STATUS_ERROR;
    }
    if ((data == nullptr) || (len == 0U) ||
        (len > ZypherProtocol::OtaDataPacket::MAX_CHUNK) ||
        (payload_len != offsetof(ZypherProtocol::OtaDataPacket, data) + len) ||
        (offset != m_written) || (m_written + len > m_expected_size)) {
        m_error = ERR_ARGS;
        ESP_LOGW(kTag, "chunk rejected: off=%u len=%u written=%u",
                 static_cast<unsigned>(offset), static_cast<unsigned>(len),
                 static_cast<unsigned>(m_written));
        abort();
        return STATUS_ERROR;
    }

    const esp_err_t err = esp_ota_write(m_handle, data, len);
    if (err != ESP_OK) {
        m_error = ERR_WRITE;
        ESP_LOGE(kTag, "esp_ota_write: %s", esp_err_to_name(err));
        abort();
        return STATUS_ERROR;
    }
    if (mbedtls_sha256_update(&m_sha, data, len) != 0) {
        m_error = ERR_DIGEST;
        abort();
        return STATUS_ERROR;
    }
    m_written += len;
    return STATUS_PROGRESS;
}

uint8_t OtaService::finish() {
    if (!m_active || !m_handle_valid) {
        m_error = ERR_STATE;
        return STATUS_ERROR;
    }
    if (m_written != m_expected_size) {
        m_error = ERR_ARGS;
        ESP_LOGE(kTag, "finish rejected: got %u of %u bytes",
                 static_cast<unsigned>(m_written), static_cast<unsigned>(m_expected_size));
        abort();
        return STATUS_ERROR;
    }

    uint8_t digest[32] = {};
    if (mbedtls_sha256_finish(&m_sha, digest) != 0) {
        m_error = ERR_DIGEST;
        abort();
        return STATUS_ERROR;
    }
    m_sha_ready = false;

    if (std::memcmp(digest, m_expected_digest, sizeof(digest)) != 0) {
        m_error = ERR_DIGEST;
        ESP_LOGE(kTag, "SHA-256 mismatch, image discarded");
        abort();
        return STATUS_ERROR;
    }

    esp_err_t err = esp_ota_end(m_handle);
    m_handle_valid = false;
    if (err != ESP_OK) {
        m_error = ERR_FINALIZE;
        ESP_LOGE(kTag, "esp_ota_end: %s", esp_err_to_name(err));
        reset_state();
        return STATUS_ERROR;
    }

    err = esp_ota_set_boot_partition(m_partition);
    if (err != ESP_OK) {
        m_error = ERR_BOOT;
        ESP_LOGE(kTag, "set_boot_partition: %s", esp_err_to_name(err));
        reset_state();
        return STATUS_ERROR;
    }

    ESP_LOGI(kTag, "image verified and installed, rebooting");
    reset_state();
    return STATUS_OK;
}

void OtaService::abort() {
    if (m_handle_valid) {
        (void)esp_ota_abort(m_handle);
        m_handle_valid = false;
    }
    reset_state();
}

void OtaService::reset_state() {
    if (m_sha_ready) {
        mbedtls_sha256_free(&m_sha);
        m_sha_ready = false;
    }
    m_active = false;
    m_handle = 0U;
    m_partition = nullptr;
    m_written = 0U;
    m_expected_size = 0U;
    m_expected_version = 0U;
    std::memset(m_expected_digest, 0, sizeof(m_expected_digest));
}

} // namespace ZypherOta
