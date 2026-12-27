/**
 * @file ota_service.hpp
 * @brief Signed firmware update over the already-authenticated TLS session.
 *
 * Wire flow (all frames inside the OTP-authorized session):
 *   OTA_BEGIN{size, version, sha256, ECDSA(signed manifest)}
 *     -> signature is verified BEFORE the flash is touched
 *   OTA_DATA{offset, len, chunk} -> esp_ota_write + incremental SHA-256
 *   OTA_END -> digest check, esp_ota_end, set_boot_partition, restart
 *
 * A power cut or a dropped connection leaves the running partition untouched:
 * the boot partition is switched only after the digest and signature match.
 */

#pragma once

#include <cstdint>

#include "mbedtls/sha256.h"
#include "esp_ota_ops.h"

#include "protocol.hpp"

namespace ZypherOta {

/** @brief Values of OtaStatusPacket.status. */
enum Status : uint8_t {
    STATUS_PROGRESS = 0U,
    STATUS_OK = 1U,
    STATUS_ERROR = 2U
};

/** @brief Values of OtaStatusPacket.error. */
enum Error : uint8_t {
    ERR_NONE = 0U,
    ERR_BUSY = 1U,      /**< another upload in progress */
    ERR_ARGS = 2U,      /**< malformed begin/data frame */
    ERR_STATE = 3U,     /**< DATA/END without BEGIN */
    ERR_WRITE = 4U,     /**< esp_ota_write failed */
    ERR_DIGEST = 5U,    /**< computed SHA-256 != signed digest */
    ERR_SIGNATURE = 6U, /**< ECDSA verification failed */
    ERR_FINALIZE = 7U,  /**< esp_ota_end failed */
    ERR_BOOT = 8U       /**< set_boot_partition failed */
};

class OtaService {
public:
    static OtaService& get_instance() {
        static OtaService instance;
        return instance;
    }

    bool is_active() const { return m_active; }
    uint32_t written() const { return m_written; }
    uint8_t last_error() const { return m_error; }

    /** @brief Validate the signed manifest and open the OTA handle. */
    uint8_t begin(const ZypherProtocol::OtaBeginPacket& manifest);

    /**
     * @brief Append one chunk.
     * @param offset       Must equal bytes written so far.
     * @param len          Chunk length (<= MAX_CHUNK), already bounds-checked.
     * @param data         Chunk bytes (payload + offsetof(OtaDataPacket, data)).
     * @param payload_len  Full frame payload length for consistency checks.
     */
    uint8_t write(uint32_t offset, uint16_t len, const uint8_t* data,
                  uint16_t payload_len);

    /** @brief Verify size+digest, finalize the image and switch the boot slot. */
    uint8_t finish();

    /** @brief Release the OTA handle (safe when idle). */
    void abort();

private:
    OtaService() = default;

    void reset_state();

    esp_ota_handle_t m_handle = 0U;
    const esp_partition_t* m_partition = nullptr;
    mbedtls_sha256_context m_sha{};
    bool m_sha_ready = false;
    bool m_handle_valid = false;
    bool m_active = false;

    uint32_t m_written = 0U;
    uint32_t m_expected_size = 0U;
    uint32_t m_expected_version = 0U;
    uint8_t m_expected_digest[32]{};
    uint8_t m_error = ERR_NONE;
};

} // namespace ZypherOta
