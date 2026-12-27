/**
 * @file tls_config.cpp
 * @brief mbedTLS server configuration used by the TLS/DTLS listeners.
 */

#include "tls_config.hpp"

#include "esp_log.h"
#include "mbedtls/error.h"
#include "mbedtls/esp_mbedtls_random.h"

#include "credential_store.hpp"

namespace ZypherTls {
namespace {
constexpr const char* kTag = "TLS_CFG";

#if CONFIG_ZYPHER_TLS_DEBUG
void debug_log(void* /*ctx*/, int level, const char* file, int line, const char* str) {
    ESP_LOGI("MBEDTLS", "%d %s:%d %s", level, file, line, str);
}
#endif

void log_rc(const char* what, int rc) {
    char detail[96] = {};
    mbedtls_strerror(rc, detail, sizeof(detail));
    ESP_LOGE(kTag, "%s failed: -0x%04X (%s)", what, static_cast<unsigned>(-rc), detail);
}
} // namespace

bool init_stream_server_config(mbedtls_ssl_config& conf) {
    CredentialStore& creds = CredentialStore::get_instance();
    if (!creds.is_ready()) {
        ESP_LOGE(kTag, "credentials not initialized");
        return false;
    }

    int rc = mbedtls_ssl_config_defaults(&conf,
                                         MBEDTLS_SSL_IS_SERVER,
                                         MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        log_rc("config_defaults", rc);
        return false;
    }

    // Hardware TRNG-backed RNG callback from the ESP-IDF mbedTLS port.
    mbedtls_ssl_conf_rng(&conf, mbedtls_esp_random, nullptr);

    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
#else
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
#endif

    // No client certificate: the master proves its identity with OTP.
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);

#if CONFIG_ZYPHER_TLS_DEBUG
    mbedtls_ssl_conf_dbg(&conf, debug_log, nullptr);
#endif

    rc = mbedtls_ssl_conf_own_cert(&conf, creds.device_cert(), creds.device_key());
    if (rc != 0) {
        log_rc("conf_own_cert", rc);
        return false;
    }

    return true;
}

void free_config(mbedtls_ssl_config& conf) {
    mbedtls_ssl_config_free(&conf);
}

} // namespace ZypherTls
