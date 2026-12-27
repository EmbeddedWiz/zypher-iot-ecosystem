/**
 * @file tls_config.hpp
 * @brief Shared mbedTLS server configuration for the secure listeners.
 *
 * Only TLS 1.2 (Android 7-9 fallback) and TLS 1.3 are enabled. The device
 * presents its X.509 certificate; the master is not required to present one
 * because it authenticates at the application layer with OTP (Stage 5).
 */

#pragma once

#include <cstdint>

#include <mbedtls/ssl.h>

namespace ZypherTls {

/** @brief Hard limit for the TLS handshake before the client is dropped. */
constexpr int kHandshakeTimeoutMs = CONFIG_ZYPHER_TLS_HANDSHAKE_TIMEOUT_MS;

/**
 * @brief Initialize a server-side stream configuration bound to the device
 *        certificate and key from CredentialStore.
 * @param conf  Uninitialized mbedtls_ssl_config.
 * @return true on success; false when credentials are not ready.
 */
bool init_stream_server_config(mbedtls_ssl_config& conf);

/** @brief Release a configuration created by init_stream_server_config(). */
void free_config(mbedtls_ssl_config& conf);

} // namespace ZypherTls
