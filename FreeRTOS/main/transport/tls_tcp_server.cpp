/**
 * @file tls_tcp_server.cpp
 * @brief TLS over TCP server for the ESP32.
 *
 * This file only moves bytes: listen, accept, TLS handshake, read frames,
 * write frames. What a frame means is decided in FrameHandler.
 *
 * When a session is logged in, the plain UDP path is closed and stays locked
 * until this session ends. This blocks a downgrade attack.
 */

#include "tls_tcp_server.hpp"

#include <cerrno>
#include <cstring>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "lwip/sockets.h"
#include "lwip/inet.h"

#include "esp_log.h"
#include "esp_timer.h"

#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"

#include "framing.hpp"
#include "frame_handler.hpp"
#include "gpio_manager.hpp"
#include "protocol.hpp"
#include "security/tls_config.hpp"

#include "network_processor.hpp"

namespace {
constexpr const char* kTag = "TLS_TCP";
constexpr uint32_t kTaskStackBytes = 12288U;
constexpr UBaseType_t kTaskPriority = 4U;
constexpr BaseType_t kTaskCore = 0;

/**
 * @brief The client must log in within this time after the handshake.
 *
 * The app sends SECURE_HELLO and OTP_CAPTURE right after the handshake, in
 * well under a second. A long deadline is harmful: when the phone drops
 * Wi-Fi mid-connect, the half-open session holds the only accept slot and
 * every retry is refused until the deadline expires.
 */
constexpr int64_t kAuthDeadlineMs = 5000;

/**
 * @brief A logged-in session is dropped after this long with no frames.
 *
 * The app sends CONTROL every 80 ms, so this timeout only fires when the
 * phone is gone. It used to be 30 s: the dead session then blocked every
 * new connection for the rest of the timeout. Three seconds is enough for
 * normal jitter and lets a reconnect through almost immediately.
 */
constexpr int64_t kSessionIdleTimeoutMs = 3000;

/**
 * @brief Poll period of the framed loop once the session is authenticated.
 *
 * The loop only wakes this often while no frames arrive. A short period keeps
 * a BOOT button change visible on the phone almost immediately; the plain UDP
 * path behaves the same way.
 */
constexpr int kSessionPollMs = 200;

/** @brief Listener port handed from start() to the worker task. */
uint16_t s_listen_port = ZypherProtocol::DEFAULT_SECURE_PORT;

enum class ReadResult : uint8_t { FRAME, IDLE, CLOSED };

/** @brief Incremental frame reader; keeps partial progress between polls. */
struct FrameCursor {
    uint8_t header_bytes[ZypherFraming::HEADER_SIZE] = {};
    ZypherFraming::FrameHeader header = {};
    size_t header_got = 0U;
    size_t payload_got = 0U;
    bool in_payload = false;
};

int64_t now_ms() {
    return esp_timer_get_time() / 1000;
}

void log_ssl_rc(const char* what, int rc) {
    char detail[96] = {};
    mbedtls_strerror(rc, detail, sizeof(detail));
    ESP_LOGE(kTag, "%s failed: -0x%04X (%s)", what, static_cast<unsigned>(-rc), detail);
}

void set_socket_timeouts(int fd, int timeout_ms) {
    struct timeval tv = {};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

int bio_send(void* ctx, const unsigned char* buf, size_t len) {
    const int fd = *static_cast<int*>(ctx);
    const int rc = lwip_send(fd, buf, len, 0);
    if (rc < 0) {
        if ((errno == EAGAIN) || (errno == EWOULDBLOCK)) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return rc;
}

int bio_recv(void* ctx, unsigned char* buf, size_t len) {
    const int fd = *static_cast<int*>(ctx);
    const int rc = lwip_recv(fd, buf, len, 0);
    if (rc < 0) {
        if ((errno == EAGAIN) || (errno == EWOULDBLOCK)) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    return rc; // 0 => peer closed
}

/** @brief Write the whole buffer; false on close/error/deadline. */
bool ssl_write_all(mbedtls_ssl_context& ssl, const uint8_t* data, size_t len) {
    size_t sent = 0U;
    const int64_t deadline_us =
        esp_timer_get_time() + static_cast<int64_t>(CONFIG_ZYPHER_TLS_IO_TIMEOUT_MS) * 1000;

    while (sent < len) {
        const int rc = mbedtls_ssl_write(&ssl, data + sent, len - sent);
        if (rc > 0) {
            sent += static_cast<size_t>(rc);
            continue;
        }
        if ((rc == MBEDTLS_ERR_SSL_WANT_READ) || (rc == MBEDTLS_ERR_SSL_WANT_WRITE)) {
            if (esp_timer_get_time() > deadline_us) {
                ESP_LOGW(kTag, "write timeout after %d ms",
                         static_cast<int>(CONFIG_ZYPHER_TLS_IO_TIMEOUT_MS));
                return false;
            }
            continue;
        }
        log_ssl_rc("write", rc);
        return false;
    }
    return true;
}

/**
 * @brief Try to read one frame.
 *
 * mbedtls_ssl_read returns WANT_READ when the socket timeout hits and no
 * data came. We return IDLE then, so the caller can send telemetry and
 * check the watchdogs.
 */
ReadResult read_frame_step(mbedtls_ssl_context& ssl, FrameCursor& cur, uint8_t* payload) {
    while (true) {
        if (!cur.in_payload) {
            const int rc = mbedtls_ssl_read(
                &ssl, cur.header_bytes + cur.header_got,
                sizeof(cur.header_bytes) - cur.header_got);
            if (rc == 0) {
                ESP_LOGW(kTag, "peer closed stream while reading header (header_got=%u)",
                         static_cast<unsigned>(cur.header_got));
                return ReadResult::CLOSED;
            }
            if (rc < 0) {
                if ((rc == MBEDTLS_ERR_SSL_WANT_READ) || (rc == MBEDTLS_ERR_SSL_WANT_WRITE) ||
                    (rc == MBEDTLS_ERR_SSL_TIMEOUT)) {
                    return ReadResult::IDLE;
                }
                if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                    ESP_LOGW(kTag, "peer sent TLS close_notify (header_got=%u)",
                             static_cast<unsigned>(cur.header_got));
                    return ReadResult::CLOSED;
                }
                log_ssl_rc("read header", rc);
                return ReadResult::CLOSED;
            }
            cur.header_got += static_cast<size_t>(rc);
            if (cur.header_got < sizeof(cur.header_bytes)) {
                return ReadResult::IDLE;
            }
            if (!ZypherFraming::decode_header(cur.header_bytes, sizeof(cur.header_bytes),
                                              cur.header)) {
                ESP_LOGW(kTag, "malformed frame header, closing session");
                return ReadResult::CLOSED;
            }
            if ((cur.header.payload_len == 0U) ||
                (cur.header.payload_len > CONFIG_ZYPHER_TLS_MAX_FRAME)) {
                ESP_LOGW(kTag, "invalid frame length %u, closing session",
                         static_cast<unsigned>(cur.header.payload_len));
                return ReadResult::CLOSED;
            }
            cur.in_payload = true;
            cur.payload_got = 0U;
            continue;
        }

        const int rc = mbedtls_ssl_read(
            &ssl, payload + cur.payload_got, cur.header.payload_len - cur.payload_got);
        if (rc == 0) {
            ESP_LOGW(kTag, "peer closed stream in payload (type=0x%02X got=%u/%u)",
                     static_cast<unsigned>(cur.header.type),
                     static_cast<unsigned>(cur.payload_got),
                     static_cast<unsigned>(cur.header.payload_len));
            return ReadResult::CLOSED;
        }
        if (rc < 0) {
            if ((rc == MBEDTLS_ERR_SSL_WANT_READ) || (rc == MBEDTLS_ERR_SSL_WANT_WRITE) ||
                (rc == MBEDTLS_ERR_SSL_TIMEOUT)) {
                return ReadResult::IDLE;
            }
            if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                ESP_LOGW(kTag, "peer sent TLS close_notify in payload (type=0x%02X got=%u/%u)",
                         static_cast<unsigned>(cur.header.type),
                         static_cast<unsigned>(cur.payload_got),
                         static_cast<unsigned>(cur.header.payload_len));
                return ReadResult::CLOSED;
            }
            log_ssl_rc("read payload", rc);
            return ReadResult::CLOSED;
        }
        cur.payload_got += static_cast<size_t>(rc);
        if (cur.payload_got < cur.header.payload_len) {
            return ReadResult::IDLE;
        }
        cur.in_payload = false;
        cur.header_got = 0U;
        cur.payload_got = 0U;
        return ReadResult::FRAME;
    }
}

/** @brief Frame a payload and write it over the TLS stream. */
bool send_frame(mbedtls_ssl_context& ssl, uint8_t type, const void* payload, uint16_t len) {
    uint8_t header[ZypherFraming::HEADER_SIZE];
    ZypherFraming::encode_header(header, len, type);
    return ssl_write_all(ssl, header, sizeof(header)) &&
           ssl_write_all(ssl, static_cast<const uint8_t*>(payload), len);
}

/**
 * @brief Write function for FrameHandler. The context is the open TLS session.
 *
 * This is the only link between the transport and the frame code. A BLE
 * adapter will pass its own function with the same signature.
 */
bool tls_write(void* ctx, uint8_t type, const void* payload, uint16_t len) {
    return send_frame(*static_cast<mbedtls_ssl_context*>(ctx), type, payload, len);
}

bool handshake_with_deadline(mbedtls_ssl_context& ssl) {
    const int64_t deadline_us =
        esp_timer_get_time() + static_cast<int64_t>(ZypherTls::kHandshakeTimeoutMs) * 1000U;

    while (true) {
        const int rc = mbedtls_ssl_handshake(&ssl);
        if (rc == 0) {
            return true;
        }
        if ((rc == MBEDTLS_ERR_SSL_WANT_READ) || (rc == MBEDTLS_ERR_SSL_WANT_WRITE)) {
            if (esp_timer_get_time() > deadline_us) {
                ESP_LOGW(kTag, "handshake timeout after %d ms", ZypherTls::kHandshakeTimeoutMs);
                return false;
            }
            continue;
        }
        log_ssl_rc("handshake", rc);
        return false;
    }
}
} // namespace

bool TlsTcpServer::start(uint16_t port) {
    // Only one server instance exists; the port rides through this static.
    s_listen_port = port;

    TaskHandle_t handle = nullptr;
    const BaseType_t rc = xTaskCreatePinnedToCore(&TlsTcpServer::task_entry, "tls_tcp_task",
                                                  kTaskStackBytes, this, kTaskPriority, &handle,
                                                  kTaskCore);
    if (rc != pdPASS) {
        ESP_LOGE(kTag, "failed to create tls_tcp_task");
        return false;
    }
    ESP_LOGI(kTag, "listener task started on port %u", static_cast<unsigned>(port));
    return true;
}

void TlsTcpServer::task_entry(void* arg) {
    static_cast<TlsTcpServer*>(arg)->run(s_listen_port);
    vTaskDelete(nullptr);
}

void TlsTcpServer::run(uint16_t port) {
    ESP_LOGI(kTag, "tls task running, opening listen socket");
    const int listen_fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (listen_fd < 0) {
        ESP_LOGE(kTag, "socket() failed: errno %d", errno);
        return;
    }

    const int reuse = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (lwip_bind(listen_fd, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        ESP_LOGE(kTag, "bind(:%u) failed: errno %d", static_cast<unsigned>(port), errno);
        (void)lwip_close(listen_fd);
        return;
    }
    if (lwip_listen(listen_fd, 1) < 0) {
        ESP_LOGE(kTag, "listen() failed: errno %d", errno);
        (void)lwip_close(listen_fd);
        return;
    }

    m_listening.store(true);
    ESP_LOGI(kTag, "TLS listener ready on port %u", static_cast<unsigned>(port));

    while (true) {
        struct sockaddr_in peer = {};
        socklen_t peer_len = sizeof(peer);
        const int client_fd = lwip_accept(listen_fd, reinterpret_cast<struct sockaddr*>(&peer),
                                          &peer_len);
        if (client_fd < 0) {
            vTaskDelay(pdMS_TO_TICKS(50U));
            continue;
        }

        bool expected = false;
        if (!m_client_active.compare_exchange_strong(expected, true)) {
            ESP_LOGW(kTag, "busy: rejecting additional client");
            (void)lwip_close(client_fd);
            continue;
        }

        serve_client(client_fd, peer);
        m_client_active.store(false);
        vTaskDelay(pdMS_TO_TICKS(20U));
    }
}

void TlsTcpServer::serve_client(int fd, const struct sockaddr_in& peer) {
    char peer_ip[16] = {};
    (void)inet_ntoa_r(peer.sin_addr, peer_ip, sizeof(peer_ip));
    ESP_LOGI(kTag, "client %s:%u connected", peer_ip, static_cast<unsigned>(ntohs(peer.sin_port)));

    const int nodelay = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    const int keepalive = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));
    // A silent peer (phone Wi-Fi off) must be noticed by the stack too:
    // first probe after 2 s, then every second, give up after 3 probes.
    const int keep_idle = 2;
    const int keep_intvl = 1;
    const int keep_cnt = 3;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &keep_idle, sizeof(keep_idle));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &keep_intvl, sizeof(keep_intvl));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &keep_cnt, sizeof(keep_cnt));
    set_socket_timeouts(fd, CONFIG_ZYPHER_TLS_IO_TIMEOUT_MS);

    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    if (!ZypherTls::init_stream_server_config(conf)) {
        ZypherTls::free_config(conf);
        (void)lwip_close(fd);
        return;
    }

    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);

    int rc = mbedtls_ssl_setup(&ssl, &conf);
    if (rc != 0) {
        log_ssl_rc("ssl_setup", rc);
        mbedtls_ssl_free(&ssl);
        ZypherTls::free_config(conf);
        (void)lwip_close(fd);
        return;
    }

    int fd_for_bio = fd;
    mbedtls_ssl_set_bio(&ssl, &fd_for_bio, bio_send, bio_recv, nullptr);

    if (!handshake_with_deadline(ssl)) {
        mbedtls_ssl_free(&ssl);
        ZypherTls::free_config(conf);
        (void)lwip_close(fd);
        return;
    }

    ESP_LOGI(kTag, "session established: %s / %s", mbedtls_ssl_get_version(&ssl),
             mbedtls_ssl_get_ciphersuite(&ssl));

    // From here the frame handler takes over. TLS only carries the bytes.
    FrameHandler handler(&tls_write, &ssl, ZypherSession::OwnerKind::SECURE_TLS, true);
    if (!handler.on_peer_attached()) {
        mbedtls_ssl_free(&ssl);
        ZypherTls::free_config(conf);
        (void)lwip_close(fd);
        return;
    }

    static uint8_t rx_payload[ZypherFraming::MAX_PAYLOAD];
    FrameCursor cursor;
    int64_t last_telemetry_ms = 0;

    // Wake up more often than the telemetry period so a button change is
    // reported right away, not on the next 2 s tick.
    set_socket_timeouts(fd, kSessionPollMs);
    bool last_button_state = GpioManager::get_instance().get_button_state();

    while (true) {
        const ReadResult rr = read_frame_step(ssl, cursor, rx_payload);
        if (rr == ReadResult::CLOSED) {
            break;
        }
        if (rr == ReadResult::FRAME) {
            if (handler.handle_frame(cursor.header, rx_payload) == FrameAction::CLOSE) {
                break;
            }
        }

        const SessionContext& ctx = handler.session();
        const int64_t now = now_ms();
        if (ctx.authenticated) {
            if ((now - ctx.last_auth_activity_ms) >= kSessionIdleTimeoutMs) {
                ESP_LOGW(kTag, "watchdog: no authenticated traffic for %lld ms",
                         static_cast<long long>(kSessionIdleTimeoutMs));
                break;
            }
            const bool button = GpioManager::get_instance().get_button_state();
            const bool button_changed = (button != last_button_state);
            if (button_changed) {
                last_button_state = button;
            }
            // Same rule as the plain UDP path: send on the periodic tick or
            // immediately when the BOOT button changes.
            const bool telemetry_due =
                (now - last_telemetry_ms) >=
                static_cast<int64_t>(NetConfig::TELEMETRY_INTERVAL_MS);
            if (button_changed || telemetry_due) {
                last_telemetry_ms = now;
                if (!handler.send_telemetry()) {
                    ESP_LOGW(kTag, "telemetry send failed, closing session");
                    break;
                }
            }
        } else if ((now - ctx.connected_at_ms) >= kAuthDeadlineMs) {
            ESP_LOGW(kTag, "client did not authenticate within %lld ms",
                     static_cast<long long>(kAuthDeadlineMs));
            break;
        }
    }

    handler.on_peer_detached();

    ESP_LOGI(kTag, "session closed");
    (void)mbedtls_ssl_close_notify(&ssl);
    mbedtls_ssl_free(&ssl);
    ZypherTls::free_config(conf);
    (void)lwip_close(fd);
}
