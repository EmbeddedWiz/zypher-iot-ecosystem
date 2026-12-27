/**
 * @file tls_tcp_server.hpp
 * @brief TLS 1.2/1.3 over TCP listener for the Zypher slave.
 *
 * Lifecycle:
 *   start(port)  -> spawns "tls_tcp_task" pinned to core 0 (Wi-Fi task core)
 *   accept       -> only one secure session at a time
 *   handshake    -> server certificate from CredentialStore
 *   SECURE_HELLO -> fresh session nonce for the OTP signature
 *   OTP_CAPTURE  -> ECDSA P-256 check against the pinned master key;
 *                   success mints a session token and disables plain UDP
 *   frame loop   -> CONTROL / TELEMETRY / RELEASE / SET_POLICY, all but the
 *                   first two gated on the authenticated token
 *
 * Without a valid OTP the connection stays read-only and is closed after
 * kAuthDeadlineMs, so `openssl s_client -tls1_3` can still inspect the handshake.
 */

#pragma once

#include <atomic>
#include <cstdint>

class TlsTcpServer {
public:
    static TlsTcpServer& get_instance() {
        static TlsTcpServer instance;
        return instance;
    }

    /**
     * @brief Bind the listener and spawn the worker task.
     * @return false when the socket could not be created/bound.
     */
    bool start(uint16_t port);

    /** @brief True while a TLS client connection is being served. */
    bool has_client() const { return m_client_active.load(); }

    /** @brief True once the listen socket is bound and accepting. */
    bool is_listening() const { return m_listening.load(); }

private:
    TlsTcpServer() = default;

    static void task_entry(void* arg);
    void run(uint16_t port);
    void serve_client(int fd, const struct sockaddr_in& peer);

    std::atomic<bool> m_client_active{false};
    std::atomic<bool> m_listening{false};
};
