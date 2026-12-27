/**
 * @file frame_handler.hpp
 * @brief All Zypher frame logic in one place.
 *
 * A transport only moves bytes: 4 header bytes, then the payload. This class
 * reads them and decides what to do. So TLS/TCP today and BLE later can share
 * the same session, OTP and OTA code.
 *
 * When a transport creates the handler, it passes a small write function.
 * The handler never talks to a socket by itself.
 */

#pragma once

#include <cstdint>

#include "framing.hpp"
#include "protocol.hpp"
#include "sdkconfig.h"
#include "session_registry.hpp"

/** @brief Login state for one connection. One handler owns one of these. */
struct SessionContext {
    uint64_t nonce = 0U;
    uint64_t token = 0U;
    char master_id[16] = {};
    /** @brief Lease given by SessionRegistry at authentication time. */
    ZypherSession::Lease lease{};
    bool authenticated = false;
    bool otp_consumed = false;
    /** @brief True when the master sent RELEASE (a planned close). */
    bool master_released = false;
    int64_t connected_at_ms = 0;
    int64_t last_auth_activity_ms = 0;
    uint32_t ota_chunks = 0U;
};

enum class FrameAction : uint8_t { CONTINUE, CLOSE };

class FrameHandler {
public:
    /**
     * @brief Write function given by the transport. Sends one full frame.
     * @return false if the link is gone.
     */
    using WriteFn = bool (*)(void* ctx, uint8_t type, const void* payload, uint16_t len);

    /**
     * @param owner_kind Registry owner kind for a secure session.
     * @param allow_admin True only on Wi-Fi/TLS. BLE rejects SET_POLICY and
     *                    OTA frames (OTA runs over Wi-Fi only).
     */
    FrameHandler(WriteFn write, void* write_ctx,
                 ZypherSession::OwnerKind owner_kind, bool allow_admin)
        : m_write(write),
          m_write_ctx(write_ctx),
          m_owner_kind(owner_kind),
          m_allow_admin(allow_admin) {}

    /**
     * @brief New connection: make a session nonce and send SECURE_HELLO.
     * @return false if the hello was not sent.
     */
    bool on_peer_attached();

    /** @brief Handle one full frame. CLOSE ends the session. */
    FrameAction handle_frame(const ZypherFraming::FrameHeader& header, const uint8_t* payload);

    /** @brief Send one TELEMETRY_REPORT frame. */
    bool send_telemetry();

    /** @brief Connection is gone: unlock the plain path, stop a half-done OTA. */
    void on_peer_detached();

    /**
     * @brief Take device ownership for this connection.
     *
     * The claim is done here, together with storing the same token and
     * master id, so the active owner and the stored credentials cannot
     * diverge. A secure takeover is serialized against plain CONTROL by
     * the registry control gate.
     *
     * @return false if the device is already owned or the claim failed.
     */
    bool authenticate(ZypherSession::OwnerKind kind, uint64_t token,
                      const uint8_t master_id[16]);

    const SessionContext& session() const { return m_ctx; }

private:
    /** @brief True only while this connection is the valid device owner. */
    bool owns_device() const;

    FrameAction handle_otp_capture(const ZypherFraming::FrameHeader& header,
                                   const uint8_t* payload);
    FrameAction handle_control(const ZypherFraming::FrameHeader& header,
                               const uint8_t* payload);
    FrameAction handle_release(const ZypherFraming::FrameHeader& header,
                               const uint8_t* payload);
    FrameAction handle_set_policy(const ZypherFraming::FrameHeader& header,
                                  const uint8_t* payload);
#if CONFIG_ZYPHER_OTA_ENABLE
    FrameAction handle_ota_begin(const ZypherFraming::FrameHeader& header,
                                 const uint8_t* payload);
    FrameAction handle_ota_data(const ZypherFraming::FrameHeader& header,
                                const uint8_t* payload);
    FrameAction handle_ota_end(const ZypherFraming::FrameHeader& header,
                               const uint8_t* payload);
    void send_ota_status(uint8_t status, uint32_t written, uint8_t error);
#endif

    bool send(uint8_t type, const void* payload, uint16_t len) {
        return (m_write != nullptr) && m_write(m_write_ctx, type, payload, len);
    }

    /** @brief Reject an admin frame on a transport that does not allow it. */
    FrameAction reject_admin(uint8_t type);

    WriteFn m_write;
    void* m_write_ctx;
    ZypherSession::OwnerKind m_owner_kind;
    bool m_allow_admin = false;
    bool m_admin_warned = false;
    SessionContext m_ctx;
};
