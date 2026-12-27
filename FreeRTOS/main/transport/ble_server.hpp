/**
 * @file ble_server.hpp
 * @brief NimBLE GATT server for the BLE transport.
 *
 * One GATT service exposes two independent frame streams:
 *  - plain pair (RX/TX): no pairing, the peer authenticates with the
 *    legacy PSK challenge like plain UDP;
 *  - secure pair (RX/TX): the link must be encrypted (Just Works bonding),
 *    the peer then authenticates with OTP like the TLS session.
 *
 * The server only moves bytes and reports link state. Session logic lives
 * in BlePlainSession and BleSecureSession.
 *
 * GAP and GATT operations are only executed in the NimBLE host task. Other
 * tasks post commands to a small queue; the queue event runs in the host
 * task after the current callback finishes.
 */

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "frame_assembler.hpp"

struct ble_gap_event;
struct ble_gatt_access_ctxt;

namespace ZypherBle {

/** Called when the central enables notifications on a TX characteristic. */
void on_plain_subscribed();
void on_secure_subscribed();

/** Called when a central connects. */
void on_plain_link_up();
void on_secure_link_up();

/** Called when the link is gone (disconnect or link loss). */
void on_plain_link_down();
void on_secure_link_down();

struct BleServerHooks;
struct HostCmd;

class BleServer {
public:
    static BleServer& get_instance();

    /** @brief Initialise NimBLE, register the GATT service and advertise. */
    bool start();

    /**
     * @brief Turn advertising on or off (radio power policy).
     *
     * The request is queued for the NimBLE host task. A false result means
     * the request could not be queued, not that advertising already changed.
     */
    bool set_advertising(bool on);

    bool link_up() const { return m_link_up.load(); }

    /** @brief True when the NimBLE host is synced and advertising started. */
    bool is_ready() const { return m_started.load() && m_host_ready.load(); }

    /**
     * @brief Queue framed bytes as notifications, split by MTU.
     *
     * The bytes are copied, so the caller may reuse its buffer. A failure
     * while sending a later fragment closes the link so both sides restart
     * from a clean stream state.
     */
    bool notify_plain(const uint8_t* frame, size_t len);
    bool notify_secure(const uint8_t* frame, size_t len);

    bool plain_subscribed() const { return m_plain_subscribed.load(); }
    bool secure_subscribed() const { return m_secure_subscribed.load(); }
    bool secure_encrypted() const { return m_encrypted.load(); }

    /** @brief Ask the NimBLE host task to terminate the current link. */
    void disconnect();
    uint16_t mtu() const { return m_mtu.load(); }

private:
    BleServer() = default;

    friend struct BleServerHooks;

    int handle_access(uint16_t conn_handle, uint16_t attr_handle,
                      ble_gatt_access_ctxt* ctxt);
    int handle_gap_event(ble_gap_event* event);
    void handle_sync();
    void handle_reset(int reason);
    void handle_connect(uint16_t conn_handle);
    void handle_disconnect();
    void handle_subscribe(const ble_gap_event& event);
    void clear_link_state();
    bool start_advertising();
    bool notify(uint16_t val_handle, const uint8_t* frame, size_t len);
    void drain_host_cmds();
    void process_host_cmd(HostCmd* cmd);
    void handle_plain_write(const uint8_t* data, size_t len);
    void handle_secure_write(const uint8_t* data, size_t len);
    void dispatch_plain(const ZypherFraming::FrameHeader& header, const uint8_t* payload);
    void dispatch_secure(const ZypherFraming::FrameHeader& header, const uint8_t* payload);

    std::atomic<bool> m_started{false};
    std::atomic<bool> m_synced{false};
    std::atomic<bool> m_host_ready{false};
    std::atomic<bool> m_adv_wanted{true};
    std::atomic<bool> m_link_up{false};
    std::atomic<uint16_t> m_conn_handle{0xFFFFU};
    std::atomic<uint16_t> m_mtu{23U};
    std::atomic<bool> m_plain_subscribed{false};
    std::atomic<bool> m_secure_subscribed{false};
    std::atomic<bool> m_encrypted{false};

    // Touched only from the NimBLE host task (access callback, GAP events).
    ZypherFraming::FrameAssembler m_plain_asm;
    ZypherFraming::FrameAssembler m_secure_asm;
    uint8_t m_write_buf[600] = {};
    uint8_t m_payload[ZypherFraming::MAX_PAYLOAD] = {};
};

} // namespace ZypherBle
