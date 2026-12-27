/**
 * Network engine for the Zypher ESP32-S3 board.
 *
 * Net task runs on core 0 with the LwIP stack and Wi-Fi. It handles plain
 * UDP, discovery and the plain session watchdog. Hardware feedback runs on
 * core 1. Secure sockets and BLE have their own tasks.
 *
 * The implementation lives in network_processor.cpp and in the feature
 * files under net/: discovery, plain session, telemetry and watchdog.
 */

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include "lwip/sockets.h"

#include "session_registry.hpp"
#include "net/discovery_rules.hpp"

/** Protocol tuning constants. */
namespace NetConfig {
    /**
     * @brief Communication watchdog timeout (ms).
     *
     * The master sends CONTROL frames every 80 ms while connected, so a
     * 10 s silence means the link is really gone. This value also decides
     * how long the app waits for the device row to come back after a link
     * loss: a 30 s timeout meant a 30 s wait when RESUME was impossible.
     */
    constexpr uint32_t MASTER_TIMEOUT_MS     = 10000U;
    /**
     * @brief Silence after which a new CAPTURE may take over a session (ms).
     *
     * After a phone reboot, a new app process has no session token, so
     * RESUME cannot work and CAPTURE used to be rejected while a stale
     * session was still marked active. Allowing an authenticated capture
     * over a silent session removes the wait for the watchdog.
     */
    constexpr uint32_t CAPTURE_TAKEOVER_MS   = 2000U;
    /** @brief Frequency of discovery announcements (ms) */
    constexpr uint32_t DISCOVERY_INTERVAL_MS = 3000U;
    /** @brief Frequency of telemetry datagrams (ms) */
    constexpr uint32_t TELEMETRY_INTERVAL_MS = 2000U;
    /** @brief Standard UDP buffer size for IoT payloads */
    constexpr uint16_t RX_BUFFER_SIZE        = 512U;
}

/**
 * @enum DeviceState
 * @brief Discrete operational states for the FSM (Finite State Machine).
 */
enum class DeviceState : uint8_t {
    SEARCHING_WIFI,      /**< Initial state: Waiting for DHCP lease */
    WAITING_FOR_MASTER,  /**< Network ready: Broadcasting discovery packets */
    MASTER_CONTROL       /**< Authenticated: Exclusive session with Android node */
};

/**
 * @class NetworkProcessor
 * @brief Singleton engine coordinating communication and hardware synchronization.
 */
class NetworkProcessor {
public:
    /** @brief Provides thread-safe access to the static instance */
    static NetworkProcessor& get_instance() {
        static NetworkProcessor instance;
        return instance;
    }

    /** @brief Get the current system state (Atomic load) */
    DeviceState get_state() const {
        return m_state.load();
    }

    /** @brief True when both core tasks were created by start_tasks(). */
    bool tasks_created() const { return m_tasks_created.load(); }

    /** @brief Loop counters used by the OTA self-check to see live tasks. */
    uint32_t net_heartbeat() const { return m_net_heartbeat.load(); }
    uint32_t hw_heartbeat() const { return m_hw_heartbeat.load(); }

    /** @brief True once the plain UDP socket is bound and listening. */
    bool udp_ready() const { return m_udp_ready.load(); }

    /** @brief Drop the legacy UDP session when a secure one is authenticated. */
    void revoke_plain_session();

    /** @brief Enter exclusive control for a verified secure master. */
    void enter_secure_control(uint64_t lease_id);

    /** @brief Refresh the FSM watchdog from an authenticated CONTROL frame. */
    void note_secure_activity();

    /** @brief Return to standby breathing when the secure session ends. */
    void leave_secure_control(uint64_t lease_id);

    /**
     * @brief Parallel task deployment.
     * Segregates networking and hardware to different CPU cores to ensure
     * that network heavy processing doesn't degrade visual performance.
     */
    bool start_tasks();

private:
    NetworkProcessor() = default;

    /** @brief Entry point for the networking logic (Core 0) */
    static void net_task_entry(void* pvParameters);

    /** @brief Entry point for hardware patterns (Core 1) */
    static void hardware_task_entry(void* pvParameters);

    /** @brief Core 0: Network Processor (UDP control channel life cycle). */
    void run_net_processor();

    /** @brief Core 1: Hardware UI Task (active module ticks). */
    void run_hardware_diagnostics();

    /** @brief Send a discovery announcement when the interval has passed. */
    void maybe_send_discovery(int sock, uint64_t now_ms, uint64_t& last_discovery_sent);

    /** @brief Send a plain telemetry frame when due. */
    void maybe_send_telemetry(int sock, uint64_t now_ms,
                              uint64_t& last_telemetry_sent,
                              bool& last_reported_button_state);

    /** @brief Send the retained actuator state to one peer. */
    void send_state_telemetry(int sock, const struct sockaddr_in& dst,
                              uint64_t now_ms, uint64_t& last_telemetry_sent);

    /** @brief Drop an abandoned plain session; keeps the lock order. */
    void run_plain_watchdog(uint64_t now_ms);

    /** @brief Handle one inbound datagram (plain UDP session packets). */
    void handle_capture(int sock, const uint8_t* data, size_t len,
                        const struct sockaddr_in& src_addr, uint64_t now_ms,
                        uint64_t& last_telemetry_sent);
    void handle_control(const uint8_t* data, size_t len,
                        const struct sockaddr_in& src_addr, uint64_t now_ms);
    void handle_release(int sock, const uint8_t* data, size_t len,
                        const struct sockaddr_in& src_addr);
    void handle_resume(int sock, const uint8_t* data, size_t len,
                       const struct sockaddr_in& src_addr, uint64_t now_ms,
                       uint64_t& last_telemetry_sent);

    /** @brief Guards all non-atomic session fields touched by both cores */
    std::mutex m_session_mutex;
    /** @brief Shared atomic system state */
    std::atomic<DeviceState> m_state{DeviceState::SEARCHING_WIFI};
    /** @brief Startup and liveness flags for the OTA self-check */
    std::atomic<bool> m_tasks_created{false};
    std::atomic<bool> m_udp_ready{false};
    std::atomic<uint32_t> m_net_heartbeat{0U};
    std::atomic<uint32_t> m_hw_heartbeat{0U};
    /** @brief Destination address of the last authorized Master */
    struct sockaddr_in m_master_addr{};
    /** @brief Plaintext identifier of the session owner */
    char m_locked_master_id[16]{};
    /** @brief Active session token (Challenge-Response result) */
    uint64_t m_session_token = 0U;
    /**
     * @brief Lease of the secure owner shown in MASTER_CONTROL.
     * Guarded by m_session_mutex; see enter_secure_control().
     */
    ZypherSession::SecureControlState m_secure_control;
    /** @brief Current challenge and the previous discovery rounds */
    ZypherNet::ChallengeState m_challenges;
    /** @brief Last activity timestamp for watchdog monitoring */
    std::atomic<uint64_t> m_last_master_activity{0U};
};
