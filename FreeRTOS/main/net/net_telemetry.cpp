/**
 * Plain telemetry transmission.
 *
 * The scheduling rule is in telemetry_rules.*; this file builds the
 * packet and sends it to the locked master or to the peer that just
 * captured or resumed the session.
 */

#include "network_processor.hpp"

#include <cstring>
#include "lwip/sockets.h"

#include "protocol.hpp"
#include "gpio_manager.hpp"
#include "modules/device_module.hpp"
#include "net/telemetry_rules.hpp"

void NetworkProcessor::send_state_telemetry(int sock, const struct sockaddr_in& dst,
                                            uint64_t now_ms,
                                            uint64_t& last_telemetry_sent) {
    // The module keeps its own target across phases, so the LED continues
    // from where it was. Send that retained state at once, before the app
    // starts sending CONTROL frames.
    ZypherProtocol::TelemetryPacket state = {};
    state.uptime_seconds = static_cast<uint32_t>(now_ms / 1000U);
    ZypherModules::active().fill_telemetry(state);
    (void)sendto(sock, &state, sizeof(state), 0,
                 reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
    last_telemetry_sent = now_ms;
}

void NetworkProcessor::maybe_send_telemetry(int sock, uint64_t now_ms,
                                            uint64_t& last_telemetry_sent,
                                            bool& last_reported_button_state) {
    // Telemetry goes only to the locked master, and only in the plain
    // transport (a secure session has its own framed channel).
    if ((m_state.load() != DeviceState::MASTER_CONTROL) ||
        ZypherSession::is_secure_active()) {
        return;
    }
    const bool btn = GpioManager::get_instance().get_button_state();
    if (!ZypherNet::telemetry_due(now_ms, last_telemetry_sent, btn,
                                  last_reported_button_state,
                                  NetConfig::TELEMETRY_INTERVAL_MS)) {
        return;
    }
    last_telemetry_sent = now_ms;
    last_reported_button_state = btn;

    ZypherProtocol::TelemetryPacket pkt = {};
    pkt.uptime_seconds = static_cast<uint32_t>(now_ms / 1000U);
    ZypherModules::active().fill_telemetry(pkt);

    struct sockaddr_in dst = {};
    {
        // Copy the address under the lock so a concurrent revoke cannot
        // clear it mid-send. The lock order stays m_session_mutex only.
        std::lock_guard<std::mutex> lock(m_session_mutex);
        dst = m_master_addr;
    }
    (void)sendto(sock, &pkt, sizeof(pkt), 0,
                 reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
}
