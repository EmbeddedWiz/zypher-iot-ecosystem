/**
 * Plain UDP session packets: CAPTURE, CONTROL, RELEASE and RESUME.
 *
 * The authorization rules are in plain_session_rules.*; this file applies
 * them under the fixed lock order control_gate -> m_session_mutex and
 * talks to the radio policy and the active module.
 */

#include "network_processor.hpp"

#include <cstring>
#include <mutex>
#include "esp_log.h"
#include "lwip/sockets.h"

#include "protocol.hpp"
#include "policy_store.hpp"
#include "plain_session_id.hpp"
#include "modules/device_module.hpp"
#if CONFIG_ZYPHER_ENABLE_BLE
#include "radio_policy.hpp"
#endif
#include "net/plain_session_rules.hpp"

namespace {

/**
 * @brief Compare two IPv4 peers by address only.
 * The source port of a Master is ephemeral, so it must not be part
 * of the session identity check.
 */
bool same_master_ip(const struct sockaddr_in& lhs, const struct sockaddr_in& rhs) {
    return lhs.sin_addr.s_addr == rhs.sin_addr.s_addr;
}

} // namespace

void NetworkProcessor::handle_capture(int sock, const uint8_t* data, size_t len,
                                      const struct sockaddr_in& src_addr, uint64_t now_ms,
                                      uint64_t& last_telemetry_sent) {
    if (len < sizeof(ZypherProtocol::CapturePacket)) {
        return;
    }
    ZypherProtocol::CapturePacket cap{};
    std::memcpy(&cap, data, sizeof(cap));

    bool accepted = false;
    {
        // Check and state change happen under the same gate as a secure
        // claim, so a TLS/BLE owner cannot be overwritten by a concurrent
        // CAPTURE.
        std::lock_guard<std::mutex> gate(
            ZypherSession::SessionRegistry::instance().control_gate());

        const DeviceState state = m_state.load();
        if (ZypherSession::is_secure_active()) {
            ESP_LOGW("NET_CORE", "Capture rejected: secure session active.");
        } else if (!PolicyStore::get_instance().get().allow_plain) {
            ESP_LOGW("NET_CORE", "Capture rejected: plain UDP disabled by policy.");
        } else if (!ZypherNet::capture_allowed(
                       false, true,
                       state == DeviceState::WAITING_FOR_MASTER,
                       state == DeviceState::MASTER_CONTROL,
                       now_ms, m_last_master_activity.load(),
                       NetConfig::CAPTURE_TAKEOVER_MS)) {
            // A stale session that is still "active" blocks a fresh capture.
            // Allow the takeover only after the old master went silent: an
            // authenticated capture is always checked against the PSK below.
            ESP_LOGW("NET_CORE", "Capture rejected: session already active.");
        } else {
            // Accept the current challenge or the two previous ones: the
            // app freezes its nonce while it thinks the session is up, so
            // a fast retry may carry a value from an earlier discovery round.
            if (ZypherNet::challenge_response_valid(m_challenges,
                                                    cap.challenge_response,
                                                    ZypherProtocol::PRE_SHARED_SECRET)) {
                {
                    std::lock_guard<std::mutex> lock(m_session_mutex);
                    m_state.store(DeviceState::MASTER_CONTROL);
                    m_session_token = cap.challenge_response;
                    m_master_addr = src_addr;
                    ZypherPlain::copy_master_id(m_locked_master_id, cap.master_id);
                    m_last_master_activity.store(now_ms);
                }
                accepted = true;
#if CONFIG_ZYPHER_ENABLE_BLE
                ZypherRadio::RadioPolicy::get_instance().on_session_established(
                    ZypherRadio::Channel::WIFI);
#endif
            } else {
                ESP_LOGW("NET_CORE", "Capture rejected: invalid challenge response.");
            }
        }
    }

    if (accepted) {
        // Send positive handshake ACK
        uint8_t ack_pkt[1] = { static_cast<uint8_t>(ZypherProtocol::PacketType::CAPTURE_ACK) };
        (void)sendto(sock, ack_pkt, 1, 0,
                     reinterpret_cast<const struct sockaddr*>(&src_addr), sizeof(src_addr));
        send_state_telemetry(sock, src_addr, now_ms, last_telemetry_sent);
        ESP_LOGI("NET_CORE", "Exclusive control granted.");
    }
}

void NetworkProcessor::handle_control(const uint8_t* data, size_t len,
                                      const struct sockaddr_in& src_addr, uint64_t now_ms) {
    if (len < sizeof(ZypherProtocol::ControlPacket)) {
        return;
    }
    ZypherProtocol::ControlPacket ctrl{};
    std::memcpy(&ctrl, data, sizeof(ctrl));

    // Hold the control gate across check AND apply. A secure claim takes the
    // same gate, so a plain command accepted before the takeover is applied
    // strictly before the lease is granted; after it, the secure owner wins
    // and this command is rejected.
    std::lock_guard<std::mutex> gate(
        ZypherSession::SessionRegistry::instance().control_gate());

    bool authorized = false;
    {
        std::lock_guard<std::mutex> lock(m_session_mutex);
        if (!ZypherSession::is_secure_active()) {
            const bool same_ip = same_master_ip(src_addr, m_master_addr);
            const bool same_id =
                ZypherPlain::master_id_equal(ctrl.master_id, m_locked_master_id);
            authorized = ZypherNet::control_allowed(
                false, m_state.load() == DeviceState::MASTER_CONTROL,
                ctrl.session_token, m_session_token, same_ip, same_id);
        }
        if (authorized) {
            m_last_master_activity.store(now_ms);
        }
    }

    if (authorized) {
        // The active module applies the command: the LED module fades to the
        // target color, the relay module switches its output.
        ZypherModules::active().on_control(ctrl);
    } else {
        ESP_LOGW("NET_CORE", "Rejected unauthorized control packet.");
    }
}

void NetworkProcessor::handle_release(int sock, const uint8_t* data, size_t len,
                                      const struct sockaddr_in& src_addr) {
    if (len < sizeof(ZypherProtocol::ReleasePacket)) {
        return;
    }
    ZypherProtocol::ReleasePacket release{};
    std::memcpy(&release, data, sizeof(release));

    bool authorized = false;
    {
        std::lock_guard<std::mutex> gate(
            ZypherSession::SessionRegistry::instance().control_gate());
        {
            std::lock_guard<std::mutex> lock(m_session_mutex);
            if (!ZypherSession::is_secure_active()) {
                const bool same_ip = same_master_ip(src_addr, m_master_addr);
                const bool same_id =
                    ZypherPlain::master_id_equal(release.master_id, m_locked_master_id);
                authorized = ZypherNet::release_allowed(
                    false, m_state.load() == DeviceState::MASTER_CONTROL,
                    release.session_token, m_session_token, same_ip, same_id);
                if (authorized) {
                    m_state.store(DeviceState::WAITING_FOR_MASTER);
                    m_session_token = 0U;
                    std::memset(m_locked_master_id, 0, sizeof(m_locked_master_id));
                }
            }
        }
        if (authorized) {
#if CONFIG_ZYPHER_ENABLE_BLE
            ZypherRadio::RadioPolicy::get_instance().on_session_released(
                ZypherRadio::Channel::WIFI, true);
#endif
        }
    }

    if (authorized) {
        uint8_t ack_pkt[1] = { static_cast<uint8_t>(ZypherProtocol::PacketType::RELEASE_ACK) };
        (void)sendto(sock, ack_pkt, 1, 0,
                     reinterpret_cast<const struct sockaddr*>(&src_addr), sizeof(src_addr));
        ESP_LOGI("NET_CORE", "Session closed by Master request.");
    } else {
        ESP_LOGW("NET_CORE", "Rejected unauthorized release packet.");
    }
}

void NetworkProcessor::handle_resume(int sock, const uint8_t* data, size_t len,
                                     const struct sockaddr_in& src_addr, uint64_t now_ms,
                                     uint64_t& last_telemetry_sent) {
    if (len < sizeof(ZypherProtocol::ResumePacket)) {
        return;
    }
    ZypherProtocol::ResumePacket resume{};
    std::memcpy(&resume, data, sizeof(resume));

    bool resumed = false;
    {
        std::lock_guard<std::mutex> gate(
            ZypherSession::SessionRegistry::instance().control_gate());
        {
            std::lock_guard<std::mutex> lock(m_session_mutex);
            // No silence requirement: the session token and the master id
            // already prove ownership. A short idle gate used to reject a
            // fast retry, and CAPTURE was rejected too, so the phone had to
            // wait for the session watchdog.
            if (!ZypherSession::is_secure_active()) {
                const bool same_id =
                    ZypherPlain::master_id_equal(resume.master_id, m_locked_master_id);
                resumed = ZypherNet::resume_allowed(
                    false, PolicyStore::get_instance().get().allow_plain,
                    m_state.load() == DeviceState::MASTER_CONTROL,
                    resume.session_token, m_session_token, same_id);
            }
            if (resumed) {
                // The same owner came back from a new address.
                m_master_addr = src_addr;
                m_last_master_activity.store(now_ms);
            }
        }
        if (resumed) {
#if CONFIG_ZYPHER_ENABLE_BLE
            ZypherRadio::RadioPolicy::get_instance().on_session_established(
                ZypherRadio::Channel::WIFI);
#endif
        }
    }

    if (resumed) {
        uint8_t ack_pkt[1] = { static_cast<uint8_t>(ZypherProtocol::PacketType::CAPTURE_ACK) };
        (void)sendto(sock, ack_pkt, 1, 0,
                     reinterpret_cast<const struct sockaddr*>(&src_addr), sizeof(src_addr));
        send_state_telemetry(sock, src_addr, now_ms, last_telemetry_sent);
        ESP_LOGI("NET_CORE", "Session resumed by the same master.");
    } else {
        ESP_LOGW("NET_CORE", "Resume rejected: token, owner or idle check failed.");
    }
}
