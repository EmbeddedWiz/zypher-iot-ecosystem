/**
 * @file plain_session_rules.cpp
 * @brief Implementation of the plain UDP session rules.
 */

#include "net/plain_session_rules.hpp"

namespace ZypherNet {

bool capture_allowed(bool secure_active,
                     bool allow_plain,
                     bool waiting_for_master,
                     bool in_plain_control,
                     uint64_t now_ms,
                     uint64_t last_activity_ms,
                     uint64_t takeover_ms) {
    if (secure_active || !allow_plain) {
        return false;
    }
    if (waiting_for_master) {
        return true;
    }
    // A stale session that is still "active" blocks a fresh capture. Allow
    // the takeover only after the old master went silent: an authenticated
    // capture is always checked against the PSK by the caller.
    return in_plain_control && ((now_ms - last_activity_ms) >= takeover_ms);
}

bool control_allowed(bool secure_active,
                     bool in_plain_control,
                     uint64_t packet_token,
                     uint64_t session_token,
                     bool same_ip,
                     bool same_master_id) {
    return !secure_active && in_plain_control &&
           (packet_token == session_token) &&
           same_ip && same_master_id;
}

bool release_allowed(bool secure_active,
                     bool in_plain_control,
                     uint64_t packet_token,
                     uint64_t session_token,
                     bool same_ip,
                     bool same_master_id) {
    return control_allowed(secure_active, in_plain_control, packet_token,
                           session_token, same_ip, same_master_id);
}

bool resume_allowed(bool secure_active,
                    bool allow_plain,
                    bool in_plain_control,
                    uint64_t packet_token,
                    uint64_t session_token,
                    bool same_master_id) {
    // No silence requirement: the session token and the master id already
    // prove ownership. A short idle gate used to reject a fast retry.
    return !secure_active && allow_plain && in_plain_control &&
           (packet_token == session_token) && same_master_id;
}

} // namespace ZypherNet
