/**
 * @file plain_session_rules.hpp
 * @brief Pure authorization rules for the plain UDP session.
 *
 * NetworkProcessor takes the control gate and the session mutex around
 * these checks. Keeping the conditions as plain functions lets host tests
 * pin the current decisions before the network code is split into files.
 */

#pragma once

#include <cstdint>

namespace ZypherNet {

/** Accept a CAPTURE when the device is free or the old master is silent. */
bool capture_allowed(bool secure_active,
                     bool allow_plain,
                     bool waiting_for_master,
                     bool in_plain_control,
                     uint64_t now_ms,
                     uint64_t last_activity_ms,
                     uint64_t takeover_ms);

/** Authorize a CONTROL frame from the current plain owner. */
bool control_allowed(bool secure_active,
                     bool in_plain_control,
                     uint64_t packet_token,
                     uint64_t session_token,
                     bool same_ip,
                     bool same_master_id);

/** Authorize a RELEASE frame from the current plain owner. */
bool release_allowed(bool secure_active,
                     bool in_plain_control,
                     uint64_t packet_token,
                     uint64_t session_token,
                     bool same_ip,
                     bool same_master_id);

/** Authorize a RESUME frame: token and master id must match, IP may change. */
bool resume_allowed(bool secure_active,
                    bool allow_plain,
                    bool in_plain_control,
                    uint64_t packet_token,
                    uint64_t session_token,
                    bool same_master_id);

} // namespace ZypherNet
