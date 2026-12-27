/**
 * @file watchdog_policy.hpp
 * @brief Small pure rules shared by the session watchdog code.
 */

#pragma once

#include <cstdint>

namespace ZypherSafety {

/**
 * Decide if the plain UDP session watchdog should drop the session.
 *
 * A secure lease (TLS/BLE) owns the device while it is active. A TLS OTA
 * upload can run longer than the 10 s plain timeout without sending any
 * plain CONTROL frame, so the plain watchdog must stay quiet then. Only a
 * plain session with no secure owner is timed out.
 */
inline bool plain_watchdog_expired(bool secure_active,
                                   bool in_plain_control,
                                   uint64_t now_ms,
                                   uint64_t last_activity_ms,
                                   uint64_t timeout_ms) {
    if (secure_active || !in_plain_control) {
        return false;
    }
    if (now_ms < last_activity_ms) {
        return false;
    }
    return (now_ms - last_activity_ms) >= timeout_ms;
}

} // namespace ZypherSafety
