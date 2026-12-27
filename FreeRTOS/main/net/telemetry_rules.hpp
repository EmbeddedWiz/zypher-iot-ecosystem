/**
 * @file telemetry_rules.hpp
 * @brief Pure scheduling rule for plain telemetry frames.
 */

#pragma once

#include <cstdint>

namespace ZypherNet {

/**
 * @brief Decide if a telemetry frame is due now.
 *
 * Telemetry is sent every @p interval_ms, or at once when the button state
 * changed since the last frame.
 */
bool telemetry_due(uint64_t now_ms,
                   uint64_t last_sent_ms,
                   bool button,
                   bool last_button,
                   uint64_t interval_ms);

} // namespace ZypherNet
