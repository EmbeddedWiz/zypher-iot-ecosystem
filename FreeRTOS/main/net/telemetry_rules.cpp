/**
 * @file telemetry_rules.cpp
 * @brief Implementation of the plain telemetry scheduling rule.
 */

#include "net/telemetry_rules.hpp"

namespace ZypherNet {

bool telemetry_due(uint64_t now_ms,
                   uint64_t last_sent_ms,
                   bool button,
                   bool last_button,
                   uint64_t interval_ms) {
    return ((now_ms - last_sent_ms) >= interval_ms) || (button != last_button);
}

} // namespace ZypherNet
