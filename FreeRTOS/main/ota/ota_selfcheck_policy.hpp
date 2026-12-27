/**
 * @file ota_selfcheck_policy.hpp
 * @brief Pure decision logic for the post-boot OTA self-check.
 *
 * A new OTA image stays unconfirmed for a fixed window after boot. The
 * decision is taken only after the window has elapsed, so a power cut or a
 * reset during the window leaves the image unconfirmed and the bootloader
 * rolls back to the previous image.
 */

#pragma once

#include <cstdint>

namespace ZypherOta {

/** @brief Snapshot of the self-check inputs. */
struct SelfCheckInput {
    bool nvs_ok = false;        /**< NVS write/read round trip works */
    bool core_tasks_ok = false; /**< net and hardware task loops are alive */
    bool udp_ok = false;        /**< plain UDP socket is bound */
    bool tls_ok = true;         /**< TLS listener ready; true when not built */
    bool ble_ok = true;         /**< BLE host synced and advertising; true when not built */
    bool forced_fail = false;   /**< test hook: fail on purpose */
    uint32_t elapsed_ms = 0U;   /**< time since the self-check started */
    uint32_t window_ms = 0U;    /**< time the image stays unconfirmed */
};

/** @brief Result of one self-check evaluation. */
enum class SelfCheckDecision : uint8_t {
    WAIT,    /**< window still open or checks not done yet */
    CONFIRM, /**< all checks passed after the window: mark image valid */
    FAIL     /**< forced failure or a check still missing after the window */
};

/** @brief True when every required check passed. */
inline bool self_check_conditions_ok(const SelfCheckInput& in) {
    return in.nvs_ok && in.core_tasks_ok && in.udp_ok && in.tls_ok && in.ble_ok;
}

/** @brief Evaluate the self-check state machine. */
inline SelfCheckDecision evaluate_self_check(const SelfCheckInput& in) {
    if (in.forced_fail) {
        return SelfCheckDecision::FAIL;
    }
    if (in.elapsed_ms < in.window_ms) {
        return SelfCheckDecision::WAIT;
    }
    return self_check_conditions_ok(in) ? SelfCheckDecision::CONFIRM
                                        : SelfCheckDecision::FAIL;
}

} // namespace ZypherOta
