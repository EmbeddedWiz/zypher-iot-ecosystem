/**
 * @file led_module.cpp
 * @brief LED patterns moved out of NetworkProcessor.
 *
 * The RGB channel always follows the last CONTROL command, in every phase.
 * Losing the link must not repaint the actuator: after a timeout the device
 * keeps the last color (0 if no master has connected yet). Connectivity is
 * shown only on the separate status LED:
 *  - searching: 70 ms flash every 3 s;
 *  - standby:   100 ms blink every 2 s;
 *  - controlled: status LED follows the CONTROL status bit.
 *
 * With CONFIG_ZYPHER_LED_IDLE_PATTERNS the old idle feedback comes back on
 * the RGB LED while no master is in control:
 *  - no Wi-Fi:    short blue flash (70 ms) every 3 s;
 *  - no master:   smooth blue breathing.
 */

#include "modules/led_module.hpp"

#include <algorithm>

#include "gpio_manager.hpp"
#include "temp_sensor_manager.hpp"

namespace {
/** @brief Searching: on-time of the heartbeat inside a 3 s cycle. */
constexpr uint32_t kHeartbeatOnMs = 70U;
constexpr uint32_t kHeartbeatPeriodMs = 3000U;
/** @brief Standby: slow status-LED blink. */
constexpr uint32_t kStandbyBlinkOnMs = 100U;
constexpr uint32_t kStandbyBlinkPeriodMs = 2000U;
/** @brief Controlled: fade step period. */
constexpr uint32_t kFadeStepMs = 25U;
#if CONFIG_ZYPHER_LED_IDLE_PATTERNS
/** @brief Idle patterns: blue flash without Wi-Fi, blue breathing in standby. */
constexpr uint8_t kIdleFlashBlue = 100U;
constexpr uint32_t kBreathStepMs = 30U;
constexpr uint32_t kBreathHalfPeriodMs = 3000U;
constexpr float kBreathMaxBrightness = 40.0f;
#endif
} // namespace

void LedModule::begin() {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_target_r = 0U;
        m_target_g = 0U;
        m_target_b = 0U;
        m_status_led = false;
        m_controlled = false;
    }
    m_cur_r = 0U;
    m_cur_g = 0U;
    m_cur_b = 0U;
    m_phase = ZypherModules::Phase::SEARCHING;
    m_phase_ms = 0U;
    m_fade_ms = 0U;

    GpioManager::get_instance().set_status_led(false);
    GpioManager::get_instance().set_rgb_led(0U, 0U, 0U);
}

void LedModule::on_control(const ZypherProtocol::ControlPacket& command) {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_target_r = command.led_r;
        m_target_g = command.led_g;
        m_target_b = command.led_b;
        m_status_led = (command.status_led != 0U);
        m_controlled = true;
    }
    // The fixed LED answers at once; the RGB channel fades in update().
    GpioManager::get_instance().set_status_led(m_status_led);
}

uint8_t LedModule::approach(uint8_t current, uint8_t target) {
    if (current == target) {
        return current;
    }
    if (current < target) {
        const uint8_t delta = static_cast<uint8_t>((target - current) / 6U);
        const uint8_t step = (delta == 0U) ? 1U : delta;
        return static_cast<uint8_t>(std::min<uint16_t>(
            target, static_cast<uint16_t>(current) + step));
    }
    const uint8_t delta = static_cast<uint8_t>((current - target) / 6U);
    const uint8_t step = (delta == 0U) ? 1U : delta;
    return static_cast<uint8_t>(std::max<int16_t>(
        target, static_cast<int16_t>(current) - step));
}

void LedModule::update(ZypherModules::Phase phase, uint32_t elapsed_ms) {
    if (phase != m_phase) {
        m_phase = phase;
        m_phase_ms = 0U;
    }
    m_phase_ms += elapsed_ms;

    // Idle patterns run only until the first CONTROL from a master. After
    // that the RGB LED keeps the color that Android has set.
    bool controlled = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        controlled = m_controlled;
    }
#if CONFIG_ZYPHER_LED_IDLE_PATTERNS
    if (!controlled && (phase == ZypherModules::Phase::SEARCHING)) {
        const bool flash = (m_phase_ms % kHeartbeatPeriodMs) < kHeartbeatOnMs;
        const uint8_t blue =
            flash ? GpioManager::perceptual_for_duty(kIdleFlashBlue) : 0U;
        GpioManager::get_instance().set_status_led(flash);
        GpioManager::get_instance().set_rgb_led(0U, 0U, blue);
        m_cur_r = 0U;
        m_cur_g = 0U;
        m_cur_b = blue;
        return;
    }
    if (!controlled && (phase == ZypherModules::Phase::STANDBY)) {
        // Smooth triangle wave 0 -> max -> 0, one full breath per 6 s.
        // The reverse gamma curve keeps all 0..40 duty steps visible.
        const uint32_t half_steps = kBreathHalfPeriodMs / kBreathStepMs;
        const uint32_t step = (m_phase_ms / kBreathStepMs) % (2U * half_steps);
        const float progress = static_cast<float>(step % half_steps) /
                               static_cast<float>(half_steps);
        const float alpha = (step >= half_steps) ? (1.0f - progress) : progress;
        const uint8_t duty = static_cast<uint8_t>(alpha * kBreathMaxBrightness);
        const uint8_t blue = GpioManager::perceptual_for_duty(duty);
        GpioManager::get_instance().set_status_led(false);
        GpioManager::get_instance().set_rgb_led(0U, 0U, blue);
        m_cur_r = 0U;
        m_cur_g = 0U;
        m_cur_b = blue;
        return;
    }
#endif

    // The RGB channel is owned by the last CONTROL command in every phase.
    // A lost link repaints only the status LED, not the RGB output.
    uint8_t target_r = 0U;
    uint8_t target_g = 0U;
    uint8_t target_b = 0U;
    bool status_led = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        target_r = m_target_r;
        target_g = m_target_g;
        target_b = m_target_b;
        status_led = m_status_led;
    }

    m_fade_ms += elapsed_ms;
    if (m_fade_ms >= kFadeStepMs) {
        m_fade_ms = 0U;
        m_cur_r = approach(m_cur_r, target_r);
        m_cur_g = approach(m_cur_g, target_g);
        m_cur_b = approach(m_cur_b, target_b);
        GpioManager::get_instance().set_rgb_led(m_cur_r, m_cur_g, m_cur_b);
    }

    switch (phase) {
        case ZypherModules::Phase::SEARCHING:
            GpioManager::get_instance().set_status_led(
                (m_phase_ms % kHeartbeatPeriodMs) < kHeartbeatOnMs);
            break;
        case ZypherModules::Phase::STANDBY:
            GpioManager::get_instance().set_status_led(
                (m_phase_ms % kStandbyBlinkPeriodMs) < kStandbyBlinkOnMs);
            break;
        case ZypherModules::Phase::CONTROLLED:
            GpioManager::get_instance().set_status_led(status_led);
            break;
        default:
            break;
    }
}

void LedModule::fill_telemetry(ZypherProtocol::TelemetryPacket& packet) const {
    packet.button_state = GpioManager::get_instance().get_button_state() ? 1U : 0U;
    packet.cpu_temperature = TempSensorManager::get_instance().read_temperature();
    packet.core_0_load = 15U; // Demo values, as before the module split
    packet.core_1_load = 5U;

    std::lock_guard<std::mutex> lock(m_mutex);
    packet.status_led = m_status_led ? 1U : 0U;
    packet.led_r = m_target_r;
    packet.led_g = m_target_g;
    packet.led_b = m_target_b;
}
