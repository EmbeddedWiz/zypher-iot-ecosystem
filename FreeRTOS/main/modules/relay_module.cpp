/**
 * @file relay_module.cpp
 * @brief Example relay personality (see relay_module.hpp).
 *
 * GPIO 4 is the relay coil pin. It is already configured as an output by
 * GpioManager::initialize(), so the module only toggles the level.
 */

#include "modules/relay_module.hpp"

#include "driver/gpio.h"
#include "gpio_manager.hpp"
#include "temp_sensor_manager.hpp"

namespace {
constexpr gpio_num_t kRelayGpio = GPIO_NUM_4;
/** @brief Standby: status LED blinks once a second. */
constexpr uint32_t kBlinkPeriodMs = 1000U;
constexpr uint32_t kBlinkOnMs = 100U;
} // namespace

void RelayModule::begin() {
    m_relay_on = false;
    m_phase = ZypherModules::Phase::SEARCHING;
    m_phase_ms = 0U;
    (void)gpio_set_level(kRelayGpio, 0);
    GpioManager::get_instance().set_status_led(false);
}

void RelayModule::on_control(const ZypherProtocol::ControlPacket& command) {
    m_relay_on = (command.status_led != 0U);
    (void)gpio_set_level(kRelayGpio, m_relay_on ? 1 : 0);
}

void RelayModule::update(ZypherModules::Phase phase, uint32_t elapsed_ms) {
    if (phase != m_phase) {
        m_phase = phase;
        m_phase_ms = 0U;
    }
    m_phase_ms += elapsed_ms;

    switch (phase) {
        case ZypherModules::Phase::SEARCHING: {
            // Fast heartbeat while there is no link.
            const bool on = (m_phase_ms % 500U) < 50U;
            GpioManager::get_instance().set_status_led(on);
            break;
        }
        case ZypherModules::Phase::STANDBY: {
            // Online, no master: a slow blink.
            const bool on = (m_phase_ms % kBlinkPeriodMs) < kBlinkOnMs;
            GpioManager::get_instance().set_status_led(on);
            break;
        }
        case ZypherModules::Phase::CONTROLLED:
            GpioManager::get_instance().set_status_led(m_relay_on);
            break;
        default:
            break;
    }
}

void RelayModule::fill_telemetry(ZypherProtocol::TelemetryPacket& packet) const {
    packet.button_state = GpioManager::get_instance().get_button_state() ? 1U : 0U;
    packet.cpu_temperature = TempSensorManager::get_instance().read_temperature();
    packet.core_0_load = 15U;
    packet.core_1_load = 5U;
    // The relay keeps its last state across link loss; report it so the
    // Android UI can restore the toggle before it starts sending CONTROL.
    packet.status_led = m_relay_on ? 1U : 0U;
    packet.led_r = 0U;
    packet.led_g = 0U;
    packet.led_b = 0U;
}
