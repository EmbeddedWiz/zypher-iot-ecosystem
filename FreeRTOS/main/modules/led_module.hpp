/**
 * @file led_module.hpp
 * @brief Reference module: WS2812 RGB LED plus the status LED.
 */

#pragma once

#include <cstdint>
#include <mutex>

#include "modules/device_module.hpp"

/** @class LedModule - RGB light node, the default hardware personality. */
class LedModule final : public ZypherModules::DeviceModule {
public:
    static LedModule& instance() {
        static LedModule module;
        return module;
    }

    ZypherModules::DeviceType device_type() const override {
        return ZypherModules::DeviceType::LED_CONTROLLER;
    }
    const char* service_class() const override { return "LED_SYSTEM"; }
    void begin() override;
    void on_control(const ZypherProtocol::ControlPacket& command) override;
    void update(ZypherModules::Phase phase, uint32_t elapsed_ms) override;
    void fill_telemetry(ZypherProtocol::TelemetryPacket& packet) const override;

private:
    LedModule() = default;

    /** @brief Move one channel toward its target; the gap shrinks ~6x per step. */
    static uint8_t approach(uint8_t current, uint8_t target);

    mutable std::mutex m_mutex;
    uint8_t m_target_r{0U};
    uint8_t m_target_g{0U};
    uint8_t m_target_b{0U};
    bool m_status_led{false};
    bool m_controlled{false};

    // Animation state, touched only by the hardware task.
    ZypherModules::Phase m_phase{ZypherModules::Phase::SEARCHING};
    uint32_t m_phase_ms{0U};
    uint32_t m_fade_ms{0U};
    uint8_t m_cur_r{0U};
    uint8_t m_cur_g{0U};
    uint8_t m_cur_b{0U};
};
