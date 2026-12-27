/**
 * @file relay_module.hpp
 * @brief Example second personality: one relay on GPIO 4.
 *
 * It is not selected by default. The file exists to show that a new device
 * type only implements this interface; sessions, OTP, OTA and discovery stay
 * untouched. The CONTROL status_led field drives the relay, the RGB fields
 * are ignored. Build with CONFIG_ZYPHER_DEVICE_MODULE_RELAY to enable.
 */

#pragma once

#include "modules/device_module.hpp"

/** @class RelayModule - single relay plus the status LED. */
class RelayModule final : public ZypherModules::DeviceModule {
public:
    static RelayModule& instance() {
        static RelayModule module;
        return module;
    }

    ZypherModules::DeviceType device_type() const override {
        return ZypherModules::DeviceType::RELAY;
    }
    const char* service_class() const override { return "RELAY"; }
    void begin() override;
    void on_control(const ZypherProtocol::ControlPacket& command) override;
    void update(ZypherModules::Phase phase, uint32_t elapsed_ms) override;
    void fill_telemetry(ZypherProtocol::TelemetryPacket& packet) const override;

private:
    RelayModule() = default;

    ZypherModules::Phase m_phase{ZypherModules::Phase::SEARCHING};
    uint32_t m_phase_ms{0U};
    bool m_relay_on{false};
};
