/**
 * @file device_module.hpp
 * @brief Hardware personality of a Zypher node.
 *
 * The network side (discovery, sessions, OTP, OTA) is the same for every
 * board. A module only decides what the board physically is: the service
 * class it advertises, what a CONTROL frame does, how the LEDs look while
 * idle, and which fields the telemetry carries. The LED module is the
 * reference implementation; the relay module shows how a second type is
 * added without touching the transport code.
 */

#pragma once

#include <cstdint>

#include "protocol.hpp"

namespace ZypherModules {

/** @enum Phase - operational state, passed to the module on every tick. */
enum class Phase : uint8_t {
    SEARCHING,  /**< No link yet: heartbeat pattern */
    STANDBY,    /**< Online, waiting for a master: breathing pattern */
    CONTROLLED  /**< Master session active: follow the last CONTROL frame */
};

/**
 * @enum DeviceType - numeric type advertised in discovery (append-only field).
 * The Android app uses it to pick the control panel; 0 means legacy firmware.
 */
enum class DeviceType : uint8_t {
    UNKNOWN = 0,
    LED_CONTROLLER = 1,
    RELAY = 2,
    MOTOR = 3,
    MICROPHONE = 4
};

/** @class DeviceModule - one hardware personality of the node. */
class DeviceModule {
public:
    virtual ~DeviceModule() = default;

    /** @brief Numeric type advertised in discovery. */
    virtual DeviceType device_type() const = 0;

    /** @brief Service class advertised in discovery, e.g. "LED_SYSTEM". */
    virtual const char* service_class() const = 0;

    /** @brief Put the hardware in the safe boot state. */
    virtual void begin() = 0;

    /** @brief Apply one authorized CONTROL frame (called from a network task). */
    virtual void on_control(const ZypherProtocol::ControlPacket& command) = 0;

    /**
     * @brief Advance the visual/actuator pattern by the elapsed time.
     *
     * Called from the hardware task in a loop; @p elapsed_ms is the time
     * since the previous call, so patterns stay correct if the task delay
     * changes. A module only touches the pins when something changes.
     */
    virtual void update(Phase phase, uint32_t elapsed_ms) = 0;

    /** @brief Fill the device-specific fields of a telemetry frame. */
    virtual void fill_telemetry(ZypherProtocol::TelemetryPacket& packet) const = 0;
};

/** @brief The module selected for this build (see active_module.cpp). */
DeviceModule& active();

} // namespace ZypherModules
