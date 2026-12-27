/**
 * @file device_identity.hpp
 * @brief Single source of truth for the device's advertised identity.
 *
 * The serial number is used verbatim in:
 *  - DiscoveryPacket.board/serial fields,
 *  - the X.509 device certificate (CN + SAN URI),
 *  - the OTP signed message.
 * If a different serial is provisioned, regenerate the PKI and this header.
 */

#pragma once

#include <cstdint>

#include "protocol.hpp"
#include "zypher_version_generated.hpp" // v<major>.<minor>.<build>, bumped every configure

#if CONFIG_ZYPHER_ENABLE_TLS
#include "certs/zypher_certs_generated.hpp"
#endif

namespace DeviceIdentity {

    /** @brief Hardware serial, matches the certificate CN and SAN URI. */
    constexpr char kSerial[] = "SN-ESP541-01";

    /** @brief Display name shown in the Android inventory. */
    constexpr char kBoardName[] = "Zypher-S3-Slave";

    /** @brief Functional class advertised to masters. */
    constexpr char kServiceClass[] = "LED_SYSTEM";

    /**
     * @brief major<<16 | minor<<8 | build, e.g. 0x010301 for v1.3.001.
     *
     * major.minor comes from FreeRTOS/version.txt. The build part increments
     * on every CMake configure (see main/cmake/bump_version.cmake) and starts
     * again at 1 when major.minor changes. OTA accepts any signed image on
     * purpose, so rollback to an older build is possible.
     */
    constexpr uint32_t kFirmwareVersion =
        (kVersionMajor << 16U) | (kVersionMinor << 8U) | kVersionBuild;

    /**
     * @struct BuildStamp
     * @brief Marker stored in .rodata so PC tools can read the true version.
     */
    struct BuildStamp {
        char     magic[8]; /**< "ZYPHTV01" */
        uint32_t version;  /**< Same value as kFirmwareVersion */
    };

    extern const BuildStamp kBuildStamp;

    /** @brief Bitmask of transports this build supports. */
    constexpr uint8_t kCapabilities =
        static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::PLAIN_UDP)
#if CONFIG_ZYPHER_ENABLE_TLS
        | static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::TLS_TCP)
        | static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::OTP)
#if CONFIG_ZYPHER_OTA_ENABLE
        | static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::OTA)
#endif
#if CONFIG_ZYPHER_ENABLE_BLE
        | static_cast<uint8_t>(ZypherProtocol::CapabilityFlag::BLE_GATT)
#endif
#endif
        ;

#if CONFIG_ZYPHER_ENABLE_TLS
    /** @brief Server certificate SHA-256 prefix advertised in discovery. */
    inline const uint8_t* cert_fingerprint_first8() {
        return ZypherCerts::kServerCertSha256First8;
    }
#endif

} // namespace DeviceIdentity
