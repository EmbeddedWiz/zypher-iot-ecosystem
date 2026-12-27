/**
 * @file device_identity.cpp
 * @brief Build stamp that lets the PC tools read the real version from a .bin.
 *
 * The build number is bumped by a CMake target, and `idf.py flash` can bump
 * it without relinking the image. A sidecar then claims a newer version than
 * the binary really has, and OTA installs the same old firmware again. This
 * stamp lives inside the image, so signing tools can always use the version
 * the binary actually carries.
 */

#include "device_identity.hpp"

namespace DeviceIdentity {

    // `retain` keeps the stamp when the linker runs --gc-sections.
    __attribute__((used, retain, section(".rodata")))
    const BuildStamp kBuildStamp = {
        {'Z', 'Y', 'P', 'H', 'T', 'V', '0', '1'},
        kFirmwareVersion
    };

} // namespace DeviceIdentity
