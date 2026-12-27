/**
 * @file active_module.cpp
 * @brief Picks the hardware personality for this build.
 *
 * Kconfig (menu "Zypher Device Module") selects it. LED is the reference
 * implementation and the default; RELAY is an example of a second type.
 */

#include "sdkconfig.h"

#include "modules/device_module.hpp"

#if defined(CONFIG_ZYPHER_DEVICE_MODULE_RELAY)
#include "modules/relay_module.hpp"
#else
#include "modules/led_module.hpp"
#endif

namespace ZypherModules {

DeviceModule& active() {
#if defined(CONFIG_ZYPHER_DEVICE_MODULE_RELAY)
    return RelayModule::instance();
#else
    return LedModule::instance();
#endif
}

} // namespace ZypherModules
