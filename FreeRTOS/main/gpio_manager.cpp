/**
 * @file gpio_manager.cpp
 * @brief Single definition of the BOOT-button ISR shared by all tasks.
 */

#include "gpio_manager.hpp"

extern "C" void IRAM_ATTR zypher_button_isr_handler(void* arg) {
    if (arg != nullptr) {
        // Direct pointer cast to avoid complex class member access inside ISR
        volatile bool* const flag = reinterpret_cast<volatile bool*>(arg);
        // Active LOW button logic (0 = Pressed)
        *flag = (gpio_get_level(ZYPHER_BUTTON_GPIO) == 0);
    }
}
