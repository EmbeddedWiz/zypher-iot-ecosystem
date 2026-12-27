/**
 * @file AppConfig.kt
 * @brief Shared timing constants, screen states and transport selection.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.transport.TransportMode

/**
 * @object AppConfig
 * @brief Functional parameters and timing constants.
 */
object AppConfig {
    const val LOG_TAG = "Zypher_App"

    /** Watchdog parameters (observability) */
    const val OFFLINE_TIMEOUT_MS = 12000L /**< Silent node grace period */
    const val REMOVE_TIMEOUT_MS = 42000L /**< Persistence purge period */

    /** Real-time control parameters */
    const val CONTROL_TICK_MS = 80L /**< Actuator command frequency (12.5Hz, smooth fades) */
    const val SPLASH_DELAY_MS = 1800L
}

enum class ScreenState { SPLASH, LIST }

/**
 * @brief Pick the IP protocol for a row: TLS when the device supports it
 *        and the selected mode allows TLS, plain UDP otherwise.
 *
 * PLAIN UDP is the explicit legacy choice; all other modes prefer TLS on
 * the IP transport when the firmware advertises the capability.
 */
fun useTlsForIp(device: Esp32S3Control?, mode: TransportMode): Boolean =
    device != null && mode != TransportMode.PLAIN_UDP && device.supportsTls
