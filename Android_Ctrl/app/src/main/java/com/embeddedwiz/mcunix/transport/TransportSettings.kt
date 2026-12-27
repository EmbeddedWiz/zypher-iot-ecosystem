/**
 * @file TransportSettings.kt
 * @brief Persisted transport preferences (SharedPreferences, no new deps).
 */

package com.embeddedwiz.mcunix.transport

import android.content.Context

class TransportSettings(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    var mode: TransportMode
        get() = when (prefs.getString(KEY_MODE, TransportMode.PLAIN_UDP.name)) {
            TransportMode.TLS_TCP.name -> TransportMode.TLS_TCP
            TransportMode.BT_PLAIN.name -> TransportMode.BT_PLAIN
            TransportMode.BT_SECURE.name -> TransportMode.BT_SECURE
            else -> TransportMode.PLAIN_UDP
        }
        set(value) {
            prefs.edit().putString(KEY_MODE, value.name).apply()
        }

    var allowPlainFallback: Boolean
        get() = prefs.getBoolean(KEY_PLAIN_FALLBACK, true)
        set(value) {
            prefs.edit().putBoolean(KEY_PLAIN_FALLBACK, value).apply()
        }

    /** @brief LAN address of the PC firmware server (tools/tls/serve_firmware.py). */
    var pcFirmwareHost: String
        get() = prefs.getString(KEY_PC_HOST, "") ?: ""
        set(value) {
            prefs.edit().putString(KEY_PC_HOST, value).apply()
        }

    private companion object {
        const val PREFS_NAME = "zypher_transport"
        const val KEY_MODE = "transport_mode"
        const val KEY_PLAIN_FALLBACK = "allow_plain_fallback"
        const val KEY_PC_HOST = "pc_firmware_host"
    }
}
