/**
 * @file TransportMode.kt
 * @brief Transport selection between the legacy UDP path and TLS over TCP.
 *
 * DTLS is intentionally absent: it would require BouncyCastle, which this
 * project does not depend on. The ESP does not advertise or serve DTLS in
 * this iteration either, so no client can select it.
 */

package com.embeddedwiz.mcunix.transport

enum class TransportMode(val label: String) {
    PLAIN_UDP("PLAIN UDP"),
    TLS_TCP("TLS 1.3"),
    BT_PLAIN("BT PLAIN"),
    BT_SECURE("BT SECURE");

    /** True for the two Bluetooth Low Energy modes. */
    val isBle: Boolean
        get() = this == BT_PLAIN || this == BT_SECURE
}
