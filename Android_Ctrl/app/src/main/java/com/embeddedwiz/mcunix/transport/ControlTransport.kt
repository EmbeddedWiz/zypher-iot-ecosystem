/**
 * @file ControlTransport.kt
 * @brief Transport-neutral framed session used by the control and OTA paths.
 *
 * Framing never changes with the transport: every implementation moves the
 * exact bytes produced by FrameCodec. This seam exists so a future BLE-GATT
 * adapter can be dropped in without touching FirmwareOtaClient, the reader
 * loop or the session map.
 */

package com.embeddedwiz.mcunix.transport

import com.embeddedwiz.mcunix.framing.FrameCodec

enum class TransportKind { PLAIN_UDP, TLS_TCP, BLE_GATT }

interface ControlTransport {
    val kind: TransportKind

    /** @brief Send one frame (header + payload), atomically. */
    fun sendFrame(type: Byte, payload: ByteArray)

    /** @brief Blocking read of one frame; honours the transport's timeout. */
    fun readFrame(): FrameCodec.Frame

    fun isClosed(): Boolean

    fun close()
}
