/**
 * @file BleAdvertisementParser.kt
 * @brief Parses the Zypher BLE scan response manufacturer data.
 *
 * Android strips the 2-byte company id from the manufacturer specific
 * data, so the input starts at the serial field (22 bytes, little endian):
 *   serial[16] | device type u8 | capabilities u8 | firmware version u32
 * Mirrors fill_mfg_data() in FreeRTOS/main/transport/ble_server.cpp
 * without the leading company id.
 */

package com.embeddedwiz.mcunix.transport.ble

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Advertisement data of one Zypher BLE node. */
data class BleAd(
    val serial: String,
    val deviceType: Int,
    val capabilities: Int,
    val firmwareVersion: Int
)

object BleAdvertisementParser {
    private const val PAYLOAD_SIZE = 22
    private const val SERIAL_SIZE = 16

    /**
     * @return Parsed advertisement, or null on missing/short data
     *         or an empty serial.
     */
    fun parseManufacturerData(bytes: ByteArray?): BleAd? {
        if (bytes == null || bytes.size < PAYLOAD_SIZE) return null
        val data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        val serialBytes = ByteArray(SERIAL_SIZE)
        data.get(serialBytes)
        var end = serialBytes.indexOf(0.toByte())
        if (end < 0) end = SERIAL_SIZE
        if (end == 0) return null
        val serial = String(serialBytes, 0, end, Charsets.US_ASCII)

        val deviceType = data.get().toInt() and 0xFF
        val capabilities = data.get().toInt() and 0xFF
        val firmwareVersion = data.int
        return BleAd(serial, deviceType, capabilities, firmwareVersion)
    }
}
