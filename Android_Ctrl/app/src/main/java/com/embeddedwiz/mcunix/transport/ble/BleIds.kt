/**
 * @file BleIds.kt
 * @brief GATT identifiers shared with the ESP32-S3 BLE server.
 *
 * The UUID strings must match FreeRTOS/main/transport/ble_server.cpp.
 */

package com.embeddedwiz.mcunix.transport.ble

import java.util.UUID

object BleIds {
    val SERVICE: UUID = UUID.fromString("7f2e0001-5a3c-4d8e-9b10-2c6a9d0e4f11")
    val PLAIN_RX: UUID = UUID.fromString("7f2e0002-5a3c-4d8e-9b10-2c6a9d0e4f11")
    val PLAIN_TX: UUID = UUID.fromString("7f2e0003-5a3c-4d8e-9b10-2c6a9d0e4f11")
    val SECURE_RX: UUID = UUID.fromString("7f2e0004-5a3c-4d8e-9b10-2c6a9d0e4f11")
    val SECURE_TX: UUID = UUID.fromString("7f2e0005-5a3c-4d8e-9b10-2c6a9d0e4f11")

    /** Company id used in the scan response manufacturer data (0xFFFF). */
    const val MANUFACTURER_ID = 0xFFFF
}
