/**
 * @file BleAdvertisementParserTest.kt
 * @brief Unit tests for the BLE manufacturer data parser.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.transport.ble.BleAdvertisementParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class BleAdvertisementParserTest {

    private fun payload(serial: String, type: Int, caps: Int, fw: Int): ByteArray {
        // Android drops the 2-byte company id before handing the data out.
        val p = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
        p.put(ZypherProtocol.fixedString(serial, 16))
        p.put(type.toByte())
        p.put(caps.toByte())
        p.putInt(fw)
        return p.array()
    }

    @Test
    fun parsesValidPayload() {
        val ad = BleAdvertisementParser.parseManufacturerData(
            payload("SN-ESP541-01", 1, 0x23, 0x01020F)
        )
        assertEquals("SN-ESP541-01", ad?.serial)
        assertEquals(1, ad?.deviceType)
        assertEquals(0x23, ad?.capabilities)
        assertEquals(0x01020F, ad?.firmwareVersion)
    }

    @Test
    fun rejectsEmptySerial() {
        val bytes = payload("", 1, 0x23, 0x01020F)
        assertNull(BleAdvertisementParser.parseManufacturerData(bytes))
    }

    @Test
    fun rejectsShortPayload() {
        val bytes = payload("SN-ESP541-01", 1, 0x23, 0x01020F).copyOf(10)
        assertNull(BleAdvertisementParser.parseManufacturerData(bytes))
    }

    @Test
    fun rejectsNull() {
        assertNull(BleAdvertisementParser.parseManufacturerData(null))
    }
}
