/**
 * @file DeviceProofMessageTest.kt
 * @brief Layout tests for the BLE device-proof builders.
 */

package com.embeddedwiz.mcunix

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceProofMessageTest {

    @Test
    fun signMessageLayout() {
        val nonce = ByteArray(32) { it.toByte() }
        val msg = ZypherProtocol.buildDeviceProofSignMessage("SN-ESP541-01", nonce)
        assertEquals(61, msg.size)
        assertEquals("ZYPHER-DEV-v1", String(msg.copyOfRange(0, 13), Charsets.US_ASCII))
        assertEquals("SN-ESP541-01", String(msg.copyOfRange(13, 25), Charsets.US_ASCII).trimEnd('\u0000'))
        assertArrayEquals(nonce, msg.copyOfRange(29, 61))
    }

    @Test
    fun responseLayout() {
        val cert = byteArrayOf(1, 2, 3, 4, 5)
        val sig = byteArrayOf(9, 8, 7)
        val out = ZypherProtocol.buildDeviceProofResponse(cert, sig)
        assertEquals(0x11, out[0].toInt())
        assertEquals(5, (out[1].toInt() and 0xFF) or ((out[2].toInt() and 0xFF) shl 8))
        assertArrayEquals(cert, out.copyOfRange(3, 8))
        assertEquals(3, out[8].toInt())
        assertArrayEquals(sig, out.copyOfRange(9, 12))
    }
}
