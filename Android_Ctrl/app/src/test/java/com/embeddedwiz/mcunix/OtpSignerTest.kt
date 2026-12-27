/**
 * @file OtpSignerTest.kt
 * @brief JVM checks for the OTP packet: layout, positive verify, replay reject.
 *
 * A fresh P-256 key pair stands in for the pinned master key, so the same code
 * path that runs against res/raw/zypher_master_dev.p8 is exercised here.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.security.OtpSigner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class OtpSignerTest {

    private val serial = "SN-ESP541-01"
    private val nonce = 0x1122334455667788L

    private fun freshKeyPair() =
        KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }

    @Test
    fun packetHasExactWireLayout() {
        val packet = OtpSigner.buildPacket(freshKeyPair().private, serial, nonce)
        assertEquals("OtpCapturePacket must stay 90 bytes", 90, packet.size)

        val bb = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(ZypherProtocol.PacketType.OTP_CAPTURE.id, bb.get())

        val master = ByteArray(16).also { bb.get(it) }
        assertEquals(OtpSigner.MASTER_ID, String(master).trimEnd('\u0000'))

        val sigLen = bb.get().toInt() and 0xFF
        assertTrue("DER length $sigLen outside 68..72", sigLen in 68..72)

        val der = ByteArray(sigLen).also { bb.get(it) }
        assertTrue("DER signature must start with SEQUENCE", der[0] == 0x30.toByte())
    }

    @Test
    fun signatureVerifiesOverExactMessage() {
        val pair = freshKeyPair()
        val packet = OtpSigner.buildPacket(pair.private, serial, nonce)

        val bb = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        bb.get() // type
        bb.position(17) // skip master_id
        val sigLen = bb.get().toInt() and 0xFF
        val der = ByteArray(sigLen).also { bb.get(it) }

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pair.public)
        verifier.update(ZypherProtocol.buildOtpSignMessage(serial, nonce, OtpSigner.MASTER_ID))
        assertTrue("signature must verify over serial+nonce+master_id", verifier.verify(der))
    }

    @Test
    fun signatureRejectedForDifferentNonce() {
        val pair = freshKeyPair()
        val packet = OtpSigner.buildPacket(pair.private, serial, nonce)

        val bb = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        bb.get()
        bb.position(17)
        val sigLen = bb.get().toInt() and 0xFF
        val der = ByteArray(sigLen).also { bb.get(it) }

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pair.public)
        verifier.update(
            ZypherProtocol.buildOtpSignMessage(serial, nonce xor 1L, OtpSigner.MASTER_ID)
        )
        assertTrue("a replay with another nonce must not verify", !verifier.verify(der))
    }

    @Test
    fun signatureRejectedForDifferentSerial() {
        val pair = freshKeyPair()
        val packet = OtpSigner.buildPacket(pair.private, serial, nonce)

        val bb = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        bb.get()
        bb.position(17)
        val sigLen = bb.get().toInt() and 0xFF
        val der = ByteArray(sigLen).also { bb.get(it) }

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pair.public)
        verifier.update(
            ZypherProtocol.buildOtpSignMessage("SN-OTHER-0001", nonce, OtpSigner.MASTER_ID)
        )
        assertTrue("a signature for another device must not verify", !verifier.verify(der))
    }

    @Test
    fun signatureRejectedForForeignKey() {
        val pinned = freshKeyPair()   // key compiled into the firmware
        val attacker = freshKeyPair() // some other master
        val packet = OtpSigner.buildPacket(attacker.private, serial, nonce)

        val bb = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        bb.get()
        bb.position(17)
        val sigLen = bb.get().toInt() and 0xFF
        val der = ByteArray(sigLen).also { bb.get(it) }

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pinned.public)
        verifier.update(ZypherProtocol.buildOtpSignMessage(serial, nonce, OtpSigner.MASTER_ID))
        assertTrue("a foreign key must not authenticate", !verifier.verify(der))
    }
}
