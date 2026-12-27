/**
 * @file DeviceProofVerifierTest.kt
 * @brief JVM checks for the BLE device proof: CA chain, serial and signature.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.security.DeviceProofVerifier
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class DeviceProofVerifierTest {

    private val serial = "SN-TEST-0001"
    private val nonce = ByteArray(32) { (it + 1).toByte() }

    private fun sign(key: PrivateKey, serial: String, nonce: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(key)
        signer.update(ZypherProtocol.buildDeviceProofSignMessage(serial, nonce))
        return signer.sign()
    }

    @Test
    fun acceptsValidProof() {
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        val cert = DeviceProofVerifier.verify(
            TestFixtures.caDer, serial, nonce, TestFixtures.leafDer, sig
        )
        assertNotNull("valid proof must verify", cert)
        assertTrue(
            "subject must name the device serial",
            cert!!.subjectX500Principal.name.contains("CN=$serial")
        )
    }

    @Test
    fun rejectsSignatureFromDifferentKey() {
        val other = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val sig = sign(other.private, serial, nonce)
        assertNull(
            DeviceProofVerifier.verify(
                TestFixtures.caDer, serial, nonce, TestFixtures.leafDer, sig
            )
        )
    }

    @Test
    fun rejectsWrongNonce() {
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        val otherNonce = nonce.copyOf().also { it[0] = (it[0] + 1).toByte() }
        assertNull(
            DeviceProofVerifier.verify(
                TestFixtures.caDer, serial, otherNonce, TestFixtures.leafDer, sig
            )
        )
    }

    @Test
    fun rejectsCertificateFromAnotherCa() {
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        assertNull(
            DeviceProofVerifier.verify(
                TestFixtures.caDer, serial, nonce, TestFixtures.otherLeafDer, sig
            )
        )
    }

    @Test
    fun rejectsPrefixCollisionSerial() {
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        assertNull(
            "CN=SN-TEST-0001X must not match SN-TEST-0001",
            DeviceProofVerifier.verify(
                TestFixtures.caDer, serial, nonce, TestFixtures.prefixLeafDer, sig
            )
        )
    }

    @Test
    fun rejectsExpiredCertificate() {
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        assertNull(
            DeviceProofVerifier.verify(
                TestFixtures.caDer, serial, nonce, TestFixtures.expiredLeafDer, sig
            )
        )
    }

    @Test
    fun rejectsIssuerWithoutCaBasicConstraint() {
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        assertNull(
            DeviceProofVerifier.verify(
                TestFixtures.nonCaCaDer, serial, nonce, TestFixtures.nonCaLeafDer, sig
            )
        )
    }

    @Test
    fun rejectsIssuerWithoutKeyCertSignUsage() {
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        assertNull(
            DeviceProofVerifier.verify(
                TestFixtures.badUsageCaDer, serial, nonce, TestFixtures.badUsageLeafDer, sig
            )
        )
    }

    @Test
    fun rejectsTamperedSignature() {
        val sig = sign(TestFixtures.leafKey, serial, nonce).copyOf()
        sig[sig.size - 1] = (sig[sig.size - 1].toInt() xor 0x01).toByte()
        assertNull(
            DeviceProofVerifier.verify(
                TestFixtures.caDer, serial, nonce, TestFixtures.leafDer, sig
            )
        )
    }

    @Test
    fun parseResponseSplitsCertAndSignature() {
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        val payload = ZypherProtocol.buildDeviceProofResponse(TestFixtures.leafDer, sig)
        val parsed = DeviceProofVerifier.parseResponse(payload)
        assertNotNull(parsed)
        assertArrayEquals(TestFixtures.leafDer, parsed!!.first)
        assertArrayEquals(sig, parsed.second)
    }

    @Test
    fun parseResponseRejectsShortBuffer() {
        assertNull(DeviceProofVerifier.parseResponse(ByteArray(3)))
        val sig = sign(TestFixtures.leafKey, serial, nonce)
        val payload = ZypherProtocol.buildDeviceProofResponse(TestFixtures.leafDer, sig)
        assertNull(DeviceProofVerifier.parseResponse(payload.copyOf(payload.size - 1)))
    }
}
