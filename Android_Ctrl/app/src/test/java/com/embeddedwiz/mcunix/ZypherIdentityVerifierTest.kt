/**
 * @file ZypherIdentityVerifierTest.kt
 * @brief JVM checks for serial parsing, validity and fingerprint matching.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.security.ZypherIdentityVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import javax.net.ssl.SSLException

class ZypherIdentityVerifierTest {

    private val serial = "SN-TEST-0001"

    @Test
    fun serialFromSanUri() {
        val cert = TestFixtures.cert(TestFixtures.leafDer)
        assertEquals(serial, ZypherIdentityVerifier.serialOf(cert))
    }

    @Test
    fun serialFromEscapedDnFallback() {
        val cert = TestFixtures.cert(TestFixtures.escapedDnLeafDer)
        assertEquals("SN,ESP541,01", ZypherIdentityVerifier.serialOf(cert))
    }

    @Test
    fun serialMissingReturnsNull() {
        val cert = TestFixtures.cert(TestFixtures.noCnCertDer)
        assertNull(ZypherIdentityVerifier.serialOf(cert))
    }

    @Test
    fun cnParserHandlesMultiValueRdnAndHexEscapes() {
        assertEquals(
            "SN-TEST-0001",
            ZypherIdentityVerifier.cnFromDn("O=Zypher+CN=SN-TEST-0001")
        )
        assertEquals(
            "SN,ESP541",
            ZypherIdentityVerifier.cnFromDn("CN=SN\\2CESP541,OU=Devices")
        )
        assertNull(ZypherIdentityVerifier.cnFromDn("O=Zypher,OU=Devices"))
    }

    @Test
    fun verifyAcceptsMatchingSerialAndFingerprint() {
        val cert = TestFixtures.cert(TestFixtures.leafDer)
        val fingerprint = ZypherIdentityVerifier.fingerprintFirst8(cert)
        ZypherIdentityVerifier.verify(cert, serial, fingerprint)
    }

    @Test
    fun verifyRejectsFingerprintMismatch() {
        val cert = TestFixtures.cert(TestFixtures.leafDer)
        val wrong = ByteArray(8) { 0x5A }
        assertThrows(SSLException::class.java) {
            ZypherIdentityVerifier.verify(cert, serial, wrong)
        }
    }

    @Test
    fun verifyRejectsSerialMismatch() {
        val cert = TestFixtures.cert(TestFixtures.prefixLeafDer)
        assertThrows(SSLException::class.java) {
            ZypherIdentityVerifier.verify(cert, serial, null)
        }
    }

    @Test
    fun verifyRejectsExpiredCertificate() {
        val cert = TestFixtures.cert(TestFixtures.expiredLeafDer)
        assertThrows(SSLException::class.java) {
            ZypherIdentityVerifier.verify(cert, serial, null)
        }
    }
}
