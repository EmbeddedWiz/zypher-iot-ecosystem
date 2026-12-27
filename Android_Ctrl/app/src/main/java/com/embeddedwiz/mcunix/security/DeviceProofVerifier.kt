/**
 * @file DeviceProofVerifier.kt
 * @brief Verifies the BLE device proof: project CA, serial and nonce signature.
 *
 * BT SECURE does not use TLS, so the device proves its identity with an
 * ECDSA P-256 signature over "ZYPHER-DEV-v1" || serial[16] || nonce[32].
 * The response carries the device certificate DER; the chain must lead to the
 * pinned project CA and the subject must name the expected serial.
 */

package com.embeddedwiz.mcunix.security

import com.embeddedwiz.mcunix.ZypherProtocol
import java.io.ByteArrayInputStream
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

object DeviceProofVerifier {

    /**
     * @brief Verify a DEVICE_PROOF_RESP.
     * @return The verified certificate, or null on any failure.
     */
    fun verify(
        caDer: ByteArray,
        expectedSerial: String,
        nonce: ByteArray,
        certDer: ByteArray,
        signature: ByteArray
    ): X509Certificate? {
        return try {
            val factory = CertificateFactory.getInstance("X.509")
            val ca = factory.generateCertificate(ByteArrayInputStream(caDer)) as X509Certificate
            val cert = factory.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate

            ca.checkValidity()
            cert.checkValidity()
            if (ca.basicConstraints < 0) {
                return null
            }
            val caUsage = ca.keyUsage
            if (caUsage != null && (caUsage.size <= 5 || !caUsage[5])) {
                return null
            }
            if (cert.basicConstraints >= 0) {
                return null
            }
            val certUsage = cert.keyUsage
            if (certUsage != null && (certUsage.isEmpty() || !certUsage[0])) {
                return null
            }

            cert.verify(ca.publicKey)
            if (ZypherIdentityVerifier.serialOf(cert) != expectedSerial) {
                return null
            }

            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(cert.publicKey)
            verifier.update(ZypherProtocol.buildDeviceProofSignMessage(expectedSerial, nonce))
            if (!verifier.verify(signature)) {
                return null
            }
            cert
        } catch (_: Exception) {
            null
        }
    }

    /**
     * @brief Split a DEVICE_PROOF_RESP payload into (certDer, signature).
     * Layout: [0x11][cert_len u16 LE][cert DER][sig_len u8][sig DER].
     * @return The two slices, or null on a bad layout.
     */
    fun parseResponse(payload: ByteArray): Pair<ByteArray, ByteArray>? {
        if (payload.size < 4) return null
        if (payload[0] != ZypherProtocol.PacketType.DEVICE_PROOF_RESP.id) return null

        val certLen = (payload[1].toInt() and 0xFF) or ((payload[2].toInt() and 0xFF) shl 8)
        if (certLen == 0) return null
        val sigLenOffset = 3 + certLen
        if (sigLenOffset + 1 > payload.size) return null

        val sigLen = payload[sigLenOffset].toInt() and 0xFF
        if (sigLen == 0) return null
        if (sigLenOffset + 1 + sigLen > payload.size) return null

        val certDer = payload.copyOfRange(3, 3 + certLen)
        val signature = payload.copyOfRange(sigLenOffset + 1, sigLenOffset + 1 + sigLen)
        return certDer to signature
    }
}
