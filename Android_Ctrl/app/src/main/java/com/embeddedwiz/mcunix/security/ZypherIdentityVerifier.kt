/**
 * @file ZypherIdentityVerifier.kt
 * @brief Application-level checks on top of CA pinning.
 *
 * CA pinning answers "is this a Zypher device". These checks answer "is this
 * THE device that the discovery broadcast announced": the certificate must
 * carry the serial in its SAN URI (or CN) and match the SHA-256 prefix from
 * DiscoveryPacket v2.
 */

package com.embeddedwiz.mcunix.security

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLException

object ZypherIdentityVerifier {

    private const val SERIAL_URI_PREFIX = "urn:zypher:serial:"

    /** @brief First 8 bytes of SHA-256 over the DER certificate. */
    fun fingerprintFirst8(cert: X509Certificate): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(cert.encoded).copyOfRange(0, 8)

    /** @brief Serial from the SAN URI, falling back to CN. */
    fun serialOf(cert: X509Certificate): String? {
        val san = try {
            cert.subjectAlternativeNames
        } catch (_: Exception) {
            null
        }
        san?.forEach { entry ->
            if (entry.size >= 2 && entry[0] == 6) { // 6 = URI
                val value = entry[1] as? String
                if (value != null && value.startsWith(SERIAL_URI_PREFIX)) {
                    return value.removePrefix(SERIAL_URI_PREFIX)
                }
            }
        }
        // Fallback for providers that hide SAN entries.
        return cnFromDn(cert.subjectX500Principal.name)
    }

    /**
     * @brief Parse the CN attribute from an RFC 2253 distinguished name.
     *
     * Handles escaped separators (for example "CN=SN\,ESP541\,01,O=Zypher")
     * and multi-valued RDNs ("O=Zypher+CN=SN-TEST-0001").
     */
    internal fun cnFromDn(dn: String): String? {
        for (rdn in splitUnescaped(dn, ",+")) {
            val eq = findUnescaped(rdn, '=')
            if (eq < 0) continue
            val type = rdn.substring(0, eq).trim()
            if (!type.equals("CN", ignoreCase = true)) continue
            var raw = rdn.substring(eq + 1).trim()
            if (raw.length >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
                raw = raw.substring(1, raw.length - 1)
            }
            return unescapeDnValue(raw)
        }
        return null
    }

    /**
     * @brief Validate the certificate and its identity.
     * @throws SSLException when the peer is not the announced device.
     */
    fun verify(cert: X509Certificate, expectedSerial: String, expectedFingerprint: ByteArray?) {
        try {
            cert.checkValidity()
        } catch (e: CertificateException) {
            throw SSLException("certificate is not valid now: ${e.message}", e)
        }

        val serial = serialOf(cert)
        if (serial != expectedSerial) {
            throw SSLException("certificate serial mismatch: expected $expectedSerial, got $serial")
        }

        if (expectedFingerprint != null && expectedFingerprint.isNotEmpty()) {
            val actual = fingerprintFirst8(cert)
            if (!actual.contentEquals(expectedFingerprint)) {
                throw SSLException(
                    "certificate fingerprint mismatch: discovery=" +
                        expectedFingerprint.joinToString("") { "%02x".format(it) } +
                        " peer=" + actual.joinToString("") { "%02x".format(it) }
                )
            }
        }
    }

    private fun splitUnescaped(text: String, delimiters: String): List<String> {
        val parts = mutableListOf<String>()
        val current = StringBuilder()
        var escaped = false
        for (ch in text) {
            if (escaped) {
                current.append(ch)
                escaped = false
            } else if (ch == '\\') {
                current.append(ch)
                escaped = true
            } else if (delimiters.indexOf(ch) >= 0) {
                parts.add(current.toString())
                current.setLength(0)
            } else {
                current.append(ch)
            }
        }
        parts.add(current.toString())
        return parts
    }

    private fun findUnescaped(text: String, target: Char): Int {
        var escaped = false
        for (index in text.indices) {
            val ch = text[index]
            if (escaped) {
                escaped = false
            } else if (ch == '\\') {
                escaped = true
            } else if (ch == target) {
                return index
            }
        }
        return -1
    }

    private fun unescapeDnValue(raw: String): String {
        if (raw.indexOf('\\') < 0) return raw
        val out = ByteArrayOutputStream(raw.length)
        var index = 0
        while (index < raw.length) {
            val ch = raw[index]
            if (ch != '\\' || index + 1 >= raw.length) {
                out.write(ch.toString().toByteArray(Charsets.UTF_8))
                index++
                continue
            }
            if (index + 2 < raw.length && isHexDigit(raw[index + 1]) && isHexDigit(raw[index + 2])) {
                val hi = Character.digit(raw[index + 1], 16)
                val lo = Character.digit(raw[index + 2], 16)
                out.write((hi shl 4) or lo)
                index += 3
            } else {
                out.write(raw[index + 1].toString().toByteArray(Charsets.UTF_8))
                index += 2
            }
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    private fun isHexDigit(ch: Char): Boolean = Character.digit(ch, 16) >= 0
}
