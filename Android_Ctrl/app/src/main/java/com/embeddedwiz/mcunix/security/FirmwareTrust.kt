/**
 * @file FirmwareTrust.kt
 * @brief Pinned firmware-signature verification on the master side.
 *
 * The device already verifies the manifest signature in OTA_BEGIN before it
 * touches flash, but the app should reject a tampered image first:
 *  - faster feedback (no wasted upload over TLS),
 *  - the trust decision does not depend on the delivery channel (PC download,
 *    SAF picker, cloud sync), only on the pinned ECDSA public key.
 *
 * Byte string (52 bytes), exactly as ZypherProtocol::make_firmware_sign_message:
 *   "ZYPHER-FW-v1"(12) || total_size(LE32) || image_version(LE32) || sha256(32)
 */

package com.embeddedwiz.mcunix.security

import android.content.Context
import com.embeddedwiz.mcunix.R
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

object FirmwareTrust {

    private const val DOMAIN = "ZYPHER-FW-v1"
    private const val DIGEST_LEN = 32

    @Volatile
    private var cachedKey: PublicKey? = null

    /**
     * @brief The exact byte string covered by the OTA manifest signature.
     * @note Little-endian integers, domain without a terminator.
     */
    fun signedMessage(totalSize: Int, version: Int, sha256: ByteArray): ByteArray {
        require(sha256.size == DIGEST_LEN) { "SHA-256 digest must be 32 bytes" }
        return ByteBuffer.allocate(DOMAIN.length + 4 + 4 + DIGEST_LEN)
            .order(ByteOrder.LITTLE_ENDIAN)
            .put(DOMAIN.toByteArray(Charsets.US_ASCII))
            .putInt(totalSize)
            .putInt(version)
            .put(sha256)
            .array()
    }

    /** @brief Pinned ECDSA P-256 public key from res/raw/zypher_fw_pub.pem. */
    fun publicKey(context: Context): PublicKey {
        cachedKey?.let { return it }
        val pem = context.resources.openRawResource(R.raw.zypher_fw_pub)
            .bufferedReader()
            .use { it.readText() }
        val body = pem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
        val der = Base64.getMimeDecoder().decode(body)
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
        cachedKey = key
        return key
    }

    /** @brief True when [signature] is valid DER ECDSA/SHA-256 over [message]. */
    fun verify(context: Context, message: ByteArray, signature: ByteArray): Boolean {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initVerify(publicKey(context))
        signer.update(message)
        return signer.verify(signature)
    }

    /** @brief Throws IOException unless the manifest signature is valid. */
    fun requireValid(
        context: Context,
        totalSize: Int,
        version: Int,
        sha256: ByteArray,
        signature: ByteArray
    ) {
        val message = signedMessage(totalSize, version, sha256)
        if (!verify(context, message, signature)) {
            throw java.io.IOException(
                "firmware signature invalid (version $version, $totalSize bytes)"
            )
        }
    }
}
