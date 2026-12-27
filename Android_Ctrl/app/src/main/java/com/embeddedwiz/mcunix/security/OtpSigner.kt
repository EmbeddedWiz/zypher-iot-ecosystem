/**
 * @file OtpSigner.kt
 * @brief Master-side OTP: ECDSA P-256 signature over the session context.
 *
 * The device pins the matching public key in firmware, so a valid signature
 * proves this app holds the master private key. The signed message is
 * "ZYPHER-OTP-v1" || serial[16] || nonce LE64 || master_id[16] and is hashed
 * with SHA-256 by both sides.
 *
 * The demonstration key lives in res/raw/zypher_master_dev.p8 (PKCS#8, git-
 * ignored). Production would generate a non-exportable key in AndroidKeyStore
 * and enroll its public half on the device.
 */

package com.embeddedwiz.mcunix.security

import android.content.Context
import com.embeddedwiz.mcunix.R
import com.embeddedwiz.mcunix.ZypherProtocol
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec

object OtpSigner {
    /** @brief Identity sent in CAPTURE and CONTROL; must fit 16 bytes. */
    const val MASTER_ID = "Android-Node-01"

    /** @brief OtpCapturePacket = type(1) + master_id(16) + sig_len(1) + sig(72). */
    private const val OTP_PACKET_SIZE = 90

    /** @brief DER-encoded P-256 signatures are 70-72 bytes (68-72 accepted). */
    private const val MAX_DER_SIGNATURE = 72

    @Volatile
    private var cachedKey: PrivateKey? = null

    /**
     * @brief Build the 90-byte OTP_CAPTURE payload for a fresh session nonce.
     * @throws java.io.IOException / java.security.GeneralSecurityException
     */
    fun signCapture(context: Context, deviceSerial: String, sessionNonce: Long): ByteArray =
        buildPacket(loadPrivateKey(context), deviceSerial, sessionNonce)

    /** @brief Signer body split out so JVM tests can supply any P-256 key. */
    internal fun buildPacket(
        privateKey: PrivateKey,
        deviceSerial: String,
        sessionNonce: Long
    ): ByteArray {
        val message = ZypherProtocol.buildOtpSignMessage(deviceSerial, sessionNonce, MASTER_ID)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(message)
        val der = signer.sign()

        require(der.size in 1..MAX_DER_SIGNATURE) {
            "unexpected DER signature length ${der.size}"
        }

        val packet = ByteBuffer.allocate(OTP_PACKET_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        packet.put(ZypherProtocol.PacketType.OTP_CAPTURE.id)
        packet.put(ZypherProtocol.fixedString(MASTER_ID, 16))
        packet.put(der.size.toByte())
        packet.put(der)
        return packet.array() // untouched tail stays zero-padded
    }

    private fun loadPrivateKey(context: Context): PrivateKey {
        cachedKey?.let { return it }
        val der = context.resources.openRawResource(R.raw.zypher_master_dev)
            .use { it.readBytes() }
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der))
        cachedKey = key
        return key
    }
}
