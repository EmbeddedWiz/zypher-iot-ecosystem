/**
 * @file ZypherProtocol.kt
 * @brief Cross-platform binary communication protocol definition.
 *
 * This module defines the wire format and cryptographic logic shared between 
 * the Android Master and the ESP32-S3 Slave. 
 *
 * ARCHITECTURAL CHOICE: A custom binary protocol over UDP was chosen instead of HTTP/JSON
 * to achieve sub-10ms latency and minimal parsing overhead on low-power microcontrollers.
 */

package com.embeddedwiz.mcunix

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * @object ZypherProtocol
 * @brief Container for protocol-specific constants and hash algorithms.
 */
object ZypherProtocol {
    /** @brief Target UDP port for all system communications */
    const val BROADCAST_PORT = 1234

    /** @brief TCP/DTLS listener port for the secure transport */
    const val SECURE_PORT = 8443

    /** @brief Wire protocol revision advertised in DiscoveryPacket v2 */
    const val PROTOCOL_VERSION: Byte = 2
    const val LEGACY_DISCOVERY_SIZE = 75
    const val DISCOVERY_SIZE = 92

    // Discovery device_type values (0 = unknown)
    object DeviceType {
        const val UNKNOWN = 0
        const val LED_CONTROLLER = 1
        const val RELAY = 2
        const val MOTOR = 3
        const val MICROPHONE = 4
    }

    /** @brief Pre-Shared Key (PSK) used as the second factor in the hash mixer */
    const val PRE_SHARED_SECRET: Long = 0x5A59504845525333L // "ZYPHERS3" hex string

    /** @brief CapabilityFlag bitmask from DiscoveryPacket v2 */
    object Capability {
        const val PLAIN_UDP = 1 shl 0
        const val TLS_TCP   = 1 shl 1
        const val DTLS_UDP  = 1 shl 2
        const val OTP       = 1 shl 3
        const val OTA       = 1 shl 4
        const val BLE_GATT  = 1 shl 5
    }

    /** @brief Domain separation prefixes for ECDSA-signed messages */
    const val OTP_DOMAIN = "ZYPHER-OTP-v1"      // 13 bytes
    const val FW_DOMAIN  = "ZYPHER-FW-v1"       // 12 bytes
    const val DEVICE_PROOF_DOMAIN = "ZYPHER-DEV-v1" // 13 bytes

    /**
     * @enum PacketType
     * @brief Unique identifiers for all supported datagram types.
     */
    enum class PacketType(val id: Byte) {
        DISCOVERY(0x01),    /**< Inbound: Slave broadcasting availability */
        CAPTURE(0x02),      /**< Outbound: Master requesting session lock */
        CONTROL(0x03),      /**< Outbound: Master sending real-time GPIO commands */
        TELEMETRY(0x04),    /**< Inbound: Slave reporting sensor data */
        RELEASE(0x05),      /**< Outbound: Master terminating session */
        CAPTURE_ACK(0x06),  /**< Inbound: Slave confirming successful capture */
        RELEASE_ACK(0x07),  /**< Inbound: Slave confirming session termination */
        SECURE_HELLO(0x08), /**< First frame inside TLS/DTLS */
        OTP_CAPTURE(0x09),  /**< Outbound: ECDSA-signed session capture */
        OTA_BEGIN(0x0A),    /**< Outbound: Start signed firmware upload */
        OTA_DATA(0x0B),     /**< Outbound: Firmware chunk */
        OTA_END(0x0C),      /**< Outbound: Finish upload, trigger verify */
        OTA_STATUS(0x0D),   /**< Inbound: Upload progress/result */
        SET_POLICY(0x0E),   /**< Outbound: Runtime transport policy */
        RESUME(0x0F),       /**< Outbound: Re-attach to a session after link loss */
        DEVICE_PROOF_REQ(0x10),  /**< Outbound: Nonce for the BLE device proof */
        DEVICE_PROOF_RESP(0x11)  /**< Inbound: Cert + signature over the nonce */
    }

    /** @brief Copy @p value into a zero-padded fixed-size field (ASCII/UTF-8). */
    fun fixedString(value: String, size: Int): ByteArray {
        val encoded = value.toByteArray(Charsets.UTF_8)
        val out = ByteArray(size)
        System.arraycopy(encoded, 0, out, 0, minOf(encoded.size, size))
        return out
    }

    /**
     * @brief Build the exact 53-byte message hashed and signed for OTP_CAPTURE.
     * Layout mirrors `ZypherProtocol::OtpSignMessage` on the ESP.
     */
    fun buildOtpSignMessage(serial: String, sessionNonce: Long, masterId: String): ByteArray =
        ByteBuffer.allocate(53).order(ByteOrder.LITTLE_ENDIAN)
            .put(OTP_DOMAIN.toByteArray(Charsets.US_ASCII)) // 13 bytes
            .put(fixedString(serial, 16))
            .putLong(sessionNonce)
            .put(fixedString(masterId, 16))
            .array()

    /**
     * @brief Build the exact 52-byte message hashed and signed for firmware.
     * Layout mirrors `ZypherProtocol::FirmwareSignMessage` on the ESP.
     */
    fun buildFirmwareSignMessage(totalSize: Int, imageVersion: Int, sha256: ByteArray): ByteArray {
        require(sha256.size == 32) { "SHA-256 digest must be 32 bytes" }
        return ByteBuffer.allocate(52).order(ByteOrder.LITTLE_ENDIAN)
            .put(FW_DOMAIN.toByteArray(Charsets.US_ASCII)) // 12 bytes
            .putInt(totalSize)
            .putInt(imageVersion)
            .put(sha256)
            .array()
    }

    /**
     * @brief Build the exact 61-byte message hashed and signed for DEVICE_PROOF_RESP.
     * Layout mirrors `ZypherProtocol::DeviceProofSignMessage` on the ESP.
     */
    fun buildDeviceProofSignMessage(serial: String, nonce: ByteArray): ByteArray {
        require(nonce.size == 32) { "Device proof nonce must be 32 bytes" }
        return ByteBuffer.allocate(61)
            .put(DEVICE_PROOF_DOMAIN.toByteArray(Charsets.US_ASCII)) // 13 bytes
            .put(fixedString(serial, 16))
            .put(nonce)
            .array()
    }

    /**
     * @brief Build the DEVICE_PROOF_RESP wire payload.
     * Layout: [0x11][cert_len u16 LE][cert DER][sig_len u8][sig DER].
     */
    fun buildDeviceProofResponse(certDer: ByteArray, signature: ByteArray): ByteArray {
        require(certDer.size <= 0xFFFF) { "Certificate too long" }
        require(signature.size <= 0xFF) { "Signature too long" }
        return ByteBuffer.allocate(1 + 2 + certDer.size + 1 + signature.size)
            .order(ByteOrder.LITTLE_ENDIAN)
            .put(PacketType.DEVICE_PROOF_RESP.id)
            .putShort(certDer.size.toShort())
            .put(certDer)
            .put(signature.size.toByte())
            .put(signature)
            .array()
    }

    /**
     * @brief LIGHTWEIGHT CRYPTOGRAPHIC MIXER (Challenge-Response).
     *
     * This algorithm implements a hybrid FNV-1a + MurmurHash3 scrambler.
     * It is designed to provide robust authentication without the computational cost 
     * or memory footprint of full-scale AES or RSA, which is often excessive for 
     * simple hardware control loops.
     *
     * SECURITY MODEL:
     * 1. Slave generates a hardware-random 64-bit Nonce (Challenge).
     * 2. Master receives the Nonce and mixes it with the PRE_SHARED_SECRET.
     * 3. Resulting 64-bit token is sent back for verification.
     * 4. This prevents replay attacks and unauthorized device hijacking.
     *
     * @param challenge 64-bit random value from the device.
     * @param secret 64-bit pre-shared secret key.
     * @return 64-bit computed session token.
     */
    fun computeResponse(challenge: Long, secret: Long): Long {
        /** 
         * Use ULong (unsigned 64-bit) to ensure bit-level parity with 
         * the C++ implementation on the Xtensa architecture.
         */
        var hash: ULong = 0xcbf29ce484222325uL // FNV-1a 64-bit offset basis
        val prime: ULong = 0x100000001b3uL      // FNV-1a 64-bit prime

        // --- STAGE 1: FNV-1a MIXING ---
        hash = hash xor challenge.toULong()
        hash *= prime
        hash = hash xor secret.toULong()
        hash *= prime

        // --- STAGE 2: MURMURHASH3 SCRAMBLING (Avalanche effect) ---
        hash = hash xor (hash shr 33)
        hash *= 0xff51afd7ed558ccdUL
        hash = hash xor (hash shr 33)
        hash *= 0xc4ceb9fe1a85ec53UL
        hash = hash xor (hash shr 33)

        return hash.toLong()
    }
}
