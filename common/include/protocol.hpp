/**
 * Zypher binary protocol for the ESP32 firmwares and the Android app.
 *
 * Same headers and package names are used on both sides, so packet layout
 * stays in one place. The plain challenge-response uses a public PSK and is
 * kept for compatibility; secure sessions use TLS or BLE with ECDSA OTP.
 */

#pragma once

#include <cstdint>
#include <cstring>

/**
 * @namespace ZypherProtocol
 * @brief Encapsulates all protocol-specific constants, types, and algorithms.
 */
namespace ZypherProtocol {

    /** @brief Pre-Shared Key (PSK) used as a secret factor in the hash mixer. */
    constexpr uint64_t PRE_SHARED_SECRET = 0x5A59504845525333ULL; // "ZYPHERS3"

    /** @brief Standardized UDP port for system-wide communication. */
    constexpr uint16_t BROADCAST_PORT    = 1234U;

    /** @brief TCP/DTLS listener port for the secure transport. */
    constexpr uint16_t DEFAULT_SECURE_PORT = 8443U;

    /** @brief Wire protocol revision advertised in DiscoveryPacket v2. */
    constexpr uint8_t PROTOCOL_VERSION = 2U;

    /**
     * @enum CapabilityFlag
     * @brief Bitmask of transports/features announced by a device.
     */
    enum class CapabilityFlag : uint8_t {
        PLAIN_UDP = 1U << 0U, /**< Legacy UDP challenge-response transport */
        TLS_TCP   = 1U << 1U, /**< TLS 1.3 over TCP */
        DTLS_UDP  = 1U << 2U, /**< DTLS 1.2 over UDP */
        OTP       = 1U << 3U, /**< ECDSA one-time-password capture */
        OTA       = 1U << 4U, /**< Signed firmware update over TLS */
        BLE_GATT  = 1U << 5U  /**< Bluetooth LE GATT transport */
    };

    /**
     * @enum PacketType
     * @brief Fixed-width packet identifiers for efficient switch-case dispatch.
     */
    enum class PacketType : uint8_t {
        DISCOVERY_ANNOUNCEMENT = 0x01U, /**< Slave -> Master: Periodic heartbeat in standby */
        MASTER_CAPTURE         = 0x02U, /**< Master -> Slave: Auth request to lock device */
        MASTER_CONTROL         = 0x03U, /**< Master -> Slave: Real-time GPIO/PWM commands */
        TELEMETRY_REPORT       = 0x04U, /**< Slave -> Master: High-frequency status report */
        MASTER_RELEASE         = 0x05U, /**< Master -> Slave: Intentional session termination */
        CAPTURE_ACK            = 0x06U, /**< Slave -> Master: Handshake confirmation */
        RELEASE_ACK            = 0x07U, /**< Slave -> Master: Release confirmation */
        SECURE_HELLO           = 0x08U, /**< Master -> Slave: First frame on a secure channel */
        OTP_CAPTURE            = 0x09U, /**< Master -> Slave: ECDSA-signed session capture */
        OTA_BEGIN              = 0x0AU, /**< Master -> Slave: Start signed firmware upload */
        OTA_DATA               = 0x0BU, /**< Master -> Slave: Firmware chunk */
        OTA_END                = 0x0CU, /**< Master -> Slave: Finish upload, trigger verify */
        OTA_STATUS             = 0x0DU, /**< Slave -> Master: Upload progress/result */
        SET_POLICY             = 0x0EU, /**< Master -> Slave: Update runtime policy */
        MASTER_RESUME          = 0x0FU, /**< Master -> Slave: Re-attach to a live session */
        DEVICE_PROOF_REQ       = 0x10U, /**< Master -> Slave: Nonce for device proof */
        DEVICE_PROOF_RESP      = 0x11U  /**< Slave -> Master: Cert + signature over the nonce */
    };

    /**
     * Forced 1-byte alignment to prevent compiler-added padding.
     * This ensures binary parity between JVM (Big/Little Endian managed)
     * and Xtensa/C++ memory maps.
     */
    #pragma pack(push, 1)

    /**
     * @struct DiscoveryPacket
     * @brief Broadcast frame sent by the device to announce its presence.
     */
    struct DiscoveryPacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::DISCOVERY_ANNOUNCEMENT);
        char     board_name[16];      /**< Human-readable device name (Null-terminated) */
        char     service_class[16];   /**< Functional category (e.g. LED_CTRL) */
        char     serial_number[16];   /**< Unique hardware UID */
        char     mac_address[18];     /**< String representation of STA MAC */
        uint64_t challenge_nonce;     /**< Hardware-TRNG generated 64-bit challenge */

        /* ---- v2 append-only tail: legacy parsers read the first 75 bytes ---- */
        uint8_t  protocol_version = PROTOCOL_VERSION; /**< Wire revision (2) */
        uint8_t  capability_flags = 0U; /**< CapabilityFlag bitmask */
        uint16_t secure_port = DEFAULT_SECURE_PORT; /**< TLS/DTLS listener (LE) */
        uint32_t firmware_version = 0U; /**< major<<16 | minor<<8 | patch */
        uint8_t  cert_fp_8[8] = {}; /**< First 8 bytes of server cert SHA-256 */
        /* ---- v3 append-only tail: legacy parsers read the first 91 bytes ---- */
        uint8_t  device_type = 0U; /**< 0=unknown, 1=LED, 2=relay, 3=motor, 4=mic */
    };

    /**
     * @struct CapturePacket
     * @brief Unicast frame sent by Master to gain exclusive control.
     */
    struct CapturePacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::MASTER_CAPTURE);
        char     master_id[16];       /**< Identifier of the controlling master node */
        uint64_t challenge_response;  /**< Mixed result of challenge_nonce + PSK */
    };

    /**
     * @struct ControlPacket
     * @brief Main control payload for real-time hardware mapping.
     */
    struct ControlPacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::MASTER_CONTROL);
        char     master_id[16];       /**< Verification of the session owner */
        uint64_t session_token;       /**< Dynamic token to validate every command */
        uint8_t  status_led;          /**< Discrete state (0=OFF, 1=ON) */
        uint8_t  led_r;               /**< 8-bit Red channel PWM duty cycle */
        uint8_t  led_g;               /**< 8-bit Green channel PWM duty cycle */
        uint8_t  led_b;               /**< 8-bit Blue channel PWM duty cycle */
    };

    /**
     * @struct TelemetryPacket
     * @brief Monitoring frame providing hardware observability.
     */
    struct TelemetryPacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::TELEMETRY_REPORT);
        uint32_t uptime_seconds;      /**< Total active time since last reset */
        float    cpu_temperature;     /**< Internal die temperature in Celsius */
        uint8_t  button_state;        /**< GPIO 0 physical state (0=Rel, 1=Pres) */
        uint8_t  core_0_load;         /**< Load percentage of the Comms core */
        uint8_t  core_1_load;         /**< Load percentage of the Hardware core */

        /* ---- v2 append-only tail: legacy parsers read the first 12 bytes ---- */
        uint8_t  status_led;          /**< Last applied discrete output (relay) */
        uint8_t  led_r;               /**< Last commanded red channel */
        uint8_t  led_g;               /**< Last commanded green channel */
        uint8_t  led_b;               /**< Last commanded blue channel */
    };

    /**
     * @struct ReleasePacket
     * @brief Master -> Slave: authenticated session termination.
     *
     * Carries the same session token and master identity as ControlPacket so
     * the slave can reject spoofed releases from any other host.
     */
    struct ReleasePacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::MASTER_RELEASE);
        char     master_id[16];       /**< Session owner identifier */
        uint64_t session_token;       /**< Token issued during capture */
    };

    /**
     * @struct ResumePacket
     * @brief Master -> Slave: re-attach to the session this host already owns.
     *
     * Sent after a link loss instead of a new CAPTURE. The session token is
     * the proof of continuity: only the current owner knows it. The slave
     * accepts the move only when the old owner has been silent for a while,
     * so a live master can never be evicted by this path.
     */
    struct ResumePacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::MASTER_RESUME);
        char     master_id[16];       /**< Session owner identifier */
        uint64_t session_token;       /**< Token from the original capture */
    };

    /**
     * @struct SecureHelloPacket
     * @brief First frame inside an established TLS/DTLS channel.
     * Binds the secure session to a fresh nonce so a captured OTP signature
     * can never be replayed on another connection.
     */
    struct SecureHelloPacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::SECURE_HELLO);
        uint8_t  protocol_version = PROTOCOL_VERSION;
        uint16_t flags;               /**< Reserved, send 0 */
        uint64_t session_nonce;       /**< Slave-generated, single use */
        uint8_t  session_id[8];       /**< Opaque identifier echoed in logs */
    };

    /**
     * @struct CaptureAckPacket
     * @brief Secure-session acknowledgment carrying the issued session token.
     *
     * The legacy UDP path answers CAPTURE with a single type byte because the
     * token is the challenge-response value the master already knows. Inside a
     * TLS/DTLS session the device mints a fresh random token after verifying
     * the OTP signature, so it must be delivered explicitly.
     */
    struct CaptureAckPacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::CAPTURE_ACK);
        uint64_t session_token;       /**< Random token for CONTROL/RELEASE */
    };

    /**
     * @struct OtpCapturePacket
     * @brief Master proves possession of its ECDSA P-256 private key.
     * signature = ECDSA over SHA-256("ZYPHER-OTP-v1" || serial || nonce || master_id),
     * DER-encoded (70-72 bytes for P-256).
     */
    struct OtpCapturePacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::OTP_CAPTURE);
        char     master_id[16];
        uint8_t  sig_len;             /**< Actual DER length in sig[] */
        uint8_t  sig[72];             /**< DER ECDSA signature */
    };

    /**
     * @struct OtaBeginPacket
     * @brief Opens a signed firmware upload.
     * signature = ECDSA over SHA-256("ZYPHER-FW-v1" || total_size || version || image_sha256).
     */
    struct OtaBeginPacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::OTA_BEGIN);
        uint32_t total_size;          /**< Exact image length in bytes */
        uint32_t image_version;       /**< New firmware_version */
        uint8_t  sha256[32];          /**< Digest of the whole image */
        uint8_t  sig_len;             /**< Actual DER length in sig[] */
        uint8_t  sig[72];             /**< DER ECDSA signature */
    };

    /**
     * @struct OtaDataPacket
     * @brief One firmware chunk. Only the first `len` bytes of data[] are valid.
     */
    struct OtaDataPacket {
        static constexpr uint16_t MAX_CHUNK = 2048U;

        uint8_t  packet_type = static_cast<uint8_t>(PacketType::OTA_DATA);
        uint32_t offset;              /**< Must equal bytes written so far */
        uint16_t len;                 /**< 1..MAX_CHUNK */
        uint8_t  data[MAX_CHUNK];
    };

    /**
     * @struct OtaStatusPacket
     * @brief Slave -> Master progress/result of an OTA operation.
     */
    struct OtaStatusPacket {
        uint8_t  packet_type = static_cast<uint8_t>(PacketType::OTA_STATUS);
        uint8_t  status;              /**< 0=progress, 1=ok, 2=error */
        uint32_t written;             /**< Bytes accepted so far */
        uint8_t  error;               /**< Error code when status == 2 */
    };

    /**
     * @struct SetPolicyPacket
     * @brief Updates the runtime transport policy (accepted only in a secure session).
     */
    struct SetPolicyPacket {
        uint8_t packet_type = static_cast<uint8_t>(PacketType::SET_POLICY);
        uint8_t allow_plain;          /**< 0/1 */
        uint8_t require_secure;       /**< 0/1 */
    };

    /**
     * @struct OtpSignMessage
     * @brief Exact byte string hashed and signed for OTP_CAPTURE.
     */
    struct OtpSignMessage {
        static constexpr size_t DOMAIN_LEN = 13U; // "ZYPHER-OTP-v1"
        static constexpr size_t SERIAL_LEN = 16U;
        static constexpr size_t MASTER_LEN = 16U;

        char     domain[DOMAIN_LEN];
        char     serial[SERIAL_LEN];
        uint64_t session_nonce;
        char     master_id[MASTER_LEN];
    };

    /**
     * @struct FirmwareSignMessage
     * @brief Exact byte string hashed and signed for a firmware image.
     */
    struct FirmwareSignMessage {
        static constexpr size_t DOMAIN_LEN = 12U; // "ZYPHER-FW-v1"
        static constexpr size_t DIGEST_LEN = 32U;

        char     domain[DOMAIN_LEN];
        uint32_t total_size;
        uint32_t image_version;
        uint8_t  sha256[DIGEST_LEN];
    };

    /**
     * @struct DeviceProofReqPacket
     * @brief Master -> Slave: random nonce for the BLE device proof.
     */
    struct DeviceProofReqPacket {
        uint8_t packet_type = static_cast<uint8_t>(PacketType::DEVICE_PROOF_REQ);
        uint8_t nonce[32];            /**< Fresh random nonce from the phone */
    };

    /**
     * @struct DeviceProofSignMessage
     * @brief Exact byte string hashed and signed for DEVICE_PROOF_RESP.
     */
    struct DeviceProofSignMessage {
        static constexpr size_t DOMAIN_LEN = 13U; // "ZYPHER-DEV-v1"
        static constexpr size_t SERIAL_LEN = 16U;
        static constexpr size_t NONCE_LEN  = 32U;

        char    domain[DOMAIN_LEN];   /**< "ZYPHER-DEV-v1" */
        char    serial[SERIAL_LEN];
        uint8_t nonce[NONCE_LEN];
    };

    #pragma pack(pop)

    static_assert(sizeof(DiscoveryPacket) == 92U, "DiscoveryPacket v3 must stay 92 bytes");
    static_assert(sizeof(CapturePacket)   == 25U, "CapturePacket must stay 25 bytes");
    static_assert(sizeof(ControlPacket)   == 29U, "ControlPacket must stay 29 bytes");
    static_assert(sizeof(TelemetryPacket) == 16U, "TelemetryPacket must stay 16 bytes");
    static_assert(sizeof(ReleasePacket)   == 25U, "ReleasePacket must stay 25 bytes");
    static_assert(sizeof(SecureHelloPacket) == 20U, "SecureHelloPacket must stay 20 bytes");
    static_assert(sizeof(CaptureAckPacket)  == 9U, "CaptureAckPacket must stay 9 bytes");
    static_assert(sizeof(OtpCapturePacket)  == 90U, "OtpCapturePacket must stay 90 bytes");
    static_assert(sizeof(OtaBeginPacket)    == 114U, "OtaBeginPacket must stay 114 bytes");
    static_assert(sizeof(OtaDataPacket)     == 2055U, "OtaDataPacket must stay 2055 bytes");
    static_assert(sizeof(OtaStatusPacket)   == 7U, "OtaStatusPacket must stay 7 bytes");
    static_assert(sizeof(SetPolicyPacket)   == 3U, "SetPolicyPacket must stay 3 bytes");
    static_assert(sizeof(OtpSignMessage)      == 53U, "OtpSignMessage must stay 53 bytes");
    static_assert(sizeof(FirmwareSignMessage) == 52U, "FirmwareSignMessage must stay 52 bytes");
    static_assert(sizeof(DeviceProofReqPacket)  == 33U, "DeviceProofReqPacket must stay 33 bytes");
    static_assert(sizeof(DeviceProofSignMessage) == 61U, "DeviceProofSignMessage must stay 61 bytes");

    /**
     * @brief Copy a C string into a fixed field, zero-padding the remainder.
     *
     * A plain memcpy(field, str, FIELD_LEN) is invalid here: string literals
     * such as "SN-ESP541-01" are 13 bytes including the NUL, so copying 16
     * bytes reads past the literal and pulls adjacent .rodata into the hash.
     * That made device-computed digests differ from the Android side (which
     * zero-pads) and ECDSA verification always failed with -0x4E00.
     */
    inline void copy_padded(char* dst, size_t dst_len, const char* src) {
        if (src == nullptr) {
            return; // dst was value-initialized by the caller: stays zero.
        }
        size_t len = 0;
        while ((len < dst_len) && (src[len] != '\0')) {
            ++len;
        }
        std::memcpy(dst, src, len);
    }

    /** @brief Build the OTP signed message from trash-free fixed-size inputs. */
    inline OtpSignMessage make_otp_sign_message(const char* serial,
                                                uint64_t session_nonce,
                                                const char* master_id) {
        OtpSignMessage msg{};
        static_assert(sizeof(msg.domain) == 13U, "domain length");
        std::memcpy(msg.domain, "ZYPHER-OTP-v1", 13U);
        copy_padded(msg.serial, OtpSignMessage::SERIAL_LEN, serial);
        msg.session_nonce = session_nonce;
        copy_padded(msg.master_id, OtpSignMessage::MASTER_LEN, master_id);
        return msg;
    }

    /** @brief Build the firmware signed message from the OTA_BEGIN fields. */
    inline FirmwareSignMessage make_firmware_sign_message(uint32_t total_size,
                                                          uint32_t image_version,
                                                          const uint8_t sha256[32]) {
        FirmwareSignMessage msg{};
        std::memcpy(msg.domain, "ZYPHER-FW-v1", 12U);
        msg.total_size = total_size;
        msg.image_version = image_version;
        std::memcpy(msg.sha256, sha256, FirmwareSignMessage::DIGEST_LEN);
        return msg;
    }

    /**
     * @brief Build the DEVICE_PROOF_RESP wire payload.
     *
     * Layout: [0x11][cert_len u16 LE][cert DER][sig_len u8][sig DER].
     * Returns 0 when the buffer is too small or a length does not fit.
     */
    inline size_t build_device_proof_response(uint8_t* out, size_t cap,
                                              const uint8_t* cert, uint16_t cert_len,
                                              const uint8_t* sig, uint8_t sig_len) {
        const size_t total = 1U + 2U + size_t(cert_len) + 1U + size_t(sig_len);
        if ((out == nullptr) || (cap < total)) {
            return 0U;
        }
        size_t pos = 0U;
        out[pos++] = static_cast<uint8_t>(PacketType::DEVICE_PROOF_RESP);
        out[pos++] = static_cast<uint8_t>(cert_len & 0xFFU);
        out[pos++] = static_cast<uint8_t>((cert_len >> 8U) & 0xFFU);
        std::memcpy(&out[pos], cert, cert_len);
        pos += cert_len;
        out[pos++] = sig_len;
        std::memcpy(&out[pos], sig, sig_len);
        pos += sig_len;
        return pos;
    }

    /**
     * @brief Cryptographic Challenge-Response Algorithm.
     *
     * Implements a custom hybrid of FNV-1a (Non-cryptographic hash) and
     * MurmurHash3 finalizer to achieve high entropy and avalanche effects
     * with minimal CPU cycles.
     *
     * @note This function is 'inline' to allow header-only distribution
     * and minimize call overhead in high-frequency loops.
     *
     * @param challenge 64-bit random nonce from the target device.
     * @param secret 64-bit pre-shared secret known only to the ecosystem.
     * @return 64-bit computed response token.
     *
     * @note This lightweight implementation can be replaced with a stronger algorithm (e.g., HMAC‑SHA256, AES‑GCM, or a TLS/DTLS based authentication) without modifying the surrounding protocol.
     */
    inline uint64_t compute_response(const uint64_t challenge, const uint64_t secret) {
        uint64_t hash = 0xcbf29ce484222325ULL; /**< FNV-1a 64-bit offset basis */
        constexpr uint64_t prime = 0x100000001b3ULL; /**< FNV-1a 64-bit prime */

        // --- PHASE 1: FNV-1a XOR-MULTIPLY ---
        hash ^= challenge;
        hash *= prime;
        hash ^= secret;
        hash *= prime;

        // --- PHASE 2: MURMURHASH3 MIXER (Avalanche Protection) ---
        // These constants are optimized for 64-bit bit distribution.
        hash ^= (hash >> 33U);
        hash *= 0xff51afd7ed558ccdULL;
        hash ^= (hash >> 33U);
        hash *= 0xc4ceb9fe1a85ec53ULL;
        hash ^= (hash >> 33U);

        return hash;
    }

} // namespace ZypherProtocol
