/**
 * @file ble_device_proof.hpp
 * @brief Device proof for BT SECURE: sign the phone nonce with the device key.
 *
 * The phone sends DEVICE_PROOF_REQ with a random 32-byte nonce. The device
 * signs "ZYPHER-DEV-v1" || serial || nonce with its TLS key and sends back
 * the certificate plus the signature. The phone checks the signature with
 * the project CA public key before it trusts the pairing.
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace ZypherBleProof {

/**
 * @brief Build a DEVICE_PROOF_RESP payload for one request nonce.
 * @param nonce   32 random bytes from the phone.
 * @param out     Output buffer for the wire payload.
 * @param cap     Output buffer size.
 * @param out_len Number of bytes written.
 * @return true on success; false when credentials are missing or the
 *         output buffer is too small.
 */
bool build_response(const uint8_t nonce[32], uint8_t* out, size_t cap, size_t* out_len);

} // namespace ZypherBleProof
