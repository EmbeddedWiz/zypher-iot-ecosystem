/**
 * @file policy_store.hpp
 * @brief Runtime transport policy (plain UDP allowed / secure required).
 *
 * Kconfig sets the boot default; SET_POLICY inside an authenticated secure
 * session can override it and the value is persisted in NVS so it survives
 * a reboot. The effective rule is:
 *
 *   plain capture is accepted only when (allow_plain && !require_secure).
 *
 * The store is lock-free: both flags live in one atomic byte because they are
 * read from the plain UDP task and the TLS task concurrently.
 */

#pragma once

#include <atomic>
#include <cstdint>

/**
 * @struct TransportPolicy
 * @brief Snapshot of the persisted policy.
 */
struct TransportPolicy {
    bool allow_plain;    /**< Legacy UDP capture permitted */
    bool require_secure; /**< Secure-only mode; forces plain off */
};

class PolicyStore {
public:
    static PolicyStore& get_instance() {
        static PolicyStore instance;
        return instance;
    }

    /** @brief Load NVS overrides, falling back to Kconfig defaults. */
    void initialize();

    /** @brief Current policy snapshot (normalized: require_secure clears allow_plain). */
    TransportPolicy get() const;

    /**
     * @brief Persist a new policy.
     * @return false when NVS write failed; the RAM policy is then unchanged.
     */
    bool set(bool allow_plain, bool require_secure);

private:
    PolicyStore() = default;

    static constexpr uint8_t kAllowPlainBit = 1U << 0U;
    static constexpr uint8_t kRequireSecureBit = 1U << 1U;

    void apply(bool allow_plain, bool require_secure);

    std::atomic<uint8_t> m_flags{
#if CONFIG_ZYPHER_REQUIRE_SECURE
        kRequireSecureBit
#else
#if CONFIG_ZYPHER_ALLOW_PLAIN
        kAllowPlainBit
#else
        0U
#endif
#endif
    };
};
