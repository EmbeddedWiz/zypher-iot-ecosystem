/**
 * @file session_registry.hpp
 * @brief One secure owner for the device, identified by a unique lease.
 *
 * The plain UDP task and the secure transport task (TLS today, BLE later)
 * run on different tasks and cores. Only one of them may own the device.
 *
 * Ownership is represented by a Lease: a monotonically increasing id plus
 * the transport kind. The registry also stores the session token and the
 * master id, and validate_owner() checks all three. So a stale connection
 * can neither release a newer owner nor drive the device.
 *
 * control_gate() serializes "plain control check + apply" against
 * "claim + enter secure control": after the owner is granted the lease,
 * no plain CONTROL frame can reach a module any more.
 *
 * A function-local static avoids ODR issues and keeps this header-only.
 */

#pragma once

#include <cstdint>
#include <cstring>
#include <mutex>

namespace ZypherSession {

enum class OwnerKind : uint8_t { NONE = 0, PLAIN_BLE = 1, SECURE_TLS = 2, SECURE_BLE = 3 };

struct Lease {
    uint64_t  id   = 0U;
    OwnerKind kind = OwnerKind::NONE;
    explicit operator bool() const { return id != 0U; }
};

class SessionRegistry {
public:
    static SessionRegistry& instance() {
        static SessionRegistry registry;
        return registry;
    }

    /**
     * @brief Take ownership for a secure session.
     *
     * The id grows by one for every claim and is never reused, even when
     * uint64_t wraps: after the last id the registry refuses new claims.
     *
     * @return the new lease, or an empty lease if the device is owned or
     *         the id range is exhausted.
     */
    Lease try_claim(OwnerKind kind, uint64_t owner_token, const uint8_t master_id[16]);

    /** @brief Free the device. Only the exact lease that owns it may do it. */
    bool release(const Lease& lease);

    /**
     * @brief Check that the lease, the token and the master id all match
     *        the current owner. This is the authorization check; the lease
     *        id alone is not enough.
     */
    bool validate_owner(const Lease& lease, uint64_t owner_token,
                        const uint8_t master_id[16]) const;

    /** @brief True while some secure session owns the device. */
    bool has_secure_owner() const;

    /** @brief Current owner (empty lease when the device is free). */
    Lease current() const;

    /**
     * @brief Serializes plain CONTROL apply against a secure takeover.
     *
     * Lock order: control_gate -> m_session_mutex -> m_mu.
     */
    std::mutex& control_gate() { return m_control_gate; }

private:
    friend struct SessionRegistryTestPeer;

    SessionRegistry() = default;

    mutable std::mutex m_mu;
    Lease    m_cur{};
    /** @brief Next lease id; starts at 1, 0 means "no owner". */
    uint64_t m_next = 1U;
    /** @brief Set after the last possible id: ids must never repeat. */
    bool     m_exhausted = false;
    uint64_t m_token = 0U;
    uint8_t  m_master_id[16] = {};
    std::mutex m_control_gate;
};

/**
 * @brief Lease-aware control marker used by NetworkProcessor.
 *
 * NetworkProcessor stores this under its own session mutex. enter() remembers
 * which secure session owns the device; leave() only acts for the same lease,
 * so a late disconnect from an old owner cannot reset a newer owner's state.
 */
struct SecureControlState {
    uint64_t lease_id = 0U;

    void enter(uint64_t id) {
        if (id != 0U) {
            lease_id = id;
        }
    }

    /** @return true if this leave belongs to the current owner. */
    bool leave(uint64_t id) {
        if ((id == 0U) || (lease_id != id)) {
            return false;
        }
        lease_id = 0U;
        return true;
    }

    bool active() const { return lease_id != 0U; }
};

inline Lease SessionRegistry::try_claim(OwnerKind kind, uint64_t owner_token,
                                        const uint8_t master_id[16]) {
    if ((master_id == nullptr) || (kind == OwnerKind::NONE)) {
        return {};
    }

    std::lock_guard<std::mutex> lock(m_mu);
    if ((m_cur.id != 0U) || m_exhausted) {
        return {};
    }

    const uint64_t id = m_next;
    if (id == UINT64_MAX) {
        m_exhausted = true;
    } else {
        m_next = id + 1U;
    }

    m_cur = Lease{id, kind};
    m_token = owner_token;
    std::memcpy(m_master_id, master_id, sizeof(m_master_id));
    return m_cur;
}

inline bool SessionRegistry::release(const Lease& lease) {
    std::lock_guard<std::mutex> lock(m_mu);
    if ((m_cur.id == 0U) || (m_cur.id != lease.id) || (m_cur.kind != lease.kind)) {
        return false;
    }

    m_cur = Lease{};
    m_token = 0U;
    std::memset(m_master_id, 0, sizeof(m_master_id));
    return true;
}

inline bool SessionRegistry::validate_owner(const Lease& lease, uint64_t owner_token,
                                            const uint8_t master_id[16]) const {
    if ((master_id == nullptr) || (lease.id == 0U)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mu);
    return (m_cur.id == lease.id) &&
           (m_cur.kind == lease.kind) &&
           (m_token == owner_token) &&
           (std::memcmp(m_master_id, master_id, sizeof(m_master_id)) == 0);
}

inline bool SessionRegistry::has_secure_owner() const {
    std::lock_guard<std::mutex> lock(m_mu);
    return m_cur.id != 0U;
}

inline Lease SessionRegistry::current() const {
    std::lock_guard<std::mutex> lock(m_mu);
    return m_cur;
}

/** @brief Compatibility wrapper for the plain path checks. */
inline bool is_secure_active() {
    return SessionRegistry::instance().has_secure_owner();
}

} // namespace ZypherSession
