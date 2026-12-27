/**
 * @file test_session_registry.cpp
 * @brief Host tests for the secure ownership lease (B0 stage).
 *
 * These tests compile session_registry.hpp without ESP-IDF. They cover:
 * - exclusive claim and full leave/validate identity checks;
 * - stale leases cannot release a newer owner;
 * - lease ids never repeat, and the range exhaustion fails closed;
 * - concurrent claim/release keeps at most one owner;
 * - the control gate really serializes plain apply against a secure claim
 *   with several competing threads;
 * - a late leave of an old lease does not reset the new owner's marker.
 */

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

#include "session_registry.hpp"

namespace ZypherSession {
// Test-only access to the id counter, so the overflow path can be reached.
struct SessionRegistryTestPeer {
    static void set_next(SessionRegistry& registry, uint64_t next) {
        registry.m_next = next;
    }
    static void set_exhausted(SessionRegistry& registry, bool exhausted) {
        registry.m_exhausted = exhausted;
    }
};
} // namespace ZypherSession

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

namespace {

using ZypherSession::Lease;
using ZypherSession::OwnerKind;
using ZypherSession::SecureControlState;
using ZypherSession::SessionRegistry;
using ZypherSession::SessionRegistryTestPeer;

void reset_registry() {
    SessionRegistry& registry = SessionRegistry::instance();
    const Lease current = registry.current();
    if (current) {
        (void)registry.release(current);
    }
    SessionRegistryTestPeer::set_next(registry, 1U);
    SessionRegistryTestPeer::set_exhausted(registry, false);
}

void make_master(uint8_t out[16], uint8_t fill) {
    std::memset(out, fill, 16U);
}

void test_claim_and_validate_identity() {
    reset_registry();
    CHECK(static_cast<uint8_t>(ZypherSession::OwnerKind::PLAIN_BLE) == 1U);
    SessionRegistry& registry = SessionRegistry::instance();

    uint8_t master_a[16] = {};
    make_master(master_a, 0xA5U);

    const Lease a = registry.try_claim(OwnerKind::SECURE_TLS, 0x1111222233334444ULL, master_a);
    CHECK(a.id == 1U);
    CHECK(a.kind == OwnerKind::SECURE_TLS);
    CHECK(static_cast<bool>(a));
    CHECK(registry.has_secure_owner());
    CHECK(registry.current().id == a.id);
    CHECK(registry.current().kind == a.kind);

    // Positive: lease + token + master id all match.
    CHECK(registry.validate_owner(a, 0x1111222233334444ULL, master_a));

    // Negative: every component matters.
    CHECK(!registry.validate_owner(a, 0x9999ULL, master_a));

    uint8_t master_b[16] = {};
    make_master(master_b, 0xA5U);
    master_b[15] = 0x5AU; // one byte differs
    CHECK(!registry.validate_owner(a, 0x1111222233334444ULL, master_b));

    const Lease wrong_kind{a.id, OwnerKind::SECURE_BLE};
    CHECK(!registry.validate_owner(wrong_kind, 0x1111222233334444ULL, master_a));

    const Lease zero_lease{};
    CHECK(!registry.validate_owner(zero_lease, 0x1111222233334444ULL, master_a));
    CHECK(!registry.validate_owner(a, 0x1111222233334444ULL, nullptr));

    // A second claim must fail and must not disturb the first owner.
    const Lease second = registry.try_claim(OwnerKind::SECURE_BLE, 0x5555ULL, master_b);
    CHECK(!second);
    CHECK(registry.current().id == a.id);
    CHECK(registry.validate_owner(a, 0x1111222233334444ULL, master_a));

    // Release only with the exact lease id and kind.
    const Lease wrong_kind_release{a.id, OwnerKind::SECURE_BLE};
    CHECK(!registry.release(wrong_kind_release));
    CHECK(registry.has_secure_owner());
    CHECK(registry.release(a));
    CHECK(!registry.has_secure_owner());
    CHECK(!registry.release(a));
    CHECK(!registry.validate_owner(a, 0x1111222233334444ULL, master_a));
}

void test_stale_release_after_reclaim() {
    reset_registry();
    SessionRegistry& registry = SessionRegistry::instance();

    uint8_t master_a[16] = {};
    uint8_t master_b[16] = {};
    make_master(master_a, 0x11U);
    make_master(master_b, 0x22U);

    const Lease a = registry.try_claim(OwnerKind::SECURE_TLS, 10ULL, master_a);
    CHECK(registry.release(a));

    const Lease b = registry.try_claim(OwnerKind::SECURE_BLE, 20ULL, master_b);
    CHECK(static_cast<bool>(b));
    CHECK(b.id == a.id + 1U);

    // The old connection comes back: it must not free the new owner.
    CHECK(!registry.release(a));
    CHECK(registry.has_secure_owner());
    CHECK(registry.current().id == b.id);
    CHECK(registry.validate_owner(b, 20ULL, master_b));
    CHECK(!registry.validate_owner(b, 10ULL, master_b));
    CHECK(!registry.validate_owner(b, 20ULL, master_a));

    CHECK(registry.release(b));
}

void test_monotonic_ids_are_never_reused() {
    reset_registry();
    SessionRegistry& registry = SessionRegistry::instance();

    uint8_t master[16] = {};
    make_master(master, 0x33U);

    uint64_t previous = 0U;
    for (int i = 0; i < 1000; ++i) {
        const Lease lease = registry.try_claim(OwnerKind::SECURE_TLS,
                                               static_cast<uint64_t>(i), master);
        CHECK(static_cast<bool>(lease));
        CHECK(lease.id > previous);
        if (lease) {
            previous = lease.id;
            (void)registry.release(lease);
        }
    }
    CHECK(previous == 1000U);
}

void test_lease_range_exhaustion_fails_closed() {
    reset_registry();
    SessionRegistry& registry = SessionRegistry::instance();

    uint8_t master[16] = {};
    make_master(master, 0x44U);

    SessionRegistryTestPeer::set_next(registry, UINT64_MAX - 1U);

    const Lease penultimate = registry.try_claim(OwnerKind::SECURE_TLS, 1ULL, master);
    CHECK(penultimate.id == UINT64_MAX - 1U);
    CHECK(registry.release(penultimate));

    const Lease last = registry.try_claim(OwnerKind::SECURE_TLS, 2ULL, master);
    CHECK(last.id == UINT64_MAX);
    CHECK(registry.validate_owner(last, 2ULL, master));
    CHECK(registry.release(last));

    // The range is spent: no new lease may be issued, and no id repeats.
    const Lease exhausted = registry.try_claim(OwnerKind::SECURE_TLS, 3ULL, master);
    CHECK(!exhausted);
    CHECK(!registry.has_secure_owner());

    reset_registry();
}

void test_concurrent_claims_keep_one_owner() {
    reset_registry();
    SessionRegistry& registry = SessionRegistry::instance();

    constexpr int kThreads = 4;
    constexpr int kIterations = 20000;

    std::atomic<int> failures{0};
    std::atomic<int> active{0};
    std::atomic<int> max_active{0};

    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(kThreads));
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&registry, &failures, &active, &max_active, t]() {
            uint8_t master[16] = {};
            master[0] = static_cast<uint8_t>(t);
            master[1] = 0x5AU;

            for (int i = 0; i < kIterations; ++i) {
                const uint64_t token =
                    (static_cast<uint64_t>(t) << 32U) | static_cast<uint64_t>(i);
                const Lease lease =
                    registry.try_claim(OwnerKind::SECURE_TLS, token, master);
                if (!lease) {
                    continue; // another thread owns the device right now
                }

                const int now = active.fetch_add(1) + 1;
                int observed = max_active.load();
                while ((now > observed) &&
                       !max_active.compare_exchange_weak(observed, now)) {
                }

                // The token and master id must be exactly what this thread
                // claimed; a foreign lease cannot be validated with ours.
                if (!registry.validate_owner(lease, token, master)) {
                    failures.fetch_add(1);
                }

                // Count the ownership window only: a new claim is possible
                // after release(), so decrement before freeing the device.
                active.fetch_sub(1);

                // Only the owner itself can release it.
                if (!registry.release(lease)) {
                    failures.fetch_add(1);
                }
            }
        });
    }

    for (std::thread& thread : threads) {
        thread.join();
    }

    CHECK(failures.load() == 0);
    CHECK(max_active.load() <= 1);
    CHECK(max_active.load() >= 1); // the test really exercised the claim path
    CHECK(!registry.has_secure_owner());
}

void test_control_gate_serializes_plain_and_claim() {
    reset_registry();
    SessionRegistry& registry = SessionRegistry::instance();
    std::mutex& gate = registry.control_gate();

    std::atomic<bool> stop{false};
    std::atomic<uint64_t> plain_applied{0U};
    std::atomic<uint64_t> plain_blocked{0U};
    std::atomic<uint64_t> ownership_changed_during_apply{0U};
    std::atomic<uint64_t> leases_claimed{0U};

    // Plain CONTROL path: check and "apply" must be one gate section.
    auto plain_worker = [&]() {
        while (!stop.load()) {
            std::lock_guard<std::mutex> lock(gate);
            const bool owner_before = registry.has_secure_owner();
            std::this_thread::yield(); // widen the check-then-act window
            const bool owner_after = registry.has_secure_owner();

            if (owner_before != owner_after) {
                ownership_changed_during_apply.fetch_add(1U);
            }
            if (owner_before) {
                plain_blocked.fetch_add(1U); // secure owner wins
            } else {
                plain_applied.fetch_add(1U); // module would apply the command
            }
        }
    };

    // Secure takeover: claim and later release use the same gate as the
    // plain path, exactly like FrameHandler::authenticate().
    auto secure_worker = [&](uint8_t id) {
        uint8_t master[16] = {};
        make_master(master, id);
        for (int i = 0; i < 400; ++i) {
            Lease lease;
            {
                std::lock_guard<std::mutex> lock(gate);
                lease = registry.try_claim(OwnerKind::SECURE_TLS,
                                           static_cast<uint64_t>(id), master);
                if (lease) {
                    leases_claimed.fetch_add(1U);
                }
            }
            std::this_thread::yield();
            if (lease) {
                std::lock_guard<std::mutex> lock(gate);
                (void)registry.release(lease);
            }
            std::this_thread::yield();
        }
    };

    std::vector<std::thread> plain_threads;
    for (int i = 0; i < 3; ++i) {
        plain_threads.emplace_back(plain_worker);
    }

    std::thread secure_a(secure_worker, static_cast<uint8_t>(0x61U));
    std::thread secure_b(secure_worker, static_cast<uint8_t>(0x62U));

    secure_a.join();
    secure_b.join();
    stop.store(true);
    for (std::thread& thread : plain_threads) {
        thread.join();
    }

    // With the gate, ownership cannot change inside the apply section, and
    // no plain command is applied while an owner exists.
    CHECK(ownership_changed_during_apply.load() == 0U);
    CHECK(plain_applied.load() > 0U);
    CHECK(plain_blocked.load() > 0U);
    CHECK(leases_claimed.load() > 0U);
    CHECK(!registry.has_secure_owner());
}

void test_late_leave_keeps_new_owner() {
    using ZypherSession::SecureControlState;

    // The marker is what NetworkProcessor stores under its session mutex.
    SecureControlState marker;
    marker.enter(7U);
    CHECK(marker.active());
    CHECK(marker.lease_id == 7U);

    // A late callback from the previous lease must change nothing.
    CHECK(!marker.leave(6U));
    CHECK(marker.active());
    CHECK(marker.lease_id == 7U);

    CHECK(!marker.leave(0U));
    CHECK(marker.active());
    CHECK(marker.lease_id == 7U);

    CHECK(marker.leave(7U));
    CHECK(!marker.active());
    CHECK(!marker.leave(7U)); // double leave is harmless

    // Same sequence at the registry level: the old owner cannot free the
    // new one, so the handler's late detach is rejected as well.
    reset_registry();
    SessionRegistry& registry = SessionRegistry::instance();

    uint8_t master_a[16] = {};
    uint8_t master_b[16] = {};
    make_master(master_a, 0x71U);
    make_master(master_b, 0x72U);

    const Lease old_owner = registry.try_claim(OwnerKind::SECURE_TLS, 7ULL, master_a);
    CHECK(registry.release(old_owner));

    const Lease new_owner = registry.try_claim(OwnerKind::SECURE_BLE, 8ULL, master_b);
    CHECK(static_cast<bool>(new_owner));

    marker.enter(new_owner.id);
    CHECK(!registry.release(old_owner)); // stale release rejected
    CHECK(!marker.leave(old_owner.id));  // stale leave rejected
    CHECK(marker.active());
    CHECK(marker.lease_id == new_owner.id);
    CHECK(registry.validate_owner(new_owner, 8ULL, master_b));

    CHECK(registry.release(new_owner));
    CHECK(marker.leave(new_owner.id));
}

} // namespace

int main() {
    test_claim_and_validate_identity();
    test_stale_release_after_reclaim();
    test_monotonic_ids_are_never_reused();
    test_lease_range_exhaustion_fails_closed();
    test_concurrent_claims_keep_one_owner();
    test_control_gate_serializes_plain_and_claim();
    test_late_leave_keeps_new_owner();

    if (g_failures == 0) {
        std::printf("test_session_registry: OK\n");
        return 0;
    }
    std::printf("test_session_registry: %d failure(s)\n", g_failures);
    return 1;
}
