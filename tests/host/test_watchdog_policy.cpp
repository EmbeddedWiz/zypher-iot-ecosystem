/**
 * @file test_watchdog_policy.cpp
 * @brief Host tests for the plain watchdog rule and the capture gate.
 */

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>

#include "session_registry.hpp"
#include "watchdog_policy.hpp"

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

static void test_watchdog_plain_only() {
    using ZypherSafety::plain_watchdog_expired;

    CHECK(plain_watchdog_expired(false, true, 20000U, 5000U, 10000U));
    CHECK(!plain_watchdog_expired(true, true, 20000U, 5000U, 10000U));
    CHECK(!plain_watchdog_expired(false, true, 14999U, 5000U, 10000U));
    CHECK(!plain_watchdog_expired(false, false, 20000U, 5000U, 10000U));
    CHECK(!plain_watchdog_expired(false, true, 1000U, 5000U, 10000U));
    CHECK(plain_watchdog_expired(false, true, 15000U, 5000U, 10000U));
}

static void test_capture_gate_serializes_plain_and_secure() {
    using namespace ZypherSession;
    SessionRegistry& registry = SessionRegistry::instance();
    std::mutex& gate = registry.control_gate();

    bool plain_control = false;
    std::atomic<bool> stop{false};
    std::atomic<int> plain_wins{0};
    std::atomic<int> secure_wins{0};

    std::thread secure([&]() {
        const uint8_t master[16] = {1};
        while (!stop.load()) {
            std::lock_guard<std::mutex> lock(gate);
            const Lease lease = registry.try_claim(OwnerKind::SECURE_TLS, 7U, master);
            if (lease) {
                plain_control = false;
                secure_wins.fetch_add(1);
                (void)registry.release(lease);
            }
        }
    });

    std::thread plain([&]() {
        while (!stop.load()) {
            std::lock_guard<std::mutex> lock(gate);
            if (!is_secure_active()) {
                // A plain capture would overwrite state here. The gate keeps
                // a secure claim from slipping in between check and apply.
                plain_control = true;
                plain_wins.fetch_add(1);
            }
        }
    });

    std::thread observer([&]() {
        while (!stop.load()) {
            std::lock_guard<std::mutex> lock(gate);
            CHECK(!(is_secure_active() && plain_control));
        }
    });

    for (int i = 0; i < 20000 && !stop.load(); ++i) {
        std::this_thread::yield();
    }
    stop.store(true);
    secure.join();
    plain.join();
    observer.join();

    CHECK(plain_wins.load() > 0);
    CHECK(secure_wins.load() > 0);
    CHECK(!is_secure_active());
}

int main() {
    test_watchdog_plain_only();
    test_capture_gate_serializes_plain_and_secure();

    if (g_failures == 0) {
        std::printf("test_watchdog_policy: OK\n");
        return 0;
    }
    std::printf("test_watchdog_policy: %d failure(s)\n", g_failures);
    return 1;
}
