/**
 * @file test_ota_selfcheck.cpp
 * @brief Host tests for the OTA self-check decision rule.
 */

#include <cstdint>
#include <cstdio>

#include "ota/ota_selfcheck_policy.hpp"

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

using ZypherOta::evaluate_self_check;
using ZypherOta::self_check_conditions_ok;
using ZypherOta::SelfCheckDecision;
using ZypherOta::SelfCheckInput;

static SelfCheckInput make_ok(uint32_t elapsed_ms, uint32_t window_ms) {
    SelfCheckInput in;
    in.nvs_ok = true;
    in.core_tasks_ok = true;
    in.udp_ok = true;
    in.tls_ok = true;
    in.ble_ok = true;
    in.forced_fail = false;
    in.elapsed_ms = elapsed_ms;
    in.window_ms = window_ms;
    return in;
}

static void test_wait_until_window() {
    CHECK(evaluate_self_check(make_ok(0U, 10000U)) == SelfCheckDecision::WAIT);
    CHECK(evaluate_self_check(make_ok(9999U, 10000U)) == SelfCheckDecision::WAIT);
}

static void test_confirm_at_window() {
    CHECK(evaluate_self_check(make_ok(10000U, 10000U)) == SelfCheckDecision::CONFIRM);
    CHECK(evaluate_self_check(make_ok(15000U, 10000U)) == SelfCheckDecision::CONFIRM);
    CHECK(evaluate_self_check(make_ok(0U, 0U)) == SelfCheckDecision::CONFIRM);
}

static void test_failed_check_waits_then_fails() {
    // A check that is not ready yet only fails after the window ends.
    SelfCheckInput nvs = make_ok(0U, 10000U);
    nvs.nvs_ok = false;
    CHECK(evaluate_self_check(nvs) == SelfCheckDecision::WAIT);

    SelfCheckInput tasks = make_ok(5000U, 10000U);
    tasks.core_tasks_ok = false;
    CHECK(evaluate_self_check(tasks) == SelfCheckDecision::WAIT);

    nvs.elapsed_ms = 10000U;
    CHECK(evaluate_self_check(nvs) == SelfCheckDecision::FAIL);

    SelfCheckInput udp = make_ok(10000U, 10000U);
    udp.udp_ok = false;
    CHECK(evaluate_self_check(udp) == SelfCheckDecision::FAIL);

    SelfCheckInput tls = make_ok(10000U, 10000U);
    tls.tls_ok = false;
    CHECK(evaluate_self_check(tls) == SelfCheckDecision::FAIL);

    SelfCheckInput ble = make_ok(10000U, 10000U);
    ble.ble_ok = false;
    CHECK(evaluate_self_check(ble) == SelfCheckDecision::FAIL);

    tasks.elapsed_ms = 10000U;
    CHECK(evaluate_self_check(tasks) == SelfCheckDecision::FAIL);
}

static void test_forced_fail() {
    SelfCheckInput in = make_ok(0U, 10000U);
    in.forced_fail = true;
    CHECK(evaluate_self_check(in) == SelfCheckDecision::FAIL);
    in.elapsed_ms = 20000U;
    CHECK(evaluate_self_check(in) == SelfCheckDecision::FAIL);
}

static void test_conditions() {
    CHECK(self_check_conditions_ok(make_ok(0U, 0U)));

    SelfCheckInput in = make_ok(0U, 0U);
    in.nvs_ok = false;
    CHECK(!self_check_conditions_ok(in));

    in = make_ok(0U, 0U);
    in.core_tasks_ok = false;
    CHECK(!self_check_conditions_ok(in));

    in = make_ok(0U, 0U);
    in.udp_ok = false;
    CHECK(!self_check_conditions_ok(in));

    in = make_ok(0U, 0U);
    in.tls_ok = false;
    CHECK(!self_check_conditions_ok(in));

    in = make_ok(0U, 0U);
    in.ble_ok = false;
    CHECK(!self_check_conditions_ok(in));
}

int main() {
    test_wait_until_window();
    test_confirm_at_window();
    test_failed_check_waits_then_fails();
    test_forced_fail();
    test_conditions();

    if (g_failures == 0) {
        std::printf("test_ota_selfcheck: OK\n");
        return 0;
    }
    std::printf("test_ota_selfcheck: %d failure(s)\n", g_failures);
    return 1;
}
