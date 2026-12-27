/**
 * @file test_plain_session_id.cpp
 * @brief Host tests for fixed-size master id copy, compare and log length.
 */

#include <cstdio>
#include <cstring>

#include "plain_session_id.hpp"

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

static void test_sixteen_char_id_round_trip() {
    using namespace ZypherPlain;

    char id[16];
    std::memset(id, 0, sizeof(id));
    std::memcpy(id, "ABCDEFGHIJKLMNOP", 16U);

    char locked[16];
    std::memset(locked, 0, sizeof(locked));
    copy_master_id(locked, id);

    CHECK(std::memcmp(locked, "ABCDEFGHIJKLMNOP", 16U) == 0);
    CHECK(master_id_equal(id, locked));
    CHECK(master_id_length(locked) == 16U);

    // A 15-character copy with a terminator must not match the full id.
    char truncated[16];
    std::memset(truncated, 0, sizeof(truncated));
    std::memcpy(truncated, "ABCDEFGHIJKLMNOP", 15U);
    CHECK(!master_id_equal(id, truncated));
}

static void test_long_id_replaced_by_short_id() {
    using namespace ZypherPlain;

    char locked[16];
    std::memset(locked, 0, sizeof(locked));
    char long_id[16];
    std::memset(long_id, 0, sizeof(long_id));
    std::memcpy(long_id, "0123456789ABCDEF", 16U);
    copy_master_id(locked, long_id);
    CHECK(master_id_equal(locked, long_id));

    // New owner with a short id: the rest of the field is zero.
    char short_id[16];
    std::memset(short_id, 0, sizeof(short_id));
    std::memcpy(short_id, "PHONE-7", 7U);
    copy_master_id(locked, short_id);

    CHECK(master_id_equal(locked, short_id));
    CHECK(!master_id_equal(locked, long_id));
    CHECK(master_id_length(locked) == 7U);
}

static void test_log_length_is_bounded() {
    using namespace ZypherPlain;

    char id[16];
    std::memset(id, 'X', sizeof(id));
    CHECK(master_id_length(id) == 16U);

    id[4] = '\0';
    CHECK(master_id_length(id) == 4U);

    char empty[16] = {};
    CHECK(master_id_length(empty) == 0U);
}

int main() {
    test_sixteen_char_id_round_trip();
    test_long_id_replaced_by_short_id();
    test_log_length_is_bounded();

    if (g_failures == 0) {
        std::printf("test_plain_session_id: OK\n");
        return 0;
    }
    std::printf("test_plain_session_id: %d failure(s)\n", g_failures);
    return 1;
}
