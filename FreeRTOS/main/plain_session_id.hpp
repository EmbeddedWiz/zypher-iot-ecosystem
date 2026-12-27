/**
 * @file plain_session_id.hpp
 * @brief Fixed-size master id helpers for the plain UDP session.
 *
 * The protocol sends master_id as a fixed 16-byte field. It is not a
 * C string: a 16-character id has no null terminator. Copy and compare
 * the whole field, and bound the length before printing it in logs.
 */

#pragma once

#include <cstddef>
#include <cstring>

namespace ZypherPlain {

constexpr size_t kMasterIdSize = 16U;

/** Copy the full fixed-size field, including any bytes after a NUL. */
inline void copy_master_id(char (&dst)[kMasterIdSize],
                           const char (&src)[kMasterIdSize]) {
    std::memcpy(dst, src, kMasterIdSize);
}

/** Compare all 16 bytes of two master ids. */
inline bool master_id_equal(const char (&lhs)[kMasterIdSize],
                            const char (&rhs)[kMasterIdSize]) {
    return std::memcmp(lhs, rhs, kMasterIdSize) == 0;
}

/** Return the number of bytes before the first NUL, at most 16. */
inline size_t master_id_length(const char (&id)[kMasterIdSize]) {
    size_t len = 0U;
    while ((len < kMasterIdSize) && (id[len] != '\0')) {
        ++len;
    }
    return len;
}

} // namespace ZypherPlain
