/**
 * @file policy_store.cpp
 * @brief NVS-backed runtime transport policy.
 */

#include "policy_store.hpp"

#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"

namespace {
constexpr const char* kTag = "POLICY";
constexpr const char* kNamespace = "zypher_pol";
constexpr const char* kKeyAllowPlain = "allow_plain";
constexpr const char* kKeyRequireSecure = "require_secure";
} // namespace

void PolicyStore::initialize() {
    bool allow_plain = (m_flags.load() & kAllowPlainBit) != 0U;
    bool require_secure = (m_flags.load() & kRequireSecureBit) != 0U;

    nvs_handle_t handle = 0;
    if (nvs_open(kNamespace, NVS_READONLY, &handle) == ESP_OK) {
        uint8_t stored_plain = 0U;
        uint8_t stored_secure = 0U;
        const bool have_plain =
            nvs_get_u8(handle, kKeyAllowPlain, &stored_plain) == ESP_OK;
        const bool have_secure =
            nvs_get_u8(handle, kKeyRequireSecure, &stored_secure) == ESP_OK;
        nvs_close(handle);

        if (have_plain) {
            allow_plain = stored_plain != 0U;
        }
        if (have_secure) {
            require_secure = stored_secure != 0U;
        }
    }

    apply(allow_plain, require_secure);
    ESP_LOGI(kTag, "policy loaded: allow_plain=%d require_secure=%d",
             m_flags.load() & kAllowPlainBit ? 1 : 0,
             m_flags.load() & kRequireSecureBit ? 1 : 0);
}

TransportPolicy PolicyStore::get() const {
    const uint8_t flags = m_flags.load();
    TransportPolicy policy{};
    policy.allow_plain = (flags & kAllowPlainBit) != 0U;
    policy.require_secure = (flags & kRequireSecureBit) != 0U;
    return policy;
}

bool PolicyStore::set(bool allow_plain, bool require_secure) {
    // Same normalization as apply(): a secure-only device never keeps plain on.
    const bool effective_plain = allow_plain && !require_secure;

    nvs_handle_t handle = 0;
    esp_err_t err = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        ESP_LOGE(kTag, "nvs_open failed: %s", esp_err_to_name(err));
        return false;
    }

    err = nvs_set_u8(handle, kKeyAllowPlain, effective_plain ? 1U : 0U);
    if (err == ESP_OK) {
        err = nvs_set_u8(handle, kKeyRequireSecure, require_secure ? 1U : 0U);
    }
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);

    if (err != ESP_OK) {
        ESP_LOGE(kTag, "policy persistence failed: %s", esp_err_to_name(err));
        return false;
    }

    // RAM changes only after the new value is safely stored, so a failed
    // write leaves the running policy as it was.
    apply(effective_plain, require_secure);
    ESP_LOGI(kTag, "policy updated: allow_plain=%d require_secure=%d",
             effective_plain ? 1 : 0, require_secure ? 1 : 0);
    return true;
}

void PolicyStore::apply(bool allow_plain, bool require_secure) {
    // A secure-only device never accepts the legacy PSK path, even if the
    // caller asked for both at once.
    const bool effective_plain = allow_plain && !require_secure;
    uint8_t flags = 0U;
    if (effective_plain) {
        flags |= kAllowPlainBit;
    }
    if (require_secure) {
        flags |= kRequireSecureBit;
    }
    m_flags.store(flags);
}
