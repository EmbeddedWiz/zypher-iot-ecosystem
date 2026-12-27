/**
 * @file ble_server.cpp
 * @brief NimBLE GATT server for the BLE transport (see ble_server.hpp).
 *
 * All GATT and GAP callbacks run in the NimBLE host task. notify_*() may
 * be called from other tasks; the link state they check is atomic.
 */

#include "ble_server.hpp"

#include <cstdlib>
#include <cstring>
#include <mutex>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include "nimble/ble.h"
#include "nimble/nimble_npl.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_hs_adv.h"
#include "host/ble_uuid.h"
#include "host/util/util.h"
#include "os/os_mbuf.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#include "ble_plain_session.hpp"
#include "ble_secure_session.hpp"
#include "device_identity.hpp"
#include "modules/device_module.hpp"
#include "radio_policy.hpp"

extern "C" void ble_store_config_init(void);

namespace ZypherBle {

// The GATT tables need the callback addresses; the callbacks forward to the
// private BleServer methods through this friend struct.
struct BleServerHooks {
    static int gatt_access(uint16_t conn_handle, uint16_t attr_handle,
                           ble_gatt_access_ctxt* ctxt, void* arg);
    static int gap_event(ble_gap_event* event, void* arg);
    static void on_sync();
    static void on_reset(int reason);
    static void host_task(void* param);
    static void tick_task(void* param);
    static void host_cmd_event(struct ble_npl_event* ev);
};

enum class HostCmdKind : uint8_t {
    ADV_UPDATE = 0,
    DISCONNECT = 1,
    NOTIFY_PLAIN = 2,
    NOTIFY_SECURE = 3,
};

struct HostCmd {
    HostCmd* next = nullptr;
    HostCmdKind kind = HostCmdKind::ADV_UPDATE;
    uint16_t val_handle = 0U;
    uint16_t len = 0U;

    uint8_t* bytes() { return reinterpret_cast<uint8_t*>(this + 1); }
};

} // namespace ZypherBle

namespace {

constexpr char kTag[] = "BLE_SRV";

/** Maximum queued notification frames; protects the heap from a fast flood. */
constexpr size_t kMaxPendingNotify = 8U;

/** Largest single notification payload used before NimBLE chunks it. */
constexpr size_t kMaxNotifyChunk = 600U;

std::mutex s_cmd_mu;
ZypherBle::HostCmd* s_cmd_head = nullptr;
ZypherBle::HostCmd* s_cmd_tail = nullptr;
size_t s_pending_notify = 0U;
bool s_cmd_event_queued = false;
bool s_cmd_event_ready = false;
struct ble_npl_eventq* s_cmd_evq = nullptr;
struct ble_npl_event s_cmd_event = {};

bool is_notify_kind(ZypherBle::HostCmdKind kind) {
    return (kind == ZypherBle::HostCmdKind::NOTIFY_PLAIN) ||
           (kind == ZypherBle::HostCmdKind::NOTIFY_SECURE);
}

bool post_host_cmd(ZypherBle::HostCmdKind kind, uint16_t val_handle,
                   const uint8_t* data, size_t len) {
    const bool notify = is_notify_kind(kind);
    if (notify && ((data == nullptr) || (len == 0U))) {
        return false;
    }
    if (len > 0xFFFFU) {
        return false;
    }

    ZypherBle::HostCmd* cmd = static_cast<ZypherBle::HostCmd*>(
        std::malloc(sizeof(ZypherBle::HostCmd) + len));
    if (cmd == nullptr) {
        return false;
    }
    cmd->next = nullptr;
    cmd->kind = kind;
    cmd->val_handle = val_handle;
    cmd->len = static_cast<uint16_t>(len);
    if (len > 0U) {
        std::memcpy(cmd->bytes(), data, len);
    }

    bool post = false;
    {
        std::lock_guard<std::mutex> lock(s_cmd_mu);
        if (!s_cmd_event_ready) {
            std::free(cmd);
            return false;
        }
        if (notify && (s_pending_notify >= kMaxPendingNotify)) {
            std::free(cmd);
            return false;
        }
        if (notify) {
            ++s_pending_notify;
        }
        if (s_cmd_tail != nullptr) {
            s_cmd_tail->next = cmd;
        } else {
            s_cmd_head = cmd;
        }
        s_cmd_tail = cmd;
        if (!s_cmd_event_queued) {
            s_cmd_event_queued = true;
            post = true;
        }
    }
    if (post) {
        ble_npl_eventq_put(s_cmd_evq, &s_cmd_event);
    }
    return true;
}

bool notify_in_host(uint16_t conn, uint16_t mtu, uint16_t val_handle,
                    const uint8_t* frame, size_t len) {
    if ((conn == BLE_HS_CONN_HANDLE_NONE) || (frame == nullptr) || (len == 0U)) {
        return false;
    }
    size_t chunk = (mtu > 3U) ? static_cast<size_t>(mtu - 3U) : 20U;
    if (chunk > kMaxNotifyChunk) {
        chunk = kMaxNotifyChunk;
    }

    size_t offset = 0U;
    while (offset < len) {
        size_t n = len - offset;
        if (n > chunk) {
            n = chunk;
        }
        struct os_mbuf* om = ble_hs_mbuf_from_flat(frame + offset,
                                                   static_cast<uint16_t>(n));
        if (om == nullptr) {
            ESP_LOGW(kTag, "notify: no mbuf");
            return false;
        }
        const int rc = ble_gatts_notify_custom(conn, val_handle, om);
        if (rc != 0) {
            ESP_LOGW(kTag, "notify failed: %d", rc);
            return false;
        }
        offset += n;
    }
    return true;
}

void terminate_link_host(uint16_t conn) {
    if (conn == BLE_HS_CONN_HANDLE_NONE) {
        return;
    }
    const int rc = ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
    if ((rc != 0) && (rc != BLE_HS_ENOTCONN)) {
        ESP_LOGW(kTag, "terminate failed: %d", rc);
    }
}

// UUIDs must match BleIds.kt on Android.
constexpr char kServiceUuid[] = "7f2e0001-5a3c-4d8e-9b10-2c6a9d0e4f11";
constexpr char kPlainRxUuid[] = "7f2e0002-5a3c-4d8e-9b10-2c6a9d0e4f11";
constexpr char kPlainTxUuid[] = "7f2e0003-5a3c-4d8e-9b10-2c6a9d0e4f11";
constexpr char kSecureRxUuid[] = "7f2e0004-5a3c-4d8e-9b10-2c6a9d0e4f11";
constexpr char kSecureTxUuid[] = "7f2e0005-5a3c-4d8e-9b10-2c6a9d0e4f11";

ble_uuid_any_t s_svc_uuid;
ble_uuid_any_t s_plain_rx_uuid;
ble_uuid_any_t s_plain_tx_uuid;
ble_uuid_any_t s_secure_rx_uuid;
ble_uuid_any_t s_secure_tx_uuid;

uint16_t s_plain_rx_handle = 0U;
uint16_t s_plain_tx_handle = 0U;
uint16_t s_secure_rx_handle = 0U;
uint16_t s_secure_tx_handle = 0U;

uint8_t s_own_addr_type = 0U;

// Advertising interval in 0.625 ms units: 80 = 50 ms, 96 = 60 ms.
constexpr uint16_t kAdvIntervalMin = 80U;
constexpr uint16_t kAdvIntervalMax = 96U;

/** @brief Session tick task: watchdogs, telemetry, radio policy (200 ms). */
constexpr uint32_t kTickPeriodMs = 200U;
constexpr uint32_t kTickTaskStackBytes = 3072U;
constexpr UBaseType_t kTickTaskPriority = 3U;

// Scan response: company id 0xFFFF + serial (16) + device type + caps +
// firmware version (u32 LE) = 24 bytes.
constexpr size_t kMfgDataSize = 24U;
constexpr size_t kSerialFieldSize = 16U;
uint8_t s_mfg_data[kMfgDataSize] = {};

// Characteristic order: plain RX, plain TX, secure RX, secure TX, terminator.
ble_gatt_chr_def s_characteristics[5] = {};
ble_gatt_svc_def s_gatt_svcs[2] = {};

void fill_gatt_table() {
    ble_gatt_chr_def* chr = s_characteristics;

    chr->uuid = &s_plain_rx_uuid.u;
    chr->access_cb = &ZypherBle::BleServerHooks::gatt_access;
    chr->flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP;
    chr->val_handle = &s_plain_rx_handle;
    ++chr;

    chr->uuid = &s_plain_tx_uuid.u;
    chr->access_cb = &ZypherBle::BleServerHooks::gatt_access;
    chr->flags = BLE_GATT_CHR_F_NOTIFY;
    chr->val_handle = &s_plain_tx_handle;
    ++chr;

    chr->uuid = &s_secure_rx_uuid.u;
    chr->access_cb = &ZypherBle::BleServerHooks::gatt_access;
    chr->flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC;
    chr->val_handle = &s_secure_rx_handle;
    ++chr;

    chr->uuid = &s_secure_tx_uuid.u;
    chr->access_cb = &ZypherBle::BleServerHooks::gatt_access;
    chr->flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_WRITE_ENC;
    chr->val_handle = &s_secure_tx_handle;
    // Last entry stays zeroed: .uuid == nullptr ends the list.

    s_gatt_svcs[0].type = BLE_GATT_SVC_TYPE_PRIMARY;
    s_gatt_svcs[0].uuid = &s_svc_uuid.u;
    s_gatt_svcs[0].characteristics = s_characteristics;
    // s_gatt_svcs[1] stays zeroed: .type == 0 ends the list.
}

bool conn_encrypted(uint16_t conn_handle) {
    struct ble_gap_conn_desc desc;
    if (ble_gap_conn_find(conn_handle, &desc) != 0) {
        return false;
    }
    return desc.sec_state.encrypted != 0U;
}

void fill_mfg_data() {
    std::memset(s_mfg_data, 0, sizeof(s_mfg_data));
    s_mfg_data[0] = 0xFFU; // company id 0xFFFF (little endian)
    s_mfg_data[1] = 0xFFU;

    const size_t serial_len = std::strlen(DeviceIdentity::kSerial);
    const size_t copy_len = (serial_len < kSerialFieldSize) ? serial_len : kSerialFieldSize;
    std::memcpy(&s_mfg_data[2], DeviceIdentity::kSerial, copy_len);

    s_mfg_data[18] = static_cast<uint8_t>(ZypherModules::active().device_type());
    s_mfg_data[19] = DeviceIdentity::kCapabilities;

    const uint32_t version = DeviceIdentity::kFirmwareVersion;
    s_mfg_data[20] = static_cast<uint8_t>(version & 0xFFU);
    s_mfg_data[21] = static_cast<uint8_t>((version >> 8) & 0xFFU);
    s_mfg_data[22] = static_cast<uint8_t>((version >> 16) & 0xFFU);
    s_mfg_data[23] = static_cast<uint8_t>((version >> 24) & 0xFFU);
}

} // namespace

namespace ZypherBle {

void on_plain_subscribed() {
    BlePlainSession::get_instance().on_subscribed();
}

void on_secure_subscribed() {
    // The hello needs notifications, so the session starts here too.
    BleSecureSession::get_instance().on_link_up();
}

void on_plain_link_up() {
    BlePlainSession::get_instance().on_link_up();
}

void on_secure_link_up() {
    BleSecureSession::get_instance().on_link_up();
}

void on_plain_link_down() {
    BlePlainSession::get_instance().on_link_down();
}

void on_secure_link_down() {
    BleSecureSession::get_instance().on_link_down();
}

BleServer& BleServer::get_instance() {
    static BleServer instance;
    return instance;
}

bool BleServer::start() {
    if (m_started.load()) {
        return true;
    }

    if (ble_uuid_from_str(&s_svc_uuid, kServiceUuid) != 0 ||
        ble_uuid_from_str(&s_plain_rx_uuid, kPlainRxUuid) != 0 ||
        ble_uuid_from_str(&s_plain_tx_uuid, kPlainTxUuid) != 0 ||
        ble_uuid_from_str(&s_secure_rx_uuid, kSecureRxUuid) != 0 ||
        ble_uuid_from_str(&s_secure_tx_uuid, kSecureTxUuid) != 0) {
        ESP_LOGE(kTag, "bad GATT UUID string");
        return false;
    }

    esp_err_t ret = nimble_port_init();
    if (ret != ESP_OK) {
        ESP_LOGE(kTag, "nimble_port_init failed: %d", static_cast<int>(ret));
        return false;
    }

    ble_hs_cfg.reset_cb = &BleServerHooks::on_reset;
    ble_hs_cfg.sync_cb = &BleServerHooks::on_sync;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_our_key_dist |= BLE_SM_PAIR_KEY_DIST_ENC;
    ble_hs_cfg.sm_their_key_dist |= BLE_SM_PAIR_KEY_DIST_ENC;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    fill_gatt_table();
    int rc = ble_gatts_count_cfg(s_gatt_svcs);
    if (rc != 0) {
        ESP_LOGE(kTag, "ble_gatts_count_cfg failed: %d", rc);
        return false;
    }
    rc = ble_gatts_add_svcs(s_gatt_svcs);
    if (rc != 0) {
        ESP_LOGE(kTag, "ble_gatts_add_svcs failed: %d", rc);
        return false;
    }

    fill_mfg_data();
    if (ble_svc_gap_device_name_set(CONFIG_ZYPHER_BLE_DEVICE_NAME) != 0) {
        ESP_LOGW(kTag, "device name not set");
    }

    ble_store_config_init();

    struct ble_npl_eventq* evq = nimble_port_get_dflt_eventq();
    if (evq == nullptr) {
        ESP_LOGE(kTag, "default event queue unavailable");
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(s_cmd_mu);
        ble_npl_event_init(&s_cmd_event, &BleServerHooks::host_cmd_event, nullptr);
        s_cmd_evq = evq;
        s_cmd_event_ready = true;
    }

    m_started.store(true);
    nimble_port_freertos_init(&BleServerHooks::host_task);
    if (xTaskCreate(&BleServerHooks::tick_task, "ble_tick", kTickTaskStackBytes,
                    nullptr, kTickTaskPriority, nullptr) != pdPASS) {
        // Without the tick task the auth deadline and idle watchdog never
        // run, so the BLE transport cannot be trusted. Report the failure.
        ESP_LOGE(kTag, "tick task not created: BLE watchdogs are off");
        return false;
    }
    ESP_LOGI(kTag, "BLE server started");
    return true;
}

bool BleServer::set_advertising(bool on) {
    m_adv_wanted.store(on);
    if (!m_started.load()) {
        return true;
    }
    if (!post_host_cmd(HostCmdKind::ADV_UPDATE, 0U, nullptr, 0U)) {
        ESP_LOGW(kTag, "advertising update not queued");
        return false;
    }
    return true;
}

bool BleServer::start_advertising() {
    if (!m_synced.load() || m_link_up.load()) {
        return false;
    }
    if (ble_gap_adv_active()) {
        return true;
    }

    struct ble_hs_adv_fields fields = {};
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids128 = &s_svc_uuid.u128;
    fields.num_uuids128 = 1U;
    fields.uuids128_is_complete = 1U;
    // Legacy advert is 31 bytes: flags (3) + 128-bit UUID (18) + name (2 + N).
    // Leave 8 bytes for the name so system Bluetooth search can show it.
    constexpr size_t kAdvNameMax = 8U;
    const char* adv_name = CONFIG_ZYPHER_BLE_DEVICE_NAME;
    const size_t adv_name_full = std::strlen(adv_name);
    const size_t adv_name_len = (adv_name_full > kAdvNameMax) ? kAdvNameMax : adv_name_full;
    fields.name = reinterpret_cast<const uint8_t*>(adv_name);
    fields.name_len = static_cast<uint8_t>(adv_name_len);
    fields.name_is_complete = (adv_name_len == adv_name_full) ? 1U : 0U;
    int rc = ble_gap_adv_set_fields(&fields);
    if (rc != 0) {
        ESP_LOGE(kTag, "adv fields failed: %d", rc);
        return false;
    }

    struct ble_hs_adv_fields rsp = {};
    rsp.mfg_data = s_mfg_data;
    rsp.mfg_data_len = static_cast<uint8_t>(sizeof(s_mfg_data));
    rc = ble_gap_adv_rsp_set_fields(&rsp);
    if (rc != 0) {
        ESP_LOGE(kTag, "scan response fields failed: %d", rc);
        return false;
    }

    struct ble_gap_adv_params params = {};
    params.conn_mode = BLE_GAP_CONN_MODE_UND;
    params.disc_mode = BLE_GAP_DISC_MODE_GEN;
    params.itvl_min = kAdvIntervalMin;
    params.itvl_max = kAdvIntervalMax;
    rc = ble_gap_adv_start(s_own_addr_type, nullptr, BLE_HS_FOREVER, &params,
                           &BleServerHooks::gap_event, nullptr);
    if (rc != 0) {
        ESP_LOGE(kTag, "adv start failed: %d", rc);
        return false;
    }
    ESP_LOGI(kTag, "advertising");
    return true;
}

bool BleServer::notify(uint16_t val_handle, const uint8_t* frame, size_t len) {
    if ((frame == nullptr) || (len == 0U) ||
        (len > (ZypherFraming::HEADER_SIZE + ZypherFraming::MAX_PAYLOAD))) {
        return false;
    }
    HostCmdKind kind;
    if (val_handle == s_plain_tx_handle) {
        kind = HostCmdKind::NOTIFY_PLAIN;
    } else if (val_handle == s_secure_tx_handle) {
        kind = HostCmdKind::NOTIFY_SECURE;
    } else {
        return false;
    }
    return post_host_cmd(kind, val_handle, frame, len);
}

bool BleServer::notify_plain(const uint8_t* frame, size_t len) {
    if (!m_started.load() || !m_plain_subscribed.load()) {
        return false;
    }
    return notify(s_plain_tx_handle, frame, len);
}

bool BleServer::notify_secure(const uint8_t* frame, size_t len) {
    if (!m_started.load() || !m_secure_subscribed.load()) {
        return false;
    }
    return notify(s_secure_tx_handle, frame, len);
}

void BleServer::disconnect() {
    if (!m_started.load() || !m_link_up.load()) {
        return;
    }
    if (!post_host_cmd(HostCmdKind::DISCONNECT, 0U, nullptr, 0U)) {
        ESP_LOGW(kTag, "disconnect not queued");
    }
}

void BleServer::drain_host_cmds() {
    for (;;) {
        HostCmd* cmd = nullptr;
        {
            std::lock_guard<std::mutex> lock(s_cmd_mu);
            cmd = s_cmd_head;
            if (cmd == nullptr) {
                s_cmd_event_queued = false;
                break;
            }
            s_cmd_head = cmd->next;
            if (s_cmd_head == nullptr) {
                s_cmd_tail = nullptr;
            }
        }

        const bool notify = is_notify_kind(cmd->kind);
        process_host_cmd(cmd);
        std::free(cmd);

        if (notify) {
            std::lock_guard<std::mutex> lock(s_cmd_mu);
            if (s_pending_notify > 0U) {
                --s_pending_notify;
            }
        }
    }
}

void BleServer::process_host_cmd(HostCmd* cmd) {
    if (cmd == nullptr) {
        return;
    }
    switch (cmd->kind) {
    case HostCmdKind::ADV_UPDATE:
        if (!m_synced.load()) {
            break;
        }
        if (m_adv_wanted.load()) {
            if (!m_link_up.load() && !ble_gap_adv_active()) {
                start_advertising();
            }
        } else if (ble_gap_adv_active()) {
            const int rc = ble_gap_adv_stop();
            if (rc != 0) {
                ESP_LOGW(kTag, "adv stop failed: %d", rc);
            }
        }
        break;

    case HostCmdKind::DISCONNECT:
        if (m_link_up.load()) {
            terminate_link_host(m_conn_handle.load());
        }
        break;

    case HostCmdKind::NOTIFY_PLAIN:
    case HostCmdKind::NOTIFY_SECURE: {
        const bool secure = (cmd->kind == HostCmdKind::NOTIFY_SECURE);
        if (!m_link_up.load()) {
            break;
        }
        if (secure ? !m_secure_subscribed.load() : !m_plain_subscribed.load()) {
            break;
        }
        const uint16_t handle = secure ? s_secure_tx_handle : s_plain_tx_handle;
        if (!notify_in_host(m_conn_handle.load(), m_mtu.load(), handle,
                            cmd->bytes(), cmd->len)) {
            ESP_LOGW(kTag, "%s notify failed mid-frame, closing link",
                     secure ? "secure" : "plain");
            terminate_link_host(m_conn_handle.load());
        }
        break;
    }

    default:
        break;
    }
}

int BleServer::handle_access(uint16_t conn_handle, uint16_t attr_handle,
                             ble_gatt_access_ctxt* ctxt) {
    if ((ctxt == nullptr) || (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR)) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    const size_t len = OS_MBUF_PKTLEN(ctxt->om);
    if ((len == 0U) || (len > sizeof(m_write_buf))) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    uint16_t copied = 0U;
    if (ble_hs_mbuf_to_flat(ctxt->om, m_write_buf,
                            static_cast<uint16_t>(sizeof(m_write_buf)),
                            &copied) != 0) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    if (attr_handle == s_plain_rx_handle) {
        handle_plain_write(m_write_buf, copied);
        return 0;
    }
    if (attr_handle == s_secure_rx_handle) {
        if (!conn_encrypted(conn_handle)) {
            return BLE_ATT_ERR_INSUFFICIENT_ENC;
        }
        handle_secure_write(m_write_buf, copied);
        return 0;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

void BleServer::handle_plain_write(const uint8_t* data, size_t len) {
    ZypherFraming::FrameHeader header{};
    for (;;) {
        const ZypherFraming::FrameAssembler::Result result =
            m_plain_asm.feed(data, len, header, m_payload, sizeof(m_payload));
        data = nullptr;
        len = 0U;
        if (result == ZypherFraming::FrameAssembler::Result::FRAME) {
            dispatch_plain(header, m_payload);
        } else if (result == ZypherFraming::FrameAssembler::Result::ERROR) {
            ESP_LOGW(kTag, "plain stream error, dropping partial frame");
            m_plain_asm.reset();
            break;
        } else {
            break;
        }
    }
}

void BleServer::handle_secure_write(const uint8_t* data, size_t len) {
    ZypherFraming::FrameHeader header{};
    for (;;) {
        const ZypherFraming::FrameAssembler::Result result =
            m_secure_asm.feed(data, len, header, m_payload, sizeof(m_payload));
        data = nullptr;
        len = 0U;
        if (result == ZypherFraming::FrameAssembler::Result::FRAME) {
            dispatch_secure(header, m_payload);
        } else if (result == ZypherFraming::FrameAssembler::Result::ERROR) {
            ESP_LOGW(kTag, "secure stream error, dropping partial frame");
            m_secure_asm.reset();
            break;
        } else {
            break;
        }
    }
}

void BleServer::dispatch_plain(const ZypherFraming::FrameHeader& header,
                               const uint8_t* payload) {
    BlePlainSession::get_instance().on_frame(header, payload);
}

void BleServer::dispatch_secure(const ZypherFraming::FrameHeader& header,
                                const uint8_t* payload) {
    BleSecureSession::get_instance().on_frame(header, payload);
}

void BleServer::handle_sync() {
    m_synced.store(true);
    if (ble_hs_util_ensure_addr(0) != 0) {
        ESP_LOGE(kTag, "ble_hs_util_ensure_addr failed");
        return;
    }
    if (ble_hs_id_infer_auto(0, &s_own_addr_type) != 0) {
        ESP_LOGE(kTag, "ble_hs_id_infer_auto failed");
        return;
    }
    uint8_t addr[6] = {};
    if (ble_hs_id_copy_addr(s_own_addr_type, addr, nullptr) == 0) {
        ESP_LOGI(kTag, "address %02X:%02X:%02X:%02X:%02X:%02X",
                 addr[5], addr[4], addr[3], addr[2], addr[1], addr[0]);
    }
    if (m_adv_wanted.load()) {
        if (!start_advertising()) {
            ESP_LOGE(kTag, "advertising did not start");
            return;
        }
    }
    m_host_ready.store(true);
}

void BleServer::clear_link_state() {
    m_link_up.store(false);
    m_conn_handle.store(BLE_HS_CONN_HANDLE_NONE);
    m_mtu.store(23U);
    m_plain_subscribed.store(false);
    m_secure_subscribed.store(false);
    m_encrypted.store(false);
    m_plain_asm.reset();
    m_secure_asm.reset();
}

void BleServer::handle_reset(int reason) {
    ESP_LOGW(kTag, "host reset: %d", reason);
    m_synced.store(false);
    m_host_ready.store(false);
    clear_link_state();
    on_plain_link_down();
    on_secure_link_down();
}

void BleServer::handle_connect(uint16_t conn_handle) {
    const bool had_link = m_link_up.load();
    if (had_link) {
        ESP_LOGW(kTag, "connect while link is still up, resetting sessions");
    }
    clear_link_state();
    if (had_link) {
        on_plain_link_down();
        on_secure_link_down();
    }
    m_conn_handle.store(conn_handle);
    m_mtu.store(ble_att_mtu(conn_handle));
    m_link_up.store(true);
    ESP_LOGI(kTag, "link up: handle=%u mtu=%u",
             static_cast<unsigned>(conn_handle),
             static_cast<unsigned>(m_mtu.load()));
    on_plain_link_up();
    on_secure_link_up();
}

void BleServer::handle_disconnect() {
    clear_link_state();
    ESP_LOGI(kTag, "link down");
    on_plain_link_down();
    on_secure_link_down();
    if (m_adv_wanted.load()) {
        start_advertising();
    }
}

void BleServer::handle_subscribe(const ble_gap_event& event) {
    const uint16_t attr = event.subscribe.attr_handle;
    const bool on = event.subscribe.cur_notify != 0U;
    if (attr == s_plain_tx_handle) {
        m_plain_subscribed.store(on);
        ESP_LOGI(kTag, "plain TX %s", on ? "subscribed" : "unsubscribed");
        if (on) {
            on_plain_subscribed();
        }
    } else if (attr == s_secure_tx_handle) {
        if (on && !conn_encrypted(event.subscribe.conn_handle)) {
            // CCCD is write-protected, so this should never happen.
            ESP_LOGW(kTag, "secure TX subscribed without encryption");
            m_secure_subscribed.store(false);
            return;
        }
        m_secure_subscribed.store(on);
        ESP_LOGI(kTag, "secure TX %s", on ? "subscribed" : "unsubscribed");
        if (on) {
            on_secure_subscribed();
        }
    }
}

int BleServer::handle_gap_event(ble_gap_event* event) {
    if (event == nullptr) {
        return 0;
    }
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            handle_connect(event->connect.conn_handle);
        } else {
            ESP_LOGW(kTag, "connect failed: status=%d", event->connect.status);
            if (m_adv_wanted.load() && m_synced.load()) {
                start_advertising();
            }
        }
        break;
    case BLE_GAP_EVENT_DISCONNECT:
        handle_disconnect();
        break;
    case BLE_GAP_EVENT_SUBSCRIBE:
        handle_subscribe(*event);
        break;
    case BLE_GAP_EVENT_MTU:
        if (event->mtu.channel_id == BLE_L2CAP_CID_ATT) {
            m_mtu.store(event->mtu.value);
            ESP_LOGI(kTag, "MTU=%u", static_cast<unsigned>(event->mtu.value));
        }
        break;
    case BLE_GAP_EVENT_ENC_CHANGE:
        ESP_LOGI(kTag, "encryption change: status=%d", event->enc_change.status);
        m_encrypted.store(event->enc_change.status == 0);
        break;
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &desc) == 0) {
            ble_store_util_delete_peer(&desc.peer_id_addr);
        }
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    default:
        break;
    }
    return 0;
}

int BleServerHooks::gatt_access(uint16_t conn_handle, uint16_t attr_handle,
                                ble_gatt_access_ctxt* ctxt, void* arg) {
    (void)arg;
    return BleServer::get_instance().handle_access(conn_handle, attr_handle, ctxt);
}

int BleServerHooks::gap_event(ble_gap_event* event, void* arg) {
    (void)arg;
    return BleServer::get_instance().handle_gap_event(event);
}

void BleServerHooks::on_sync() {
    BleServer::get_instance().handle_sync();
}

void BleServerHooks::on_reset(int reason) {
    BleServer::get_instance().handle_reset(reason);
}

void BleServerHooks::host_cmd_event(struct ble_npl_event* ev) {
    (void)ev;
    BleServer::get_instance().drain_host_cmds();
}

void BleServerHooks::host_task(void* param) {
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void BleServerHooks::tick_task(void* param) {
    (void)param;
    while (true) {
        vTaskDelay(pdMS_TO_TICKS(kTickPeriodMs));
        const int64_t now = esp_timer_get_time() / 1000;
        BlePlainSession::get_instance().tick(now);
        BleSecureSession::get_instance().tick(now);
        ZypherRadio::RadioPolicy::get_instance().tick(now);
    }
}

} // namespace ZypherBle
