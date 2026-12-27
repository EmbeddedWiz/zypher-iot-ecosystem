#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/logging/log.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_mgmt.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/wifi_mgmt.h>
#include <zephyr/random/random.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

#include "protocol.hpp"
#include "wifi_credentials.hpp"

LOG_MODULE_REGISTER(zypher_slave, LOG_LEVEL_INF);

namespace {

constexpr uint32_t MASTER_TIMEOUT_MS = 30000U;
constexpr uint32_t WIFI_RETRY_INTERVAL_MS = 5000U;
constexpr uint32_t DISCOVERY_INTERVAL_MS = 3000U;
constexpr uint32_t TELEMETRY_INTERVAL_MS = 2000U;
constexpr uint16_t RX_BUFFER_SIZE = 512U;
constexpr uint32_t NET_STACK_SIZE = 8192U;
constexpr uint32_t HW_STACK_SIZE = 4096U;
constexpr int THREAD_PRIORITY = 7;

constexpr gpio_pin_t STATUS_LED_PIN = 2;
constexpr gpio_pin_t RGB_RED_PIN = 4;
constexpr gpio_pin_t RGB_GREEN_PIN = 5;
constexpr gpio_pin_t RGB_BLUE_PIN = 6;
constexpr gpio_pin_t BUTTON_PIN = 0;

enum class DeviceState : uint8_t {
    SEARCHING_WIFI,
    WAITING_FOR_MASTER,
    MASTER_CONTROL
};

struct ReleasePacket {
    uint8_t packet_type;
    char master_id[16];
    uint64_t session_token;
} __attribute__((packed));

struct AppState {
    std::atomic<DeviceState> device_state{DeviceState::SEARCHING_WIFI};
    std::atomic<bool> wifi_ready{false};
    std::atomic<int64_t> last_master_activity{0};
    sockaddr_in master_addr{};
    char locked_master_id[16]{};
    uint64_t session_token{0U};
    uint64_t current_challenge{0U};
    uint8_t saved_r{0U};
    uint8_t saved_g{0U};
    uint8_t saved_b{0U};
};

AppState g_app;
size_t g_wifi_index = 0U;
net_mgmt_event_callback g_ipv4_cb;
net_mgmt_event_callback g_wifi_cb;

K_THREAD_STACK_DEFINE(g_net_stack, NET_STACK_SIZE);
K_THREAD_STACK_DEFINE(g_hw_stack, HW_STACK_SIZE);
k_thread g_net_thread;
k_thread g_hw_thread;

void safe_copy(char* dest, const char* src, size_t size) {
    if (size == 0U) {
        return;
    }

    size_t i = 0U;
    while ((i + 1U) < size && src[i] != '\0') {
        dest[i] = src[i];
        ++i;
    }
    dest[i] = '\0';
}

template <typename T>
bool read_packet(const uint8_t* buffer, int len, T& packet) {
    if (len < static_cast<int>(sizeof(T))) {
        return false;
    }
    std::memcpy(&packet, buffer, sizeof(T));
    return true;
}

bool same_master_ip(const sockaddr_in& lhs, const sockaddr_in& rhs) {
    return lhs.sin_addr.s_addr == rhs.sin_addr.s_addr;
}

class GpioManager {
public:
    static GpioManager& instance() {
        static GpioManager self;
        return self;
    }

    bool initialize() {
        gpio_dev_ = DEVICE_DT_GET(DT_NODELABEL(gpio0));
        if (!device_is_ready(gpio_dev_)) {
            LOG_ERR("GPIO controller is not ready");
            return false;
        }

        if (gpio_pin_configure(gpio_dev_, STATUS_LED_PIN, GPIO_OUTPUT_INACTIVE) < 0 ||
            gpio_pin_configure(gpio_dev_, RGB_RED_PIN, GPIO_OUTPUT_INACTIVE) < 0 ||
            gpio_pin_configure(gpio_dev_, RGB_GREEN_PIN, GPIO_OUTPUT_INACTIVE) < 0 ||
            gpio_pin_configure(gpio_dev_, RGB_BLUE_PIN, GPIO_OUTPUT_INACTIVE) < 0 ||
            gpio_pin_configure(gpio_dev_, BUTTON_PIN, GPIO_INPUT | GPIO_PULL_UP) < 0) {
            LOG_ERR("GPIO pin configuration failed");
            return false;
        }

        set_status_led(false);
        set_rgb_led(0U, 0U, 0U);
        return true;
    }

    void set_status_led(bool state) {
        if (gpio_dev_ != nullptr) {
            (void)gpio_pin_set(gpio_dev_, STATUS_LED_PIN, state ? 1 : 0);
        }
    }

    void set_rgb_led(uint8_t r, uint8_t g, uint8_t b) {
        if (gpio_dev_ != nullptr) {
            (void)gpio_pin_set(gpio_dev_, RGB_RED_PIN, r >= 128U ? 1 : 0);
            (void)gpio_pin_set(gpio_dev_, RGB_GREEN_PIN, g >= 128U ? 1 : 0);
            (void)gpio_pin_set(gpio_dev_, RGB_BLUE_PIN, b >= 128U ? 1 : 0);
        }
    }

    bool button_pressed() const {
        if (gpio_dev_ == nullptr) {
            return false;
        }
        return gpio_pin_get(gpio_dev_, BUTTON_PIN) == 0;
    }

private:
    GpioManager() = default;
    const struct device* gpio_dev_{nullptr};
};

void ipv4_event_handler(struct net_mgmt_event_callback* cb, uint32_t event, struct net_if* iface) {
    ARG_UNUSED(cb);
    ARG_UNUSED(iface);

    if (event == NET_EVENT_IPV4_ADDR_ADD) {
        g_app.wifi_ready.store(true);
        LOG_INF("IPv4 address acquired");
    }
}

void wifi_event_handler(struct net_mgmt_event_callback* cb, uint32_t event, struct net_if* iface) {
    ARG_UNUSED(cb);
    ARG_UNUSED(iface);

    if (event == NET_EVENT_WIFI_DISCONNECT_RESULT) {
        g_app.wifi_ready.store(false);
        g_app.device_state.store(DeviceState::SEARCHING_WIFI);
        g_app.session_token = 0U;
        LOG_WRN("Wi-Fi disconnected");
    }
}

void start_wifi() {
    struct net_if* iface = net_if_get_default();
    if (iface == nullptr) {
        LOG_ERR("No default network interface");
        return;
    }

    constexpr size_t credential_count = sizeof(wifi_credentials) / sizeof(wifi_credentials[0]);
    const WifiCredential& selected = wifi_credentials[g_wifi_index % credential_count];
    g_wifi_index = (g_wifi_index + 1U) % credential_count;

    wifi_connect_req_params params{};
    params.ssid = reinterpret_cast<const uint8_t*>(selected.ssid);
    params.ssid_length = std::strlen(selected.ssid);
    params.psk = reinterpret_cast<const uint8_t*>(selected.pass);
    params.psk_length = std::strlen(selected.pass);
    params.channel = WIFI_CHANNEL_ANY;
    params.security = WIFI_SECURITY_TYPE_PSK;

    const int ret = net_mgmt(NET_REQUEST_WIFI_CONNECT, iface, &params, sizeof(params));
    if (ret != 0) {
        LOG_ERR("Wi-Fi connect request failed: %d", ret);
    } else {
        LOG_INF("Connecting to Wi-Fi SSID '%s'", selected.ssid);
    }
}

void fill_mac_string(char* dest, size_t size) {
    struct net_if* iface = net_if_get_default();
    if (iface == nullptr) {
        safe_copy(dest, "00:00:00:00:00:00", size);
        return;
    }

    const struct net_linkaddr* link = net_if_get_link_addr(iface);
    if (link == nullptr || link->len < 6U) {
        safe_copy(dest, "00:00:00:00:00:00", size);
        return;
    }

    (void)snprintf(dest, size, "%02X:%02X:%02X:%02X:%02X:%02X",
                  link->addr[0], link->addr[1], link->addr[2],
                  link->addr[3], link->addr[4], link->addr[5]);
}

void send_capture_ack(int sock, const sockaddr_in& dst) {
    const uint8_t ack[] = {static_cast<uint8_t>(ZypherProtocol::PacketType::CAPTURE_ACK)};
    (void)sendto(sock, ack, sizeof(ack), 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
}

void send_release_ack(int sock, const sockaddr_in& dst) {
    const uint8_t ack[] = {static_cast<uint8_t>(ZypherProtocol::PacketType::RELEASE_ACK)};
    (void)sendto(sock, ack, sizeof(ack), 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
}

void publish_discovery(int sock) {
    g_app.current_challenge = (static_cast<uint64_t>(sys_rand32_get()) << 32U) | sys_rand32_get();

    ZypherProtocol::DiscoveryPacket pkt{};
    safe_copy(pkt.board_name, "Zephyr-S3", sizeof(pkt.board_name));
    safe_copy(pkt.service_class, "LED_SYSTEM", sizeof(pkt.service_class));
    safe_copy(pkt.serial_number, "SN-ZEPHYR-01", sizeof(pkt.serial_number));
    fill_mac_string(pkt.mac_address, sizeof(pkt.mac_address));
    pkt.challenge_nonce = g_app.current_challenge;

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(ZypherProtocol::BROADCAST_PORT);
    dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);

    (void)sendto(sock, &pkt, sizeof(pkt), 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
}

void publish_telemetry(int sock) {
    ZypherProtocol::TelemetryPacket pkt{};
    pkt.uptime_seconds = static_cast<uint32_t>(k_uptime_get() / 1000);
    pkt.cpu_temperature = 36.5f;
    pkt.button_state = GpioManager::instance().button_pressed() ? 1U : 0U;
    pkt.core_0_load = 15U;
    pkt.core_1_load = 5U;

    (void)sendto(sock, &pkt, sizeof(pkt), 0,
                 reinterpret_cast<const sockaddr*>(&g_app.master_addr),
                 sizeof(g_app.master_addr));
}

void handle_capture(int sock, const uint8_t* rx_buffer, int len, const sockaddr_in& src_addr) {
    ZypherProtocol::CapturePacket cap{};
    if (!read_packet(rx_buffer, len, cap)) {
        return;
    }

    const uint64_t expected = ZypherProtocol::compute_response(
        g_app.current_challenge,
        ZypherProtocol::PRE_SHARED_SECRET);

    if (cap.challenge_response != expected) {
        LOG_WRN("Rejected capture request: invalid challenge response");
        return;
    }

    g_app.device_state.store(DeviceState::MASTER_CONTROL);
    g_app.master_addr = src_addr;
    g_app.session_token = cap.challenge_response;
    safe_copy(g_app.locked_master_id, cap.master_id, sizeof(g_app.locked_master_id));
    g_app.last_master_activity.store(k_uptime_get());

    send_capture_ack(sock, src_addr);
    GpioManager::instance().set_rgb_led(g_app.saved_r, g_app.saved_g, g_app.saved_b);
    LOG_INF("Control granted to '%s'", g_app.locked_master_id);
}

void handle_control(const uint8_t* rx_buffer, int len, const sockaddr_in& src_addr) {
    ZypherProtocol::ControlPacket ctrl{};
    if (!read_packet(rx_buffer, len, ctrl)) {
        return;
    }

    if (g_app.device_state.load() != DeviceState::MASTER_CONTROL ||
        ctrl.session_token != g_app.session_token ||
        !same_master_ip(src_addr, g_app.master_addr) ||
        std::memcmp(ctrl.master_id, g_app.locked_master_id, sizeof(ctrl.master_id)) != 0) {
        LOG_WRN("Rejected unauthorized control packet");
        return;
    }

    g_app.last_master_activity.store(k_uptime_get());
    g_app.saved_r = ctrl.led_r;
    g_app.saved_g = ctrl.led_g;
    g_app.saved_b = ctrl.led_b;

    GpioManager::instance().set_status_led(ctrl.status_led == 1U);
    GpioManager::instance().set_rgb_led(ctrl.led_r, ctrl.led_g, ctrl.led_b);
}

void handle_release(int sock, const uint8_t* rx_buffer, int len, const sockaddr_in& src_addr) {
    ReleasePacket release{};
    if (!read_packet(rx_buffer, len, release)) {
        return;
    }

    if (g_app.device_state.load() != DeviceState::MASTER_CONTROL ||
        release.session_token != g_app.session_token ||
        !same_master_ip(src_addr, g_app.master_addr) ||
        std::memcmp(release.master_id, g_app.locked_master_id, sizeof(release.master_id)) != 0) {
        LOG_WRN("Rejected unauthorized release packet");
        return;
    }

    send_release_ack(sock, src_addr);
    g_app.device_state.store(DeviceState::WAITING_FOR_MASTER);
    g_app.session_token = 0U;
    std::memset(g_app.locked_master_id, 0, sizeof(g_app.locked_master_id));
    LOG_INF("Control session released");
}

void network_thread(void*, void*, void*) {
    start_wifi();

    const int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        LOG_ERR("UDP socket creation failed: errno %d", errno);
        return;
    }

    int broadcast_opt = 1;
    (void)setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &broadcast_opt, sizeof(broadcast_opt));

    const int flags = fcntl(sock, F_GETFL, 0);
    (void)fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    sockaddr_in local_addr{};
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    local_addr.sin_port = htons(ZypherProtocol::BROADCAST_PORT);

    if (bind(sock, reinterpret_cast<const sockaddr*>(&local_addr), sizeof(local_addr)) < 0) {
        LOG_ERR("UDP bind failed: errno %d", errno);
        (void)close(sock);
        return;
    }

    uint64_t last_discovery_sent = 0U;
    uint64_t last_telemetry_sent = 0U;
    uint64_t last_wifi_attempt = k_uptime_get();
    uint8_t rx_buffer[RX_BUFFER_SIZE]{};

    while (true) {
        const uint64_t now_ms = k_uptime_get();
        const bool wifi_ready = g_app.wifi_ready.load();
        const DeviceState state = g_app.device_state.load();

        if (!wifi_ready) {
            if ((now_ms - last_wifi_attempt) >= WIFI_RETRY_INTERVAL_MS) {
                last_wifi_attempt = now_ms;
                start_wifi();
            }

            if (state != DeviceState::SEARCHING_WIFI) {
                g_app.device_state.store(DeviceState::SEARCHING_WIFI);
                g_app.session_token = 0U;
            }
        } else if (state == DeviceState::SEARCHING_WIFI) {
            g_app.device_state.store(DeviceState::WAITING_FOR_MASTER);
            LOG_INF("Network is ready, discovery enabled");
        }

        if (g_app.device_state.load() == DeviceState::MASTER_CONTROL &&
            (now_ms - g_app.last_master_activity.load()) >= MASTER_TIMEOUT_MS) {
            g_app.device_state.store(DeviceState::WAITING_FOR_MASTER);
            g_app.session_token = 0U;
            std::memset(g_app.locked_master_id, 0, sizeof(g_app.locked_master_id));
            LOG_WRN("Master watchdog timeout");
        }

        if (g_app.device_state.load() == DeviceState::WAITING_FOR_MASTER &&
            (now_ms - last_discovery_sent) >= DISCOVERY_INTERVAL_MS) {
            last_discovery_sent = now_ms;
            publish_discovery(sock);
        }

        if (g_app.device_state.load() == DeviceState::MASTER_CONTROL &&
            (now_ms - last_telemetry_sent) >= TELEMETRY_INTERVAL_MS) {
            last_telemetry_sent = now_ms;
            publish_telemetry(sock);
        }

        sockaddr_in src_addr{};
        socklen_t addr_len = sizeof(src_addr);
        const int len = recvfrom(sock, rx_buffer, sizeof(rx_buffer), 0,
                                 reinterpret_cast<sockaddr*>(&src_addr), &addr_len);
        if (len > 0) {
            switch (rx_buffer[0]) {
            case static_cast<uint8_t>(ZypherProtocol::PacketType::MASTER_CAPTURE):
                handle_capture(sock, rx_buffer, len, src_addr);
                break;
            case static_cast<uint8_t>(ZypherProtocol::PacketType::MASTER_CONTROL):
                handle_control(rx_buffer, len, src_addr);
                break;
            case static_cast<uint8_t>(ZypherProtocol::PacketType::MASTER_RELEASE):
                handle_release(sock, rx_buffer, len, src_addr);
                break;
            default:
                break;
            }
        }

        k_sleep(K_MSEC(10));
    }
}

void hardware_thread(void*, void*, void*) {
    bool pulse = false;

    while (true) {
        const DeviceState state = g_app.device_state.load();

        if (state == DeviceState::SEARCHING_WIFI) {
            pulse = !pulse;
            GpioManager::instance().set_status_led(pulse);
            GpioManager::instance().set_rgb_led(0U, 0U, pulse ? 160U : 0U);
            k_sleep(K_MSEC(500));
        } else if (state == DeviceState::WAITING_FOR_MASTER) {
            pulse = !pulse;
            GpioManager::instance().set_status_led(false);
            GpioManager::instance().set_rgb_led(0U, 0U, pulse ? 64U : 0U);
            k_sleep(K_MSEC(1000));
        } else {
            k_sleep(K_MSEC(200));
        }
    }
}

} // namespace

int main(void) {
    LOG_INF("Booting Zephyr Slave");

    net_mgmt_init_event_callback(&g_ipv4_cb, ipv4_event_handler, NET_EVENT_IPV4_ADDR_ADD);
    net_mgmt_add_event_callback(&g_ipv4_cb);

    net_mgmt_init_event_callback(&g_wifi_cb, wifi_event_handler, NET_EVENT_WIFI_DISCONNECT_RESULT);
    net_mgmt_add_event_callback(&g_wifi_cb);

    if (!GpioManager::instance().initialize()) {
        return -ENODEV;
    }

    k_tid_t net_tid = k_thread_create(&g_net_thread, g_net_stack,
                                      K_THREAD_STACK_SIZEOF(g_net_stack),
                                      network_thread, nullptr, nullptr, nullptr,
                                      THREAD_PRIORITY, 0, K_NO_WAIT);
    k_thread_name_set(net_tid, "zypher_net");
    k_thread_cpu_pin(net_tid, 0);

    k_tid_t hw_tid = k_thread_create(&g_hw_thread, g_hw_stack,
                                     K_THREAD_STACK_SIZEOF(g_hw_stack),
                                     hardware_thread, nullptr, nullptr, nullptr,
                                     THREAD_PRIORITY, 0, K_NO_WAIT);
    k_thread_name_set(hw_tid, "zypher_hw");
    k_thread_cpu_pin(hw_tid, 1);

    return 0;
}
