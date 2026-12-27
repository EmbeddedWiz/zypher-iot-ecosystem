/**
 * Discovery announcements for the plain UDP channel.
 *
 * The challenge rotation and the packet layout are pure rules in
 * discovery_rules.*; this file only supplies device data and sends the
 * datagram.
 */

#include "network_processor.hpp"

#include <cstdio>
#include <cstring>
#include "esp_mac.h"
#include "esp_random.h"
#include "lwip/sockets.h"

#include "protocol.hpp"
#include "device_identity.hpp"
#include "modules/device_module.hpp"

namespace {

ZypherNet::DiscoveryFields current_fields(char (&mac_text)[18]) {
    uint8_t mac[6];
    (void)esp_read_mac(mac, ESP_MAC_WIFI_STA);
    (void)snprintf(mac_text, sizeof(mac_text), "%02X:%02X:%02X:%02X:%02X:%02X",
                   mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    ZypherNet::DiscoveryFields fields;
    fields.board_name = DeviceIdentity::kBoardName;
    fields.service_class = ZypherModules::active().service_class();
    fields.serial_number = DeviceIdentity::kSerial;
    fields.mac_address = mac_text;
    fields.protocol_version = ZypherProtocol::PROTOCOL_VERSION;
    fields.capability_flags = DeviceIdentity::kCapabilities;
    fields.secure_port = ZypherProtocol::DEFAULT_SECURE_PORT;
    fields.firmware_version = DeviceIdentity::kFirmwareVersion;
#if CONFIG_ZYPHER_ENABLE_TLS
    fields.cert_fp_8 = DeviceIdentity::cert_fingerprint_first8();
#endif
    fields.device_type = static_cast<uint8_t>(ZypherModules::active().device_type());
    return fields;
}

} // namespace

void NetworkProcessor::maybe_send_discovery(int sock, uint64_t now_ms,
                                            uint64_t& last_discovery_sent) {
    const DeviceState state = m_state.load();
    if (((state != DeviceState::WAITING_FOR_MASTER) &&
         (state != DeviceState::MASTER_CONTROL)) ||
        ((now_ms - last_discovery_sent) < NetConfig::DISCOVERY_INTERVAL_MS)) {
        return;
    }
    last_discovery_sent = now_ms;
    // Rotate challenge using Hardware TRNG
    m_challenges.rotate((static_cast<uint64_t>(esp_random()) << 32) | esp_random());

    char mac_text[18];
    const ZypherNet::DiscoveryFields fields = current_fields(mac_text);
    ZypherProtocol::DiscoveryPacket pkt;
    ZypherNet::fill_discovery_packet(pkt, fields, m_challenges.current);

    struct sockaddr_in dest_addr = {};
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(ZypherProtocol::BROADCAST_PORT);
    dest_addr.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    (void)sendto(sock, &pkt, sizeof(pkt), 0,
                 reinterpret_cast<const struct sockaddr*>(&dest_addr), sizeof(dest_addr));
}
