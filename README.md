# Zypher — Modular Industrial Embedded Control Platform

Zypher is a modular embedded control platform designed for industrial
equipment: lighting and LED systems, electric drives and motor controllers,
gates, doors and shutters, pumps and valves, relay and power controllers,
sensors, monitoring and telemetry, and specialized controllers for a single
machine or cell.

Local control logic, sensor processing, interlocks and safe states stay on
the controller. An Android device is an **Operator Interface** for
configuration, monitoring and control; it is not the central controller of
the process. Zypher is not a replacement for a programmable logic controller
(PLC) or a safety controller. It can work next to them. Safety functions that
must be certified stay in a certified safety system.

This repository holds the first complete **reference implementation** of the
platform: an ESP32-S3 board running FreeRTOS firmware written with ESP-IDF,
and an Android Operator Interface written in Kotlin with Jetpack Compose.
The system connects over Wi-Fi (plain UDP or TLS 1.2/1.3) and Bluetooth LE
GATT, authenticates with ECDSA one-time passwords, updates firmware with
signed A/B OTA images and shows connectivity on the board itself.

The architecture is designed to support future ports to STM32, NXP and other
MCU families through platform-specific hardware and security providers.
ESP32-S3 is currently the only complete reference implementation.

<p align="center">
  <img src="assets/Screenshot_connected.png" width="280" alt="Zypher Android Operator Interface connected over TLS">
  <br>
  <em>Android Operator Interface: device inventory, secure TLS session, live telemetry and RGB control.</em>
</p>

[![Reference platform: ESP32-S3](https://img.shields.io/badge/Reference%20platform-ESP32--S3-orange)](https://www.espressif.com/en/products/socs/esp32-s3)
[![RTOS: FreeRTOS](https://img.shields.io/badge/RTOS-FreeRTOS-blue)](https://www.freertos.org/)
[![Android: Kotlin + Compose](https://img.shields.io/badge/Android-Kotlin%20%2B%20Compose-3DDC84)](https://developer.android.com/jetpack/compose)
[![Protocol: custom binary](https://img.shields.io/badge/Protocol-custom%20binary-lightgrey)](common/include/protocol.hpp)

## Contents

- [Project scope](#project-scope)
- [Known technical debt](#known-technical-debt)
- [Overview](#overview)
- [Features and status](#features-and-status)
- [Platform architecture](#platform-architecture)
  - [Layers](#layers)
  - [Layer responsibilities](#layer-responsibilities)
  - [Dependency rules](#dependency-rules)
  - [Capability model](#capability-model)
  - [Platform-independent and platform-specific parts](#platform-independent-and-platform-specific-parts)
  - [Reference implementation mapping](#reference-implementation-mapping)
- [System architecture](#system-architecture)
  - [System diagram](#system-diagram)
  - [Terminology](#terminology)
  - [Framing](#framing)
  - [Secure session flow](#secure-session-flow)
  - [Transports](#transports)
  - [Bluetooth LE GATT](#bluetooth-le-gatt)
  - [Radio power policy](#radio-power-policy)
  - [Multi-device model](#multi-device-model)
- [Development philosophy and principles](#development-philosophy-and-principles)
- [Security](#security)
  - [Security model](#security-model)
  - [Development Mode vs Product Security Mode](#development-mode-vs-product-security-mode)
  - [Why the development keys are in the build](#why-the-development-keys-are-in-the-build)
  - [Identities and authentication](#identities-and-authentication)
  - [Access rights](#access-rights)
  - [Key inventory and separation](#key-inventory-and-separation)
  - [OTA security](#ota-security)
  - [Threat summary](#threat-summary)
  - [Known limitations](#known-limitations)
  - [Android Operator Interface (product requirements)](#android-operator-interface-product-requirements)
- [ESP32-S3 hardware security](#esp32-s3-hardware-security)
  - [Hardware features](#hardware-features)
  - [What ESP32-S3 does not have](#what-esp32-s3-does-not-have)
  - [Identity options: A, B and C](#identity-options-a-b-and-c)
  - [Decision criteria and next step](#decision-criteria-and-next-step)
- [Hardware Abstraction Layer](#hardware-abstraction-layer)
  - [HAL interfaces](#hal-interfaces)
  - [Drivers above the HAL](#drivers-above-the-hal)
  - [Porting checklist for a new MCU](#porting-checklist-for-a-new-mcu)
  - [HAL testing](#hal-testing)
- [Platform Security Provider](#platform-security-provider)
  - [Key origin and identity](#key-origin-and-identity)
  - [Capability report](#capability-report)
  - [Provider interface](#provider-interface)
  - [No silent fallback and error handling](#no-silent-fallback-and-error-handling)
  - [Key lifecycle](#key-lifecycle)
  - [Provider implementations](#provider-implementations)
  - [TLS integration](#tls-integration)
- [Hardware security capability matrix](#hardware-security-capability-matrix)
  - [ESP32-S3](#esp32-s3)
  - [STM32 families](#stm32-families)
  - [NXP families](#nxp-families)
  - [External secure elements](#external-secure-elements)
  - [Product Security Mode requirements](#product-security-mode-requirements)
  - [Verification procedure](#verification-procedure)
- [Migration roadmap](#migration-roadmap)
  - [Ground rules](#ground-rules)
  - [Phases](#phases)
  - [Order summary](#order-summary)
- [Project layout](#project-layout)
- [Build](#build)
  - [Requirements](#requirements)
  - [Wi-Fi credentials](#wi-fi-credentials)
  - [Keys and certificates](#keys-and-certificates)
  - [Firmware profiles and version scheme](#firmware-profiles-and-version-scheme)
  - [Android app](#android-app)
  - [Host tests](#host-tests)
  - [Continuous integration](#continuous-integration)
  - [Zephyr port](#zephyr-port)
- [Using the app](#using-the-app)
- [OTA from the PC](#ota-from-the-pc)
- [Testing](#testing)
- [License](#license)

## Project scope

Zypher is a learning and portfolio project. It shows how a complete
embedded control chain can be built with an ESP32-S3 controller and an
Android Operator Interface. The repository is not a product and is not
certified for industrial or safety use.

What the code in this repository does today:

- ESP32-S3 FreeRTOS firmware with UDP discovery, plain UDP, TLS 1.2/1.3
  over TCP, BLE GATT in BT PLAIN and BT SECURE modes, one owner per
  device, radio power policy, LED and relay modules, and signed A/B OTA;
- Android Operator Interface in Kotlin and Jetpack Compose with inventory,
  control, telemetry, OTA upload and JVM unit tests;
- project PKI and firmware signing tools, a PC firmware server and host
  C++ tests.

What is only a design target and has no code yet is listed in
[Designed in the architecture, not implemented](#designed-in-the-architecture-not-implemented).
The board runs in a development configuration: Secure Boot, Flash
Encryption, eFuse provisioning and hardware-backed keys are not enabled,
and the Android app uses a demonstration signing key stored in the APK.
See [Why the development keys are in the build](#why-the-development-keys-are-in-the-build).

## Known technical debt

- **No Platform Security Provider or mode model in code.** The PSP
  interface, capability report, Development / Product modes and HAL
  interfaces exist only as a design in this README.
- **Motor and microphone are protocol values only.** Device types 3 and 4
  have no firmware module; the firmware has LED and relay modules, and
  Android shows an info-only panel for other types.
- **Demo signing key in the APK.** `OtpSigner` loads
  `res/raw/zypher_master_dev.p8` instead of an Android Keystore key.
- **Zephyr port is a draft.** The `Zephyr/` folder is an early plain UDP
  draft, not at feature parity.

## Overview

The reference configuration implements the communication and security
chain of the platform in its current development configuration (called
Development Mode in the design; the firmware has no runtime mode switch):

- UDP discovery on port 1234 and BLE advertising announce the board;
- a phone or a PC can open a plain UDP session (legacy challenge-response)
  or an encrypted TLS 1.2/1.3 session on TCP port 8443;
- Bluetooth LE GATT provides an alternative control transport in BT PLAIN
  and BT SECURE modes;
- one owner controls the device at a time; the session registry, leases and
  security policy are enforced on the controller;
- the controller runs local device modules: a status/RGB LED module with a
  button, and a relay module;
- firmware updates are signed ECDSA images delivered over the authenticated
  TLS session to an A/B partition table;
- only one radio is kept active during an established session, and both
  radios are available at rest and after a link loss (see
  [Radio power policy](#radio-power-policy)).

Everything else in this document that is described as a target architecture,
a port plan or a future experiment is not implemented yet and is marked as
such.

## Features and status

### Implemented now

- **Device modules.** The reference firmware implements two equipment
  modules: a status/RGB LED module with button state, and a relay module.
  The other equipment types named at the top are target applications of the
  platform, not implemented functions yet. The module is selected at build
  time in the Kconfig menu "Zypher Device Module" (LED is the default).
- **Discovery.** The board broadcasts a 92-byte discovery packet over UDP
  port 1234: packet type, board name, service class, serial number, MAC,
  challenge nonce, protocol version (2), capability flags, secure port,
  firmware version, the first 8 bytes of the certificate SHA-256 and device
  type. The v2 tail is append-only, so legacy parsers still read the first
  75 bytes; the device type is the last byte (offset 91). The same identity
  is advertised over BLE.
- **Two networks, one protocol.** Wi-Fi and Bluetooth LE carry the same
  frame format. The Android inventory shows one row per interface per
  serial, with latency measured from real traffic.
- **Plain UDP mode.** Legacy FNV-1a / MurmurHash3 challenge-response login
  with the public PSK. Kept for compatibility and for boards without TLS
  credentials. It gives no confidentiality and no real authentication.
- **Secure IP mode.** TLS 1.2 / 1.3 over TCP (port 8443) with the project
  CA, a per-device ECDSA P-256 certificate, serial and fingerprint checks,
  and an ECDSA one-time password (OTP) signed by the phone.
- **Bluetooth LE transport over GATT:**
  - **BT PLAIN** — the same legacy PSK challenge as plain UDP, no pairing
    and no link encryption.
  - **BT SECURE** — LE Secure Connections bonding, encrypted
    characteristics, a device identity proof signed by the device key, then
    the same OTP flow as TLS.
- **One owner at a time.** A lease-based session registry (`SessionRegistry`)
  on the firmware handles one active session per device. Plain control
  frames are blocked while a secure session owns the device.
- **Fast re-attach.** `MASTER_RESUME` lets the phone return to a live
  session without a full capture. The TLS session stays open for a short
  time after the link drops, and the phone can reconnect over the other
  transport if needed.
- **Radio power policy.** Both radios are on at rest. While a session is
  active on one radio, the other is switched off. After a link loss a radio
  comes back according to loss thresholds (30 s / 60 s).
- **LED control.** Status LED, RGB color with smooth fades and BOOT button
  state in telemetry. The RGB output follows the last CONTROL frame in every
  phase, so a dropped link never repaints the light. An optional build-time
  flag (`CONFIG_ZYPHER_LED_IDLE_PATTERNS`) adds blue flash without Wi-Fi and
  smooth blue breathing while waiting for a master, until the first CONTROL
  from the phone.
- **Telemetry every 2 seconds.** Uptime, chip temperature, button state and
  actuator state (color, status bit).
- **Signed OTA updates** over the TLS session: A/B partition table, SHA-256
  digest, ECDSA signature verified before the target slot is erased, boot
  slot switched only at the end. A power loss during transfer keeps the old
  firmware bootable.
- **Device types.** Discovery carries `device_type`: 0 = legacy/unknown,
  1 = LED controller, 2 = relay, 3 = motor, 4 = microphone. The firmware
  routes CONTROL payloads to the active module. On Android, `DevicePanel`
  draws the shared header and status cards and selects the control surface
  by type from separate files in `ui/device/`: `LedDevicePanel` (RGB
  sliders), `RelayDevicePanel` (relay switch) or `GenericDevicePanel`
  (info-only panel for motor, microphone and unknown types).
- **Android app.** Device inventory with IP and BT rows, transport mode
  selector (plain UDP, TLS, BT PLAIN, BT SECURE), foreground service keeping
  the session alive in the background, OTA screen with a PC firmware server
  and automatic install over TLS when a single board is visible.
- **PC tools.** PKI generation, device certificate and credential export,
  firmware signing, a small HTTP catalog server and an end-to-end client.
- **Tests.** Host C++ tests for framing, protocol layout, session registry,
  watchdog policy, frame assembler, network rules (discovery, plain session,
  telemetry, watchdog) and BLE frame assembly (plus a GoogleTest suite);
  Android JVM unit tests for frame codec, packet codec, transport policy,
  BLE parsing, BLE frame assembler, device proof, identity verifier,
  firmware trust and OTP signing.

### Designed in the architecture, not implemented

These parts exist as a design in the platform documents and have no working
code in the repository yet:

- Hardware Abstraction Layer interfaces and platform drivers for GPIO, PWM,
  ADC, timers, storage, watchdog and serial interfaces (UART, SPI, I2C, CAN).
- Platform Security Provider interface and the Development / Product
  Security Mode model.
- Per-installation Operator Interface identity, public-key enrollment,
  roles and revocation.
- Access list with roles and revocation on the controller.
- Additional communication adapters: Ethernet, RS-485, CAN.
- Security capability reporting from the controller to the Operator
  Interface.
- Secure Boot, Flash Encryption, eFuse provisioning, anti-rollback and
  hardware-backed identity keys (separate experiments on a spare board).
- A Zephyr port at feature parity: the `Zephyr/` folder is an early plain
  UDP draft only.

### Future functions

These are application areas the architecture is meant to support. They are
not implemented and are not features of Zypher today:

- motor and drive control;
- position feedback and closed-loop control;
- analog inputs, such as 4-20 mA sensors, pressure or level sensors;
- industrial fieldbus protocols (Modbus, CANopen, PROFINET and similar);
- equipment-specific control logic for gates, pumps, valves and other
  machines.

## Platform architecture

The platform is split into layers with clear responsibilities. This is the
target architecture; the current ESP32-S3 firmware is one application with
a small set of modules, and the network and Android code is split into
focused files and packages, but the layer boundaries are not extracted into
separate interfaces yet. The mapping at the end of this section shows where
each part lives today.

### Layers

```text
+---------------------------------------------------------------------+
|                   Operator Interface (Android)                      |
|              configuration, monitoring, operator commands           |
+-------------------------------+-------------------------------------+
                                |  Zypher protocol over a transport
+-------------------------------v-------------------------------------+
| Communication Layer                                                 |
|   Wi-Fi (UDP, TLS/TCP) | BLE GATT | future: Ethernet, RS-485, CAN   |
+---------------------------------------------------------------------+
| Zypher Core                                                         |
|   framing, protocol, sessions and leases, device management,        |
|   capability model, security policy, OTA state machine              |
+------------------+----------------------+---------------------------+
| Device Application| Hardware Abstraction | Platform Security         |
| Layer             | Layer (HAL)          | Provider (PSP)            |
| equipment logic,  | GPIO, ADC, PWM,      | identity, sign, verify,   |
| interlocks, safe  | timers, storage,     | HMAC, symmetric crypto,   |
| states, telemetry | watchdog, interfaces | RNG, capability reporting |
+------------------+----------------------+---------------------------+
| Platform adaptation: ESP32-S3 (reference), future: STM32, NXP, other   |
+---------------------------------------------------------------------+
```

### Layer responsibilities

| Layer | Responsibility |
|---|---|
| **Operator Interface** (Android) | configuration, monitoring, operator commands, OTA client |
| **Communication Layer** | Wi-Fi (plain UDP, TLS/TCP), BLE GATT, future Ethernet, RS-485, CAN |
| **Zypher Core** | protocol and framing, sessions and leases, device management, capability model, security policy, OTA state machine |
| **Device Application Layer** | equipment logic, interlocks, safe states, telemetry |
| **Hardware Abstraction Layer (HAL)** | GPIO, ADC, PWM, timers, storage, watchdog, communication peripherals |
| **Platform Security Provider (PSP)** | access to MCU hardware cryptography, device identity, key lifecycle, capability reporting |

**Zypher Core** is platform-independent code. It owns the frame format and
protocol packet layouts (`common/include/`), the session model (one owner at
a time, leases, tokens, resume), the session flow (secure hello, one-time
password, capture, release), device identity fields and the functional
capability model, the security policy model, the OTA state machine and
image checks, and the radio power policy. Core does not call MCU registers
or ESP-IDF APIs directly; it uses HAL, PSP and Communication interfaces.

**Device Application Layer** is the equipment logic for one device type. It
stays common code as long as it uses only HAL, PSP and Communication
interfaces. Examples are a light controller (RGB output, fades, state
retention), a relay or power controller (outputs, interlocks, minimum off
time), a gate or valve controller (end switches, travel time, safe stop)
and a sensor node (sampling, limits, alarms, telemetry). Each device type
declares its functional type and service class; the current firmware
already uses this idea through `DeviceModule`, `LedModule` and
`RelayModule`. Rules for this layer:

- Interlocks and safe states are enforced here, not in the Android app.
- Communication loss is handled by controller-local policy. The actuator
  response depends on the equipment profile and its hazard analysis; it is
  never determined solely by the Android application.
- A command from the Operator Interface is a request. The device decides
  whether it is allowed in the current state.

**Hardware Abstraction Layer** gives device logic access to MCU peripherals
through interfaces: GPIO, ADC, PWM, timers, persistent storage, watchdog
and communication interfaces such as UART, SPI, I2C and CAN. Each MCU
family has its own implementation below the same interface. The HAL is a
peripheral layer, not an RTOS wrapper: task creation, queues and timing
stay in the platform layer. The Hardware Abstraction Layer section below
describes the interface.

**Platform Security Provider** (target design, not implemented) would give
Zypher access to device identity and hardware cryptography: key storage,
key generation, signing, verification, HMAC, symmetric operations and
random numbers. It would also report which capabilities the platform really
has. The Platform Security Provider section describes the planned
interface.

**Communication Layer** carries frames between the controller and the
Operator Interface, and in the future between controllers. Current
adapters are Wi-Fi (plain UDP discovery and control, TLS 1.2/1.3 over TCP
for secure sessions and OTA) and Bluetooth LE (GATT with BT PLAIN and BT
SECURE). Planned adapters for the industrial profile, not implemented, are
Ethernet (wired IP transport and a future HTTP/TLS OTA server), RS-485
(Modbus-like or Zypher-over-serial links to sub-devices) and CAN (motor
drives, sensors and machine networks). A new adapter implements transport
send/receive and a HAL peripheral binding. It does not get its own protocol
or its own session rules.

### Dependency rules

The architecture uses one direction of dependency:

```text
Device Application  ->  HAL, PSP, Communication interfaces
Zypher Core         ->  HAL, PSP, Communication interfaces
HAL / PSP / Comm    ->  platform SDK (ESP-IDF, STM32Cube, MCUXpresso, ...)
```

1. Common code must not include vendor SDK headers (`esp_*.h`, `driver/`,
   `stm32*.h`, `fsl_*.h`) or call vendor functions directly.
2. Platform code must not change protocol rules or session policy. If a
   platform cannot support a feature, it returns `NOT_SUPPORTED` and the
   capability report shows it.
3. A platform provider may expose a hardware operation only when the
   operation really runs in hardware. A software replacement has its own
   type and is visible in the capability report.
4. The device enforces policy. The Android app displays and requests; it
   does not decide access rights.
5. Host tests exercise common code with mock HAL, PSP and transport
   implementations. Hardware builds swap in real implementations.

### Capability model

Zypher uses two kinds of capabilities.

**Functional capabilities** describe what the controller can do for the
operator: transports (PLAIN_UDP, TLS_TCP, BLE_GATT), OTP, OTA, device type,
service class and firmware version. The current `DiscoveryPacket` and the
BLE advertisement already carry these. The Android app disables a mode if
the device did not advertise it.

**Hardware security capabilities** are a planned part of the capability
model. In the target design they come from the PSP and include protected
key storage, key generation in a protected domain, hardware signing,
supported algorithms, hardware HMAC, hardware symmetric crypto, secure
boot, flash protection, hardware RNG and provisioning mechanisms. They
would be used by the controller to decide which security mode it can
claim, and can be reported to an authorized Operator Interface for
diagnostics. The current firmware has no PSP and does not report these
capabilities.

The capability report is data, not a promise to hide weaknesses. A board
with software keys reports software keys. That is the rule the target
mode model is built on; today the firmware has no report to show.

### Platform-independent and platform-specific parts

| Part | Classification | Notes |
|---|---|---|
| Frame codec, protocol packets, signing message layouts | Common | `common/include/` |
| Session registry, lease rules, capture flow | Common | Enforced on the controller |
| Capability model and functional device types | Common | Advertised in discovery |
| Device application logic | Common | Written against HAL/PSP interfaces |
| Security policy and mode model | Common | Development / Product modes (design only) |
| OTA state machine and verification rules | Common | Image storage goes through HAL |
| Android protocol client, trust logic, UI | Common for the interface | Talks only through the protocol |
| GPIO, ADC, PWM, timers, storage, watchdog | Platform-specific | HAL implementations |
| Wi-Fi, BLE and radio power control | Platform-specific adapter | Behind the Communication interface |
| Identity key storage and signing | Platform-specific | PSP provider |
| Secure Boot, flash encryption, eFuse/OTP | Platform-specific | Future separate experiments |
| RTOS, build system, partition layout | Platform-specific | FreeRTOS/ESP-IDF for the reference |

### Reference implementation mapping

The current ESP32-S3 firmware runs all responsibilities in one binary,
split into focused modules (`net/`, `transport/`, `security/`, `ota/`), and
the Android app is split into `network/`, `transport/`, `security/`, `ota/`
and `ui/` packages. This table is a map, not a claim that the code already
follows the target layering.

| Target layer | Current location (ESP32-S3 reference) |
|---|---|
| Zypher Core — protocol and framing | `common/include/protocol.hpp`, `common/include/framing.hpp`, `FreeRTOS/main/transport/frame_handler.*`, `frame_assembler.hpp` |
| Zypher Core — sessions and policy | `FreeRTOS/main/session_registry.hpp`, `policy_store.*`, `radio_policy.*`, `watchdog_policy.hpp` |
| Device Application Layer | `FreeRTOS/main/modules/` (`device_module.hpp`, `led_module.*`, `relay_module.*`, `active_module.cpp`), active module selection |
| Hardware Abstraction Layer | `FreeRTOS/main/gpio_manager.*`, `temp_sensor_manager.hpp`, NVS calls in `policy_store.cpp`, LED strip driver (RMT), ESP-IDF timers and watchdogs |
| Security code (no PSP interface yet) | `FreeRTOS/main/security/credential_store.*`, `tls_config.*`, `otp_verifier.*`, `certs/` generated assets; direct mbedTLS ECDSA |
| Communication Layer | `FreeRTOS/main/wifi_manager.hpp`, `network_processor.hpp/.cpp` with `net/*` (plain UDP, discovery, telemetry, watchdog), `transport/` (TLS TCP, BLE GATT, frame assembly), `ble_server.*`, `radio_policy.*` |
| Operator Interface | `Android_Ctrl/` (`network/` engine and session manager, `transport/` adapters, protocol codec, security verifiers, OTA client, `ui/` Compose screens with `ui/device/` panels per device type) |
| Provisioning tools | `tools/tls/` (PKI, device assets, firmware signing, PC firmware server) |

## System architecture

### System diagram

```text
                         +-------------------------------------+
                         |      Android Operator Interface     |
                         |  Compose UI / inventory / OTA       |
                         +----------+-----------+--------------+
                                    |           |
              Wi-Fi adapter         |           |        BLE adapter
              (IP transport)        |           |        (BT transport)
                       +------------+           +------------+
                       |                                     |
             UDP :1234 (plain)                  GATT (BT PLAIN,
             TLS/TCP :8443                      BT SECURE)
                       |                                     |
                       +------------+           +------------+
                                    |           |
                         +----------v-----------v--------------+
                         |       ESP32-S3 FreeRTOS controller  |
                         |  FrameHandler / SessionRegistry     |
                         |  RadioPolicy / OtaService           |
                         |  Device modules / security / OTA    |
                         +-------------------------------------+
```

The Android app is the Operator Interface. Device state, session ownership,
radio policy, OTA checks and access policy are enforced on the controller,
so communication loss is handled by controller-local policy, not by the
Android application.

### Terminology

- **Adapters:** Wi-Fi and BLE.
- **Transports:** IP and BT.
- **Protocols:** plain UDP and TLS for IP; BLE GATT (plain or secure) for BT.

### Framing

Framing is transport-independent. Every transport carries the same frame:

```text
+------------------+----------+-------+-------------------+
| payload_len LE16 | type u8  | flags | payload (N bytes) |
+------------------+----------+-------+-------------------+
```

`payload_len` is 1..4096. The frame header is 4 bytes. The only encoders are
`common/include/framing.hpp` (C++) and
`Android_Ctrl/app/src/main/java/com/embeddedwiz/mcunix/framing/FrameCodec.kt`
(Kotlin); they are mirrors and are tested with the same boundary cases.
Every transport moves the same bytes: no transport-specific fields may leak
into packet layouts. Session tokens, OTP, OTA and telemetry live in the
payload, never in the socket or GATT layer.

- Plain UDP: one datagram per frame (`payload_len` must fit the datagram).
- TLS/TCP: read exactly the 4-byte header, then read exactly `payload_len`
  bytes; partial reads are looped.
- BLE: one GATT notification or write can carry a fragment. The receiving
  side reassembles frames from the byte stream; reassembly is transport-local
  and the frame handler never sees fragments. Incoming GATT writes are
  limited to 600 bytes per write. If a sender fails on a later fragment, the
  device closes the link instead of keeping a partial frame; both sides start
  a fresh stream after reconnect. A host reset reports link-down to both
  sessions.

### Secure session flow

```text
TLS/TCP handshake (server cert, project CA pinned on the phone)
  -> SECURE_HELLO     {session nonce}
  -> OTP_CAPTURE      {master_id, ECDSA signature}
  -> CAPTURE_ACK      {session token}
  -> CONTROL / TELEMETRY / RELEASE / OTA_BEGIN / OTA_DATA / OTA_END
```

Signed messages use domain separation:

- OTP: `ZYPHER-OTP-v1 || serial[16] || nonce LE64 || master_id[16]`
- Device proof (BT SECURE):
  `ZYPHER-DEV-v1 || serial[16] || nonce[32]`
- Firmware:
  `ZYPHER-FW-v1 || total_size LE32 || image_version LE32 || sha256[32]`

A signature over one domain is never accepted in another domain. OTA and
policy changes (`SET_POLICY`) are accepted only on the secure IP session.
They are rejected over BLE by design because a 2 MB firmware image is not
practical over BLE and because firmware updates stay on Wi-Fi.

### Transports

| Transport | Endpoint | Link protection | Authentication | OTA / SET_POLICY |
|---|---|---|---|---|
| Plain UDP | UDP port 1234 | None | Legacy PSK challenge-response | No |
| TLS/TCP | TCP port 8443 | TLS 1.2 / 1.3, AEAD ciphersuites | Project CA, device certificate, OTP | Yes (secure side) |
| BT PLAIN | BLE GATT | None (open in the air) | Legacy PSK challenge-response | No |
| BT SECURE | BLE GATT | LE Secure Connections (AES-128), bonded | Device proof + OTP, `SessionRegistry` owner | No |

Wi-Fi: plain UDP discovery and control; TLS over TCP for secure sessions
and OTA. A `DTLS_UDP` capability bit exists in the protocol for future use;
DTLS is not implemented in this iteration.

On the Android side the adapters implement one `ControlTransport`
interface, so the OTA client and the activity code take a transport, not a
concrete TLS class:

```kotlin
interface ControlTransport {
    fun sendFrame(type: Byte, payload: ByteArray)
    fun readFrame(): FrameCodec.Frame      // blocking; honours its own timeout
    fun isClosed(): Boolean
    fun close()
    val kind: TransportKind                // PLAIN_UDP, TLS_TCP, BLE_GATT
}
```

`TlsTcpSession` and `BleGattSession` implement it. The plain UDP path stays
a fire-and-forget datagram sender. On the ESP32 side, transport-neutral
frame dispatch lives in `transport/frame_handler.*`:

```cpp
class FrameHandler {
    // called from any transport task
    void handle_frame(const ZypherProtocol::FrameHeader&, const uint8_t* payload);
    void send_telemetry();          // goes through the transport sink
    void on_peer_attached();        // SECURE_HELLO bootstrap
    void on_peer_detached();
};
```

Transports become adapters that move frames byte-exactly and call the
handler. Shared state remains protected by the existing mutex/atomic rules.

### Bluetooth LE GATT

BT is an alternative transport, not a backup of the Wi-Fi link. The user
picks it in Settings, the same way PLAIN UDP and TLS are picked for IP.

**Modes.** Two modes mirror the Wi-Fi model:

- **BT PLAIN** — no pairing, no link encryption. Authorization is the
  legacy PSK challenge, same as plain UDP.
- **BT SECURE** — the phone pairs once (Android system dialog, then the
  bond is stored), the link is encrypted with LE Secure Connections
  (AES-128), and the OTP exchange runs on top of the session exactly as it
  does over TLS. Session ownership still goes through `SessionRegistry`
  (`SECURE_BLE`), so no separate BLE session logic exists.

**GATT layout.**

- A NimBLE GATT server runs on the ESP, one Zypher service per device, with
  two characteristic pairs: **plain RX** (write / write-no-response) and
  **plain TX** (notify); **secure RX** and **secure TX**, declared
  write-encrypted and notify-encrypted, so the OS raises pairing before any
  byte moves.
- The Android client writes and subscribes to one pair according to the
  selected mode; the other pair stays idle.
- The service UUID is a custom 128-bit UUID. Advertising and the scan
  response together carry `{serial, device_type, capabilities,
  firmware_version}`. The Android scanner accepts BLE 5 extended
  advertising and scans by service UUID. The endpoint shown in the UI is
  the BLE address, not an IP.
- Bonds are stored on the ESP in NVS, so a paired phone reconnects without
  a new dialog.
- The PSK challenge nonce for BT PLAIN is **not** in the advertising. On
  attach the device sends the usual 92-byte discovery-format packet as the
  first TX frame; the app takes the nonce from it and answers with
  MASTER_CAPTURE over RX, exactly like plain UDP. Session data stays in
  payloads, never in the GATT layer.
- Capability bit 5 of `capability_flags` means "supports BLE". The Android
  inventory stays one list keyed by serial and merges UDP sightings with
  BLE scan results; a legacy device without the bit still appears when
  found by a BLE scan.

**Framing and reassembly.** The usable fragment size is the negotiated MTU
minus the 3-byte ATT overhead. Frames larger than the fragment size are
split by the sender and reassembled by a small per-link buffer
(`uint16 need`, read until complete). Android's `BleGattSession` implements
`ControlTransport` with the same `sendFrame`/`readFrame` semantics;
`readFrame` blocks on a `LinkedBlockingQueue` fed by the notify callback
with the same reassembly logic.

**Scope and honest limits.**

- In scope: CONTROL, TELEMETRY, RELEASE, RESUME (BT PLAIN, same semantics
  as plain UDP), OTP (BT SECURE) and the PSK challenge (BT PLAIN). The same
  packet layouts are used on both transports.
- Out of scope for now: **OTA over BT** (a 2 MB image over BLE takes tens of
  minutes) and `SET_POLICY` over BT. Firmware updates stay on Wi-Fi: release
  the BT session, the device returns to the resting state with both radios
  on, then update over TLS.
- Reconnect on BT after a link loss uses a full SECURE_HELLO + OTP, the
  same as TLS does today. Fast token-based resume on the secure path is a
  separate cross-transport improvement, not part of this scope.
- Pairing is **Just Works**: the ESP has no display and no keypad, so the
  bond does not provide MITM protection. Phone-to-device authentication
  comes from the OTP signature; device-to-phone authentication comes from
  the device proof. An active relay or MITM within radio range is out of
  scope for this configuration.
- BT PLAIN is open in the air by design, like plain UDP on Wi-Fi.

**Design decisions settled during implementation.**

- BT PLAIN does not refactor `NetworkProcessor`: the BLE plain session lives
  in the BLE adapter and reuses the protocol structs and
  `ZypherProtocol::compute_response`. This keeps the working Wi-Fi/TLS path
  untouched.
- CONTROL is written with **write-with-response** on both pairs. The control
  cadence (hundreds of ms) leaves room for the ATT round trip, and a lost
  frame cannot lose a state change: the next tick rewrites the same frame,
  and the app syncs state before TX.
- **Device proof** for BT SECURE: after the BLE link is up, the phone sends
  a fresh random nonce; the device signs it with its per-device ECDSA key
  (the same key as the TLS certificate) and returns the signature. The phone
  verifies it against the project CA. This closes "the phone cannot tell two
  devices with the same advertised serial apart" and matches TLS device
  authentication.
- Advertising and scan-response parsing, MTU negotiation, fragment buffer
  size and connection interval are implementation details.

The BLE design and the multi-device model are described in the sections
above and below. The BLE transport, radio policy and device types are
implemented in the current firmware.

### Radio power policy

- **Resting state** (at boot and after a normal RELEASE): **both radios
  on** — Wi-Fi associated (UDP discovery, TLS/OTA path) and BLE
  advertising. The master picks the channel it wants.
- **The second radio is switched off only after the active channel is
  confirmed working** — that is, after the session on it is fully
  established: `CAPTURE_ACK` for the plain sessions, OTP verified for TLS
  and BT SECURE. Connection attempts, scanning and handshakes run with both
  radios on, so a failed attempt never leaves the device unreachable. Only
  then does a Wi-Fi session stop BLE advertising, and a BLE session stop
  Wi-Fi. Radio switches happen around session events, never during a frame
  exchange.
- **Total loss of control** on the active channel — not a brief drop that
  recovers, but a complete loss — re-enables the second radio, so the phone
  can come back on either channel. Thresholds: Wi-Fi association lost
  **> 30 s**, or Wi-Fi up but no control session **> 60 s** → BLE
  advertising back on; BLE link lost **> 30 s** → Wi-Fi back on. A brief
  drop under the threshold keeps single-radio mode.
- RELEASE brings both radios back on, so the OTA path needs no power cycle:
  release the BT session, Wi-Fi re-associates, update over TLS.
- An abrupt session death (watchdog or detach) re-enters the dual-radio
  state, so the phone can reconnect on either channel.
- A control session on one transport switches the other radio off: a BLE
  session stops Wi-Fi for power saving; a Wi-Fi secure session stops BLE
  advertising.

### Multi-device model

The network is a set of independent nodes; each ESP32 is its own unit with
its own serial, session, firmware and control surface. There is no shared
state between devices on either side.

**Type descriptor.** Discovery carries `device_type` plus the existing
`capability_flags`. The serial is the identity; the type selects the control
module and the Android dashboard, never the protocol.

```cpp
enum class DeviceType : uint8_t {
    LED_CONTROLLER = 1,
    RELAY          = 2,
    MOTOR          = 3,
    MICROPHONE     = 4,
    /* 0 = legacy/unknown */
};
```

The field is the last byte of the 92-byte discovery packet (offset 91, v3
append-only tail; `protocol_version` stays 2). LED = 1, relay = 2, motor = 3,
microphone = 4, 0 = legacy. Android reads it when present and keeps the LED
panel for type 0.

**Firmware layout.** One codebase, type compiled or configured per board:

```text
main/modules/
  device_module.hpp        // interface: begin(), on_control(payload), telemetry()
  led_module.{hpp,cpp}     // RGB/LED behavior (implemented)
  relay_module.{hpp,cpp}   // relay behavior (implemented)
  motor_module.{hpp,cpp}   // planned, not present
  microphone_module.{hpp,cpp} // planned, not present
```

`FrameHandler` routes CONTROL payloads to the single active module; telemetry
comes from the module. Sessions, OTP, OTA and discovery remain
module-agnostic. The module also owns the discovery `service_class` string.
The build picks the personality in the Kconfig menu "Zypher Device Module"
(LED and relay are available; LED is the default).

**Android UI.** `ControlPanel()` branches inside `Esp32S3Control`: LED
sliders, relay toggle, or an info-only panel for types without a surface yet.
Discovery rows show the module `service_class` and fall back to the old
hard-coded class string on legacy firmware. The relay toggle sends
`relayOn` in the CONTROL status bit; everything else follows the same packet
layout. OTA, sessions and supervision are per-device and keyed by serial.

**Scope guard.** The existing Wi-Fi/TLS/OTA behavior must not change; the
transport work is additive (a new adapter on each side plus the radio power
policy). There is no protocol version bump: the type field is an append-only
discovery extension; `protocol_version` increments only when the old
91-byte prefix can no longer be parsed.

## Development philosophy and principles

The project is built around a few rules that shaped every layer:

1. **One protocol, several transports.** Wi-Fi UDP, TLS/TCP and BLE GATT
   carry the same frame (`payload_len LE16 | type | flags | payload`). The
   transport is a detail, not a second protocol. That keeps the firmware
   small and lets the phone switch networks without changing the control
   logic.
2. **The device is the source of truth.** Sessions, leases, radio policy,
   OTA checks and security policy are enforced on the ESP32-S3. The Android
   app reflects what the device reports; it never assumes a capability the
   board did not advertise. If the phone shows "IN USE", the firmware really
   refuses the second owner.
3. **Security by design, with honest limits.** Application authentication
   uses ECDSA challenge-response. In the current development configuration,
   the phone uses a shared demonstration private key embedded in the APK. This is not
   a production identity-management model. Traffic runs over TLS with a
   pinned project CA, and OTA images carry an ECDSA signature over size,
   version and digest. The limits are written down instead of hidden: no
   Secure Boot, no flash encryption, Just Works BLE pairing. A small system
   is easier to audit and describe when its boundaries are clear.
4. **Local policy decides the safe response.** Communication loss is
   handled by controller-local policy. The appropriate actuator response
   depends on the equipment profile and its hazard analysis; it is never
   determined solely by the Android application. A broken or interrupted
   OTA leaves the old slot bootable. Idle LED patterns stop after the first
   control command so the light keeps the color chosen by the user.
5. **Same rules on both sides, tested.** The C++ and Kotlin framing code are
   mirrors, signing messages are built from the same domain-separated
   layouts, and both sides have tests for partial reads, bad lengths and
   boundary values. Protocol structures use fixed little-endian fields and
   `static_assert` on their size.
6. **Test without hardware where possible.** Host C++ tests, JVM unit tests,
   a Python PC client and a mock flow cover the protocol before a board is
   flashed. Hardware is needed only for radio, power and timing checks.
7. **Minimal dependencies.** Standard ESP-IDF and Android SDK components,
   Python standard library with `cryptography`, OpenSSL for PKI scripts. No
   BouncyCastle, no extra Android libraries.
8. **Readable code, simple words.** Modules are split by responsibility
   (`transport/`, `security/`, `ota/`, `modules/`), comments and documents use
   plain English, and configuration is explicit: Kconfig options for
   build-time policy, NVS for runtime policy.
9. **Practical scope.** OTA stays on Wi-Fi because a 2 MB image is not
   practical over BLE; policy changes are accepted only on an authenticated
   TLS session. Features that cannot be enforced on the device are not
   added.
10. **The model outlives the board.** The protocol, session rules, capability
    model and device logic are kept apart from the MCU. ESP32-S3 is the only
    complete reference implementation today. STM32, NXP and other MCU
    families are planned ports through the Hardware Abstraction Layer and
    the Platform Security Provider.
11. **Capabilities are declared, not assumed.** The target design requires
    a controller to report what its hardware can do, and a client never
    infers a missing feature. A platform without hardware key protection
    must say so; the system does not pretend otherwise. Capability
    reporting itself is not implemented yet.

## Security

### Security model

This repository runs in its current development configuration, called
**Development Mode** in the design. There is no runtime mode switch and no
mode field in the protocol; Development Mode is the name of this
configuration, and Product Security Mode is a design target described in
the sections below. The current scheme is meant for development, testing
and protocol evaluation. It is not a production security configuration.

What the system does today:

- TLS 1.2/1.3 with a project CA pinned on the phone; the device certificate
  carries the serial in SAN URI (`urn:zypher:serial:<serial>`) and CN.
- Android verifies the certificate against the project CA, checks the serial
  and the SHA-256 certificate fingerprint prefix advertised in discovery.
- Mutual application authentication: the phone signs an OTP with its ECDSA
  key (public key pinned in the firmware); the device proves its identity
  with an ECDSA signature (verified against the project CA and serial).
  In this configuration the phone signs with the shared demonstration
  private key embedded in the APK; this is not a production
  identity-management model.
- BT SECURE adds LE Secure Connections bonding, a device proof signed by the
  device TLS key (`ZYPHER-DEV-v1 || serial[16] || nonce[32]`) and the same
  OTP flow.
- OTA images are signed with a separate firmware key; the app checks the
  manifest before upload and the device checks it again before erasing the
  target slot.
- One secure owner at a time, with lease id, token and master id checks.
- Policy (`allow_plain`, `require_secure`) can disable plain mode and
  require secure sessions; it is stored in NVS and changed only on an
  authenticated secure session.
- Discovery packets are plain: board name, serial, MAC, capability flags,
  firmware version and device type are visible in the air. The OTP nonce and
  session data are not in discovery.

The "Known limitations" section lists what this configuration does not
protect against.

### Development Mode vs Product Security Mode

**Development Mode** is the current configuration of the repository. It
exists for bring-up, protocol development, bench testing, evaluation on any
board and host/unit tests. Its characteristics:

- one shared demo master key in the APK, one device key generated with the
  project scripts and stored in firmware or NVS;
- software keys only; no hardware protection is required;
- plain UDP and BT PLAIN are available for compatibility testing;
- BLE pairing is Just Works;
- no Secure Boot, no flash encryption, no anti-rollback;
- security policy may allow plain sessions.

The mode model has no runtime implementation yet: the firmware does not
check PSP capabilities, there is no `SecurityMode` value, and neither the
app nor the logs show a mode label. The planned Development Mode rules are
about the PSP and the mode model described in the roadmap (Phase 1). The
target design allows Development Mode with any capability set so the
platform keeps working on plain boards.

**Product Security Mode** is the target for deployment on real equipment
where identities, access rights and firmware integrity must be protected
against remote and local attacks. Requirements:

1. **Per-device identity.** Each controller has its own key pair and
   certificate. Private keys are held in hardware protected storage where
   the platform supports it (`HardwareProtected` or
   `ExternalSecureElement`; `ProtectedStorage` only if policy accepts it
   and the threat model allows).
2. **Per-installation Operator Interface identity.** Each Android
   installation generates its own key in Android Keystore (StrongBox
   preferred). No shared master key is shipped in the release APK.
3. **Proof of possession.** Authentication is a signature over a fresh
   challenge bound to the session and serial. No secret is sent over the
   network.
4. **Individual access rights.** The controller has an access list of
   enrolled public keys with roles and allowed operations. Revocation and
   re-enrollment are supported.
5. **Controlled provisioning.** Keys and certificates are created through a
   defined factory or commissioning process. Irreversible steps (eFuse/OTP)
   are planned, recorded and tested on a spare board first.
6. **Hardware protection enabled where available.** Secure Boot, flash
   encryption, debug lock-down and read protection on the production build;
   capabilities reported truthfully by the PSP.
7. **No silent downgrade.** If required hardware protection is missing, the
   controller refuses Product Security Mode and stays in a clearly marked
   state. It does not accept software keys as equivalent.
8. **Firmware integrity.** Firmware is signed; the signing key is separate
   from identity keys; the boot chain verifies firmware before it runs
   (requires Secure Boot on a future provisioned board); anti-rollback
   policy is defined.
9. **Plain transport disabled.** Product builds set `require_secure` and do
   not advertise or accept plain UDP or BT PLAIN. BLE, if enabled, uses
   bonded/encrypted links with a device proof and app-layer authentication.
10. **Audit and recovery.** Session, enrollment, revocation and OTA events
    are logged. A lost phone or forgotten key has a documented recovery path
    that requires physical access.

| Aspect | Development Mode (today) | Product Security Mode (target) |
|---|---|---|
| Device identity | Project-generated key in firmware/flash | Per-device key in protected hardware storage |
| Operator identity | Shared demo master key in APK | Per-install Android Keystore key |
| Enrollment | Public key compiled into firmware | Public key enrolled to controller access list with role |
| Access rights | One master identity, all commands | Per-identity roles and allowed operations |
| Revocation / rotation | Regenerate firmware or reflash | Controller ACL revoke, key rotation, re-enrollment |
| Plain transports | Allowed (configurable) | Disabled |
| BLE pairing | Just Works | Bonded, app-layer key proof; Passkey/OOB where possible |
| Secure Boot | Off | On (future provisioned board) |
| Flash encryption | Off | On (future provisioned board) |
| Debug interface | Open | Locked down by policy |
| Firmware signing | ECDSA P-256, separate key | Dedicated offline key, key rotation, anti-rollback policy |
| OTA version policy | Any signed image accepted | Policy with minimum security version and rollback rules |
| Mode visibility | Not implemented (no mode label in app or logs) | Planned: marked product, capabilities verified |

### Why the development keys are in the build

The keys are ordinary build inputs because this repository is a development
reference implementation, not a product image. Three facts make that choice
clear and safe to evaluate:

1. **Nothing private is committed.** `tools/tls/gen_pki.py` generates the
   project CA, the device certificate and key, the demo master key and the
   firmware signing key on the developer's machine. Private files stay in
   `tools/tls/out/<serial>/`, the generated firmware assets go to
   `FreeRTOS/main/certs/zypher_certs_generated.*`, and the demo key goes to
   `Android_Ctrl/app/src/main/res/raw/zypher_master_dev.p8`; all of these
   paths are gitignored. The repository carries scripts, not secrets.
2. **The build stays self-contained.** Embedding the device key and the
   public keys lets anyone build the firmware, flash a board and connect the
   app in a few minutes without a factory provisioning step, an HSM or a
   per-device PKI ceremony. The demo master key is a development credential
   with a fixed master id. In the target design it would be allowed only in
   Development Mode and would not be accepted as an installation identity in
   Product Security Mode. Each developer who runs the scripts gets a separate
   PKI.
3. **Hardware protection is a Product Mode requirement, not a missing
   feature of the protocol.** ESP32-S3 already provides the building blocks:
   eFuse key blocks with read/write protection, HMAC, the Digital Signature
   (RSA) peripheral, TRNG, AES/SHA accelerators, Secure Boot V2 (RSA) and
   Flash Encryption. They are not enabled in this build because those steps
   are irreversible, require a factory provisioning flow and belong to the
   Product Security Mode plan. The Platform Security Provider is a design
   target only: there is no PSP interface and no capability report in the
   code yet. The planned development provider would report key origin
   `SoftwareTest` and all hardware flags as false, and the planned Product
   Mode would refuse to run with software keys. Today the firmware has no
   such check and no such report; it simply uses the project-generated keys.
   The target Product Security Mode replaces this path with per-device
   hardware-protected keys, per-installation Android Keystore identities and
   controlled enrollment (roadmap Phases 4–9).

The current build is open about its limits: the cryptography is open
(Development Mode keys) and not hardware-protected. The device private key
is stored as ordinary firmware data, Secure Boot and Flash Encryption are
not enabled, and the bootloader
does not verify the firmware image. This is a project-stage decision, not an
architectural limit. The project is developed without a dedicated budget,
the single working board must stay usable for everyday testing, and eFuse,
Secure Boot and Flash Encryption require a spare board plus irreversible
provisioning. For this reason practical development and experiments with
eFuse and Secure Boot are postponed for an indefinite period.

The design is ready to close this gap when that work is scheduled. In the
target design the key boundary is isolated behind the Platform Security
Provider; that interface is not implemented yet, and the current security
code calls mbedTLS directly. Mutual authentication with domain-separated
signatures is implemented end to end today with ECDSA P-256, using the
project CA on the controller and the demonstration key in the APK (the
target Product Mode would use Android Keystore on the phone). The same flow
can move to Ed25519 signatures. The protocol signature fields have room for
the 64-byte Ed25519 signature (the current limit is 72 bytes), the signed
message format does not depend on the signature algorithm, Android provides
Ed25519 from Android 13 (API 33; the app currently supports Android 7.0 /
API 24), and the algorithm fits the ESP32-S3 memory and performance
envelope. One point must be checked before the change: mbedTLS 3.6.5 in
ESP-IDF 5.5.4 does not implement PureEdDSA yet, so Ed25519 on the device
would need a small portable implementation or a newer ESP-IDF release; this
is why the current build keeps ECDSA P-256. With that resolved, moving
signatures to Ed25519 and extending mutual identification is a bounded
change in the application protocol that can be implemented and debugged
over a short cycle, not a redesign of the architecture.

In short: the key is open because the current configuration is explicitly a
development and evaluation configuration; the production path is a design
target tracked in the roadmap. The PSP boundary that should separate the
two does not exist in code yet.

### Identities and authentication

> **Target design, not implemented.** Per-installation identity,
> enrollment, access lists, revocation and Android Keystore signing have no
> code in this repository. The current configuration uses one project
> device key compiled into the firmware and one shared demo key in the APK.
> This section describes the product target.

**Why the shared master key stops here.** A shared private key in every APK
means that anyone who extracts the APK gets the key; every installation has
the same identity, so access cannot be revoked per phone; there is no proof
that a given operator is allowed to control a given device; and a leak in
one build affects all devices that trust that key. For a product, each
installation must have its own identity and each controller must decide
which identities it trusts.

**Device identity** (Product Mode target; Development Mode uses one
project-generated key compiled into the firmware):

- one asymmetric key pair per controller, generated on the device when the
  platform supports protected key generation, or provisioned by a factory
  tool;
- the public key is registered with the project CA; the certificate contains
  the serial in the subject and SAN URI (`urn:zypher:serial:<serial>`);
- the device proves possession by signing a challenge:
  `ZYPHER-DEV-v1 || serial[16] || nonce[32]`, verified by the Operator
  Interface against the project trust anchor and the expected serial;
- the private key is never sent and is not exportable where hardware allows.

**Operator Interface identity** (Product Mode target; Development Mode uses
the shared demo key):

- one asymmetric key pair per app installation, generated in Android
  Keystore (`SIGN` purpose), StrongBox requested when available;
- the public key is enrolled to the controller during a local pairing step.
  The enrollment step needs physical presence or an existing authorized
  identity: button press on the controller, serial service port, NFC tag or
  a factory-provided owner credential. The exact bootstrap method depends on
  the equipment and is chosen per product;
- the Operator Interface signs the one-time password:
  `ZYPHER-OTP-v1 || serial[16] || nonce LE64 || master_id[16]`. The existing
  message layout can remain; `master_id` becomes the enrolled identity id
  instead of a shared demo id;
- the controller checks: enrolled and not revoked, signature valid, nonce
  fresh and single-use, serial matches, session active.

### Access rights

> **Target design, not implemented.** The firmware has no access list, no
> roles and no enrollment code. There is one master identity and all
> commands are allowed to it.

Each access list entry describes one identity:

| Field | Meaning |
|---|---|
| Identity id | Key fingerprint or id from the PSP |
| Public key / certificate | Enrolled public part |
| Role | Owner, operator, service, observer |
| Allowed operations | Control, telemetry, policy change, OTA, enrollment |
| Valid from / until | Optional validity window (needs a clock; local rules may not depend on time) |
| Revoked | Boolean; revoked entries stay in the list as tombstones |

Rules:

- The first owner is enrolled by a local bootstrap procedure. Later
  identities are enrolled by an owner with the required right.
- Policy changes (`SET_POLICY`), access-list changes and OTA need a role
  that allows them.
- An unknown or revoked identity gets a clear refusal; the session closes
  after a rate-limited log.
- The controller keeps a last-owner rule: the final owner cannot be removed
  without a factory reset.

**Revocation, rotation and re-enrollment.**

- **Revoke an operator:** mark the access list entry revoked on the
  controller. No network needed.
- **Replace a phone:** enroll the new installation key (owner right) and
  revoke the old one.
- **Rotate a device key:** provision a new key in a free slot, register
  with the CA, update the device's active alias, revoke the old certificate.
  Platforms with a single irreversible slot cannot rotate in the field; this
  must be checked before selecting the MCU.
- **Factory reset / re-enrollment:** requires physical access; wipes the
  access list and, where supported, keys; returns the device to
  uncommissioned state with a visible indication.

### Key inventory and separation

> **Target design.** Only the rows marked "Development APK" and the current
> project PKI keys exist in the code today. PSP protected storage, Android
> Keystore and HMAC/symmetric keys are planned.

| Key | Who holds private part | Where stored | Purpose | Rotation | Separation rule |
|---|---|---|---|---|---|
| Device identity key | Controller | PSP protected storage | Device proof, identity | New alias + re-register | Never signs firmware |
| TLS server key | Controller | PSP protected storage | TLS handshake | Can rotate without changing identity | Separate alias in Product Mode |
| Android installation key | Phone (one installation) | Android Keystore / StrongBox | OTP signature, enrollment | Enroll new key, revoke old | Never shared between installations |
| Demo master key | Development APK | `res/raw` (Development Mode only) | Development OTP | N/A | Removed from Product builds |
| Firmware signing key | Offline signer | PC/HSM, never in repo | Signs firmware image metadata | Offline procedure, key ids | Never on device or phone |
| Firmware verify key | Device and app | Credential store / PSP | Verify OTA signature | Trust-anchor update procedure | Public key only |
| Project CA key | Offline CA | Offline, never in repo | Issues device certificates | Offline CA rotation | Never on device or phone |
| HMAC/symmetric keys (future) | Controller | eFuse/OTP/secure storage | Platform-internal functions | Needs spare slot if used | Never mixed with identity |

Hard rules:

1. The firmware signing private key is never stored on a controller or in
   the app.
2. The device identity key never signs firmware.
3. No shared secret is the basis of Operator Interface authentication in
   Product Security Mode.
4. Public keys and certificates may be distributed; private keys never.

### OTA security

**Current implementation.**

- Firmware is signed with a separate ECDSA P-256 key over
  `ZYPHER-FW-v1 || total_size LE32 || image_version LE32 || sha256[32]`.
- The Android app checks the manifest signature with the pinned firmware
  public key, then sends the image over the authenticated TLS session.
- The controller checks total size, offsets, SHA-256 and signature before
  `esp_ota_end` and switching the boot slot. A/B partitions keep the old
  image bootable if the transfer fails or power is lost.
- Image transfer is served by a plain HTTP PC server on the LAN; integrity
  rests on the ECDSA signature, not on transport encryption.
- Confirmed boot: `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` in
  `FreeRTOS/sdkconfig.defaults`; eFuse anti-rollback stays off. After an
  OTA update the bootloader starts the new image in `PENDING_VERIFY` state.
  A self-check task waits a 10 s window (`CONFIG_ZYPHER_OTA_SELFTEST_DELAY_MS`)
  and confirms the image with `esp_ota_mark_app_valid_cancel_rollback()`
  only when NVS works, both core tasks are alive, the plain UDP socket is
  bound and the transports built into the image are ready (TLS listener,
  BLE host). A missing home Wi-Fi network is logged only and is not a
  failure.
- On self-check failure the image is marked invalid and the chip restarts;
  a reset or power loss before confirmation has the same result. The
  bootloader then boots the previous image. `CONFIG_ESP_TASK_WDT_PANIC=y`
  makes a hang before confirmation reset the chip, so the same rollback
  runs. An image flashed over USB is treated as valid and is not rolled
  back.
- `CONFIG_ZYPHER_OTA_SELFTEST_FAIL` builds an image that fails its
  self-check on purpose; it is a rollback test hook and is off in normal
  builds.
- Verified on the board (27 December 2026): a board flashed once over USB
  with the new bootloader; a good OTA image confirmed after the 10 s window
  and stayed active after a reset; an image built with
  `CONFIG_ZYPHER_OTA_SELFTEST_FAIL=y` failed its self-check and rolled back
  to the previous slot; a reset in the 10 s window before confirmation
  (sent over the serial adapter, logged as `rst:0x1 POWERON`) marked the new
  slot `ABORTED` and booted the previous slot. The host-side decision logic
  has its own unit tests.
- No Secure Boot and no anti-rollback: any correctly signed image, older or
  newer, is accepted.

**Limitations.** USB flashing can replace the firmware because the bootloader
does not verify it; the OTA signature protects only the OTA path. Anyone
with the firmware signing private key can install any image. An older signed
image can be installed on purpose or by an attacker who has a valid old
image. The PC server does not authenticate clients; the controller
authenticates the session, not the server. Keys and certificates in flash
can be read with USB or flash access.

**Future requirements.** Product OTA needs the following; the order is in
the migration roadmap:

1. **Firmware signature and trust chain.** Secure Boot V2 (RSA on ESP32-S3;
   platform equivalent elsewhere) verified by the bootloader. The firmware
   signing key stays offline; the bootloader trusts a digest of the public
   key stored in immutable memory.
2. **Per-device identification and authorization.** OTA requests are
   accepted only from an enrolled identity with the OTA right. Optionally an
   image manifest can list allowed device serials or device classes when a
   product needs it.
3. **Protection against substitution.** The manifest binds version, size,
   digest and signature; the controller re-verifies everything locally. The
   app checks the image before upload, but the controller is the final
   authority.
4. **Version policy and anti-rollback.** Define a security version
   (monotonic counter). A device refuses images below its minimum security
   version. On ESP32-S3 this would use eFuse/OTP counters or a
   bootloader-controlled version scheme — a future hardware experiment on a
   separate board. A product may also choose a less strict policy only for
   non-security updates and must document it.
5. **Recovery after a failed update.** Current A/B swap covers transfer
   failure, and the development firmware now confirms a new image only
   after a post-boot self-check (bootloader app rollback). What is still
   missing: a factory recovery path (ROM serial download or factory
   partition) with defined access rules.
6. **Firmware signing key management.** Offline root of trust, signing key
   rotation with key ids in the manifest, revocation of compromised signing
   keys through a bootloader update, audit of signing operations, HSM or
   offline machine for the private key. Key separation from device identity
   is mandatory.
7. **Transport.** Keep signed manifests over TLS; for the PC/LAN server,
   either move to HTTPS with its own certificate or keep the signature as
   the integrity anchor and document that version metadata is visible on
   the LAN.
8. **Migration safety.** A device with Secure Boot must not accept images
   signed only with older development keys. The provisioning and OTA formats
   need a version field and a documented key transition plan.

### Threat summary

The "Product Security Mode mitigation" column is the target design; those
controls are not implemented yet.

| Threat | Development Mode | Product Security Mode mitigation |
|---|---|---|
| Read firmware/flash over USB | Device key and demo data readable | Flash encryption, read protection, Secure Boot, debug lock |
| Replace firmware over USB | Possible | Secure Boot verifies signed image before boot |
| Extract master key from APK | Possible (demo key) | Per-install Keystore key, no shared secret |
| Replay old OTP or session | Nonce and lease checks limit it | Fresh challenge per session, nonce single-use, session binding, identity in access list |
| Stolen phone | Allowed until key removed | Revoke identity on controller; policy per role; optional user authentication |
| Unauthorized operator | Shared key can be copied | Enrollment + access list + role check |
| OTA server or image substitution | Signature checked on device, transport plain | Signed manifest over TLS, device re-verification, Secure Boot |
| Downgrade to old signed image | Accepted by design | Anti-rollback security version on future hardware |
| Lost key / bricked device | Regenerate PKI and reflash | Recovery path with physical presence; factory service |

### Known limitations

Important for a real deployment:

- **Demo keys (Development Mode).** The master private key is shipped in the
  APK (`res/raw/zypher_master_dev.p8`) to keep the setup easy to run. Anyone
  who extracts the key can authenticate to a device that trusts it. The
  target design for Product Security Mode would use a per-installation key
  in Android Keystore (StrongBox when available) and public-key enrollment
  on the device; that code does not exist yet. See
  [Why the development keys are in the build](#why-the-development-keys-are-in-the-build).
- **No Secure Boot and no flash encryption.** USB reflashing can replace
  the firmware and the device TLS key can be read from flash. The OTA
  signature is checked by the running firmware, not by the bootloader.
- **Plain mode is legacy.** UDP plain and BT PLAIN use a public PSK and a
  non-cryptographic challenge mixer. They are for compatibility only; use
  secure policy when security matters.
- **BLE pairing is Just Works.** The board has no display or keypad, so LE
  Secure Connections pairing has no MITM protection at link level. The
  ECDSA device proof and OTP limit impersonation, but a relay within radio
  range is out of scope. Production needs Passkey Entry, OOB or a
  pre-provisioned bond.
- **BLE scope.** OTA and `SET_POLICY` are not available over BLE. A BT
  reconnect after link loss runs a full SECURE_HELLO + OTP flow, not a
  fast resume.
- **No certificate expiry or revocation check on the ESP** (no RTC).
- **Firmware updates use a plain HTTP PC server on the LAN.** Integrity is
  protected by the ECDSA signature, not by TLS; image contents and versions
  are visible on the local network. The Android manifest allows cleartext
  traffic for this LAN flow; the app rejects PC hosts outside private or
  loopback ranges and `.local` names.
- **No anti-rollback.** A correctly signed older image is accepted by
  design.
- **DTLS is not implemented** in this iteration. The `DTLS_UDP` capability
  flag is reserved for a future transport.

### Android Operator Interface (product requirements)

Current development behavior is described above (demo key, CA pinning,
serial and fingerprint checks, BLE device proof). Product requirements:

- per-installation Keystore key, non-exportable, StrongBox when available;
  if only software backing exists, report it and follow policy (refuse
  Product Mode or require explicit owner approval);
- no demo keys or debug backdoors in release builds; separate build flavor
  for development;
- trust anchor updates are signed and explicit; the app does not accept
  arbitrary CAs or clear-text downgrade;
- cleartext HTTP is limited to the development OTA flow on private networks;
  Product Mode uses TLS or signed manifests with policy;
- session tokens and keys stay in app-private storage; logs do not print
  secrets;
- the UI shows the real security mode, key origin and device identity
  result; it does not hide a downgrade;
- optional Keystore attestation display (hardware-backed yes/no, StrongBox
  used); on emulators or software-only devices the app must show "software
  key";
- the demo master key from `res/raw/zypher_master_dev.p8` belongs to
  Development Mode only and must not be accepted as an installation identity
  in Product Security Mode.

## ESP32-S3 hardware security

This section reviews the ESP32-S3 as the first hardware-backed platform of
Zypher and compares three device identity options (A, B, C). It is an
analysis, not a decision. The current firmware and keys are not changed in
this stage, and no eFuse, Secure Boot or Flash Encryption feature is enabled.
The facts were checked against ESP-IDF 5.5.4 headers and SoC capability
files (`soc_caps.h`, `esp_ds.h`, `esp_hmac.h`, `esp_secure_boot.h`,
`esp_key_mgr.h` and the mbedTLS port). Items that need a bench test are
marked as such.

Today the device identity and the TLS server use one ECDSA P-256 key pair.
The key is generated by the PC tools and stored as ordinary data in the
firmware image (flash). In Development Mode this is acceptable. In Product
Security Mode the device needs an identity key that:

- cannot be read out of the device by application code, debug tools or a
  flash dump;
- is used for proof of possession without revealing the private part;
- can be provisioned and, where possible, rotated or revoked;
- does not require a shared secret on the Operator Interface;
- fits the existing TLS and protocol model as far as possible.

### Hardware features

**eFuse.**

- One-time programmable memory blocks. Key blocks are 256 bits each; the
  SoC has 6 key blocks (`esp_hmac.h` documents 6 HMAC-capable key blocks).
- Each key block has a purpose field (`SOC_EFUSE_KEY_PURPOSE_FIELD`), for
  example HMAC upstream/downstream, Digital Signature or JTAG.
- Read and write protection bits can block software access to a key block.
- Burning is irreversible. Once a key or protection bit is set it cannot be
  undone.
- `SOC_EFUSE_BLOCK9_KEY_PURPOSE_QUIRK=1` exists in the S3 capability file:
  block 9 purpose handling has a quirk; check the ESP-IDF eFuse docs before
  using that block.
- Debug lock-down eFuses exist: disable JTAG, USB JTAG, ICache/DCache
  download, direct boot, ROM download mode (`SOC_EFUSE_HARD_DIS_JTAG`,
  `SOC_EFUSE_DIS_USB_JTAG`, `SOC_EFUSE_SOFT_DIS_JTAG`,
  `SOC_EFUSE_DIS_DOWNLOAD_ICACHE/DCACHE`, `SOC_EFUSE_DIS_DIRECT_BOOT`,
  `SOC_EFUSE_DIS_ICACHE`, `SOC_SUPPORTS_SECURE_DL_MODE`).

**HMAC peripheral.**

- `SOC_HMAC_SUPPORTED=1`.
- `esp_hmac_calculate(key_id, message, len, out)` computes HMAC-SHA-256
  with a key from an eFuse key block. The key never leaves the block.
- Upstream and downstream modes. Downstream mode is used internally by
  other peripherals (JTAG and the Digital Signature peripheral).

**Digital Signature (DS) peripheral.**

- `SOC_DIG_SIGN_SUPPORTED=1`; `SOC_DS_SIGNATURE_MAX_BIT_LEN=4096`; RSA keys
  1024, 2048, 3072 and 4096 bits are supported.
- The DS peripheral performs the RSA private operation `Z = X^Y mod M`
  without exposing the private exponent to software. It does not hash and
  does not add padding: the caller supplies the prepared message block (hash
  plus PKCS#1 padding) and receives the signature.
- The RSA private key parameters are stored encrypted in flash as
  `esp_ds_data_t` (encrypted parameters, IV, key length). They are decrypted
  inside the DS path with an HMAC key burned into an eFuse block with
  purpose DS. Reading flash gives only the encrypted blob.
- API: `esp_ds_sign`, `esp_ds_start_sign` / `esp_ds_finish_sign`,
  `esp_ds_encrypt_params`.
- ESP-IDF 5.5.4 mbedTLS port: `esp_ds_rsa_sign` implements an alternate
  `mbedtls_rsa_rsassa_pkcs1_v15_sign` (PKCS#1 v1.5 only).
  `CONFIG_ESP_TLS_USE_DS_PERIPHERAL` wires this into `esp-tls`. The current
  firmware uses mbedTLS directly, not `esp-tls`, so using DS for the
  existing TLS server needs an integration step (see option B).
- Key generation is not done inside the DS peripheral. The RSA key pair is
  generated outside, encrypted with `esp_ds_encrypt_params`, and the
  encrypted blob is written to flash while the HMAC key is burned in eFuse.

**RNG, AES, SHA, RSA maths.**

- `SOC_RNG_SUPPORTED=1`: hardware random number generator (TRNG) for keys,
  nonces and TLS.
- `SOC_AES_SUPPORTED=1`: AES-128/256, with DMA capability.
- `SOC_SHA_SUPPORTED=1`: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512.
- `SOC_RSA_MAX_BIT_LEN=4096` and the MPI/bignum accelerator: RSA and ECC
  maths are accelerated in software libraries using hardware helper units.
- There is **no** dedicated ECDSA peripheral on ESP32-S3 in ESP-IDF 5.5.4:
  `SOC_ECDSA_SUPPORTED` is not defined for this SoC, and the mbedTLS
  hardware ECDSA option requires it. ECDSA P-256 is computed in software
  with accelerated bignum operations.

**Secure Boot and Flash Encryption.**

- `SOC_SECURE_BOOT_SUPPORTED=1`.
- `SOC_SECURE_BOOT_V2_RSA=1`: Secure Boot V2 with RSA is supported. ECDSA
  Secure Boot V2 capabilities are not set for S3 in ESP-IDF 5.5.4 (only
  RSA V2 is visible in `soc_caps.h`).
- `SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS=3`: three key digest slots for Secure
  Boot V2; `SOC_EFUSE_REVOKE_BOOT_KEY_DIGESTS=1` and
  `SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY=1`: key revocation is supported.
- `SOC_FLASH_ENC_SUPPORTED=1`: Flash Encryption in XTS-AES mode, XTS-AES-128
  and XTS-AES-256 (`SOC_FLASH_ENCRYPTION_XTS_AES`,
  `SOC_FLASH_ENCRYPTION_XTS_AES_128`, `..._256`,
  `SOC_FLASH_ENCRYPTION_XTS_AES_BLOCK_MAX=64`).
- None of these are enabled in the current build. Enabling them is an
  irreversible provisioning step and is out of scope for the current board.

### What ESP32-S3 does not have

- No TrustZone (Xtensa core).
- No hardware ECDSA peripheral.
- No key manager / Hardware Unique Key peripheral
  (`SOC_KEY_MANAGER_SUPPORTED` is absent in ESP-IDF 5.5.4 for S3).
- No dedicated security subsystem or secure enclave. The protection comes
  from eFuse, HMAC, DS, RNG, AES/SHA, Secure Boot, Flash Encryption and
  debug lock-down.

**Consequence for the current implementation.** Without Flash Encryption,
the device ECDSA private key in flash can be read over USB or a flash dump.
Without Secure Boot, any firmware can be flashed over USB and can use any
enabled hardware security function as an oracle. This is the central
limitation for Product Security Mode: a hardware-protected key only helps
when the code that may use it is itself verified.

### Identity options: A, B and C

**Option A — keep ECDSA P-256 with ESP-IDF protections.** Keep the current
ECDSA P-256 identity and TLS certificate. Protect the stored key with
platform mechanisms: on a future provisioned board, enable Flash Encryption
and Secure Boot, put the key in a protected flash/NVS partition, and lock
down debug access. Optionally move key handling behind the PSP interface so
another platform can replace it. Protection level: **low** on the current
board (key readable from flash); **medium-high at rest** on a future
provisioned board (encrypted in flash, debug locked, but not hardware-bound).
Limits: software ECDSA with the private key in RAM during signing;
protection depends on the boot chain and Flash Encryption; no third-party
proof of hardware binding; provisioning writes the key unless the factory
step uses encrypted storage. TLS 1.2/1.3 compatibility is full with ECDSA
P-256; no protocol changes; low provisioning complexity; high portability to
STM32/NXP; almost no Android impact; fully reversible on the current board.

**Option B — hardware RSA identity through the DS peripheral.** Use an RSA
key (for example 2048 or 3072 bits) as the device identity key. The private
parameters are stored encrypted in flash and used by the DS peripheral with
an eFuse HMAC key. Signing calls `esp_ds_sign`; the private key is never
present in RAM. The TLS server certificate uses the RSA key, and the device
proof is signed with the same DS-backed key (or a separate DS key).
Protection is **high for the key material itself**: the RSA private
parameters are encrypted in flash, decrypted only inside the DS path; the
eFuse HMAC key is read-protected and cannot be read by software; a flash
dump gives only the encrypted blob. The key is usable only by code allowed
to call DS: if Secure Boot is disabled, any flashed firmware can call
`esp_ds_sign` and use the key as a signing oracle, so full protection
requires Secure Boot (and Flash Encryption for data at rest) on a
provisioned board.

Limits of option B:

- DS is RSA-only on ESP32-S3 and performs raw private exponentiation.
  ESP-IDF 5.5.4's mbedTLS port only implements PKCS#1 v1.5 signing
  (`esp_ds_rsa_sign` → `mbedtls_rsa_rsassa_pkcs1_v15_sign`).
- **TLS 1.3 caveat:** TLS 1.3 requires RSA-PSS signatures for
  `CertificateVerify` with RSA certificates. The stock DS mbedTLS port does
  not provide RSA-PSS signing. TLS 1.2 with RSA works with PKCS#1 v1.5, but
  TLS 1.3 with a DS RSA key needs extra work (custom PSS construction and
  signing via `esp_ds_sign`, or another scheme) and must be verified in a
  prototype (`requires verification`).
- DS does not hash or pad. The caller must implement the exact scheme (hash
  and padding) correctly; errors are security bugs.
- The current firmware uses mbedTLS directly, not `esp-tls`, so
  `CONFIG_ESP_TLS_USE_DS_PERIPHERAL` does not plug in by itself. A custom
  mbedTLS PK/PSA signing hook or an `esp-tls` move is needed.
- Provisioning burns an eFuse HMAC key block and writes the encrypted RSA
  parameters. eFuse burn is irreversible; key rotation needs a spare key
  block and a new encrypted blob.
- Key blocks are shared with HMAC, JTAG and other uses; only 6 key blocks
  exist on the SoC.
- An RSA signature is 256 bytes (RSA-2048) or 384 bytes (RSA-3072) versus
  about 72 bytes for ECDSA P-256; protocol message sizes and buffers grow.

Protocol changes are required if the device proof uses the DS RSA key: the
device proof message carries a fixed-size ECDSA signature (up to 72 bytes in
the current protocol structures) and would need a larger or variable
signature field (256–384 bytes). Discovery fields stay the same. OTP (signed
by Android) can stay ECDSA, but verification must accept the device
certificate algorithm. The OTA firmware signing key stays offline ECDSA
unless a separate decision changes it. Any such change needs a protocol
version bump and a compatibility plan. Provisioning complexity is high
compared with A: generate the RSA key outside, encrypt parameters with
`esp_ds_encrypt_params`, burn the HMAC key in eFuse with DS purpose and read
protection, write the encrypted parameters into a dedicated flash partition,
issue the RSA device certificate, record key identity and plan slots for
rotation. Use a spare board for the first provisioning test; never burn eFuse
on the current development board. Portability to STM32/NXP is low to medium
(DS-specific). Android impact is moderate: trust verification works with
existing libraries, but device proof verification must accept RSA signatures
and the certificate public key algorithm; message sizes and buffers grow.

**Option C — HMAC-based device authentication.** Burn an individual HMAC key
per device into an eFuse key block with HMAC purpose. The device proves
identity by computing a hardware HMAC over a challenge (`esp_hmac_calculate`),
and the verifier checks the same HMAC with a copy of the secret. The secret
never leaves eFuse on the device side; this is strong protection for the
secret itself. Same Secure Boot caveat as option B: without Secure Boot,
flashed code can ask the HMAC peripheral to compute HMACs for chosen
messages (an oracle), although it still cannot extract the key.

Limits of option C:

- Authentication is symmetric: anyone who can verify can also impersonate the
  device. With several operators, every enrolled phone would need a copy of
  the device secret or a derived secret; copying a symmetric secret weakens
  it and makes revocation and per-installation identity impossible.
- No public-key proof, no certificate, no third-party verification, no
  non-repudiation. The device cannot prove its identity to a party that
  does not know the secret. That breaks the current model where the project
  CA lets any authorized app verify the device.
- Hardware HMAC produces symmetric tags; replay protection still needs a
  fresh nonce and session binding.
- Poor as a TLS identity. TLS 1.2/1.3 PSK ciphersuites are not supported by
  the Android standard `SSLSocket` API in the usual app stack, and PSK is
  not a public-key certificate. The HMAC would run in the application
  protocol, not in TLS; TLS would either stay ECDSA or be replaced by a
  custom encrypted transport. TLS-PSK inside mbedTLS is possible on the
  device, but the Android side would need a custom stack (an extra
  dependency not allowed in this project).
- Protocol changes are required: new challenge-response frames or fields,
  and enrollment must distribute the device secret to every authorized
  Operator Interface or introduce a controller-side verifier.
- Provisioning is medium-high: the HMAC key is generated per device and
  burned into eFuse (irreversible); the same secret (or per-operator derived
  keys with a server) must be delivered securely to Android. Rotation needs
  a spare key block and a new enrollment.
- Portability is medium to high for the primitive (hardware HMAC or OTP-backed
  symmetric keys are common across MCUs), but the symmetric distribution
  model travels with it.

| Criterion | A — ECDSA P-256 + ESP-IDF protection | B — RSA via DS | C — HMAC in eFuse |
|---|---|---|---|
| Protection of device key | Low now; medium-high with Flash Encryption + Secure Boot on a provisioned board; software key usable by firmware | High: key parameters encrypted in flash, HMAC key in eFuse, private operation inside DS; needs Secure Boot against oracle abuse | High for secret secrecy in eFuse; symmetric, verifier also holds secret |
| Key generation | Outside (PC tools) or device RNG; stored in flash | Outside; encrypted params written to flash; eFuse HMAC key burned (irreversible) | Per-device secret generated and burned (irreversible) |
| Hardware signing | No hardware ECDSA on S3; software ECDSA with accelerated maths | Yes: DS RSA raw sign (1024–4096) | Hardware HMAC-SHA-256 |
| Limits | Software key in RAM during signing; protection depends on boot chain | DS only PKCS#1 v1.5 in IDF 5.5.4; no RSA-PSS for TLS 1.3 out of the box (verify); 6 eFuse key blocks shared; larger signatures | Symmetric; verifier must hold secret; no certificate/public proof; not suitable for TLS on Android standard stack |
| TLS 1.2 compatibility | Native (ECDSA certificate) | Compatible with RSA certificate and ECDHE-RSA PKCS#1 v1.5 | Not native; TLS-PSK not usable from standard Android TLS |
| TLS 1.3 compatibility | Native | Needs RSA-PSS signing — not provided by stock DS mbedTLS port; requires work and verification | Not native; would need custom protocol/transport |
| Protocol changes | None | Needed for device proof signature field (up to 256/384 bytes) and algorithm handling; versioning required | Needed: new challenge-response flow and enrollment/secret distribution |
| Provisioning complexity | Low; existing scripts; add factory flash encryption/Secure Boot later | High; external RSA generation, `esp_ds_encrypt_params`, eFuse HMAC burn, encrypted blob partition, irreversible | Medium-high; eFuse secret burn plus secure delivery of secret to Android installations |
| Portability to STM32 / NXP | High (ECDSA supported widely, same crypto model) | Low–medium (DS-specific; other MCUs need different providers; RSA hardware signing varies) | Medium–high for HMAC primitive; symmetric distribution problem stays |
| Android impact | None/minor (enrollment + remove demo key) | Moderate: RSA certificate and proof support, buffer sizes, tests | High: new auth protocol, secret provisioning, trust model change |
| Relation to current implementation | Closest: keeps current keys, TLS, protocol and tests | Requires new PKI/cert type, TLS integration work and protocol version | Requires redesign of device authentication and enrollment |
| Reversibility on current board | Fully reversible (no eFuse changes) | First burn is irreversible; needs spare board | First burn is irreversible; needs spare board |

### Decision criteria and next step

Objective observations from the analysis:

- Option A is the only option that fits the current firmware, TLS stack,
  protocol and Android app without changing the wire format or enabling
  irreversible hardware provisioning.
- Option B gives the strongest key-material protection on ESP32-S3 for the
  cryptographic operation itself, but its use depends on Secure Boot (to
  stop signing-oracle abuse) and on solving the TLS 1.3 / RSA-PSS question.
  Its provisioning is irreversible and fits poorly with multi-vendor
  portability.
- Option C protects a symmetric secret well in eFuse, but it changes the
  trust model from public-key verification to shared secrets with every
  Operator Interface, which conflicts with per-installation identities and
  revocation in Product Security Mode.

Criteria for a future decision, to be evaluated before any hardware
experiment is planned:

1. Required threat model: flash read, firmware replacement, debug access,
   stolen phone, malicious operator.
2. Whether the product needs TLS 1.3, or TLS 1.2 with hardware-bound RSA is
   acceptable.
3. Whether multiple operator installations must verify the device
   independently (public key) or a single controller-side verifier is
   acceptable (symmetric).
4. Manufacturing cost and complexity of irreversible provisioning; spare key
   slots for rotation.
5. Portability requirement across ESP32, STM32 and NXP, and the value of
   one identity algorithm across platforms.
6. Ability to keep the product's firmware and protocol compatible and
   testable.

These hardware experiments are postponed for an indefinite period: the
project is developed without a dedicated budget, and the work needs a spare
board and irreversible provisioning. The criteria and steps below stay in
place for when that work is scheduled.

Suggested next step, when hardware experiments are approved: use a **separate
spare ESP32-S3 board**, enable one feature at a time (Flash Encryption,
Secure Boot V2 RSA, eFuse HMAC, DS RSA), test TLS 1.2 and TLS 1.3 behavior
with DS, and measure performance and RAM. Do this only after the software
architecture (PSP interface, Development/Product modes) has code; the steps
are listed in the Migration roadmap section.

**Stage limits.** No eFuse write, no Secure Boot, no Flash Encryption, no DS
or HMAC key provisioning in this stage. Current keys, certificates, TLS
handshake and protocol format stay as they are. The current single ESP32-S3
board remains available for development.

## Hardware Abstraction Layer

The HAL separates platform-independent Zypher code from the MCU and its
SDK: Zypher Core and the Device Application Layer use only HAL interfaces;
each MCU family provides its own implementation below the interfaces; the
rest of Zypher does not know which vendor SDK is used. The HAL is a
peripheral layer, not an RTOS wrapper. Task creation, queues and timing stay
in the platform layer; the RTOS choice (FreeRTOS on the reference, Zephyr,
vendor RTOS) is part of the platform adaptation. The current ESP32-S3
firmware implements these functions directly with ESP-IDF; the interfaces
below are the target boundary for porting.

**Design rules.**

1. **Small, explicit interfaces.** One interface per peripheral class. A
   driver does not expose vendor registers or SDK handles to common code.
2. **Errors are returned, not ignored.** Every fallible call returns a
   status code. Unsupported functions return `NOT_SUPPORTED`; they never
   return a fake success.
3. **Capabilities are declared.** The platform reports how many GPIOs, PWM
   channels, ADC channels, timers and interfaces it really has.
4. **No hidden allocation in fast paths.** Interrupt and periodic paths use
   caller-provided buffers or fixed storage.
5. **Static binding preferred.** On small MCUs the HAL is bound at compile
   time (templates, traits or a generated board header). A single board has
   one HAL implementation in the image.
6. **Security storage is separate.** The HAL has general persistent storage
   for settings and policy. Keys and secrets do not use it; they belong to
   the Platform Security Provider.
7. **Safe defaults.** Outputs start in a defined inactive state at boot
   (lights off, relays open, PWM disabled) until the device application
   initializes them.

### HAL interfaces

The code below is a design sketch in C++17 style. Exact naming may change
when the interfaces are implemented.

```cpp
namespace ZypherHal {

enum class Status : uint8_t {
    Ok = 0,
    InvalidArgument,
    NotSupported,
    Busy,
    Timeout,
    HardwareError,
};

struct Capabilities {
    uint8_t  gpio_count;
    uint8_t  pwm_channels;
    uint8_t  adc_channels;
    uint8_t  adc_bits;
    uint8_t  timers;
    bool     persistent_storage;
    bool     watchdog;
    bool     rtc;              // wall clock, optional
    uint8_t  uart_ports;
    uint8_t  spi_ports;
    uint8_t  i2c_ports;
    uint8_t  can_ports;
};

} // namespace ZypherHal
```

| Interface | Operations | Used for |
|---|---|---|
| **GPIO** | `configure(pin, dir, pull, initial_level)`, `write`, `read`, `set_edge_handler(pin, edge, fn, ctx)` | relays, buttons, status LEDs, chip selects |
| **PWM** | `configure(channel, frequency_hz, max_duty)`, `set_duty`, `enable` | dimmers, motor speed inputs, valve drivers |
| **ADC** | `configure(channel)`, `read_raw(channel, value)`, optional `read_mv(channel, millivolts)` | sensors, supply voltage monitoring, current feedback |
| **Timer** | `now_us()`, `start_periodic(timer, period_us, fn, ctx)`, `stop(timer)` | monotonic microsecond time base and periodic ticks |
| **Storage** | `read(key, buf, cap, len)`, `write(key, data, len)`, `erase(key)`, `erase_all()` | configuration and non-secret policy (not keys) |
| **Watchdog** | `configure(timeout_ms)`, `feed()` | hardware watchdog timer |
| **Uart** | `configure(baud, data_bits, parity, stop_bits)`, `write`, `read` | field devices, future RS-485 |
| **Spi** | full-duplex transfer, chip-select control | sensors, displays, memory |
| **I2c** | write, read, write-read, scan | sensors and companion devices |
| **Can** | configure bitrate, send frame, receive filter | motor drives, sensors, machine networks |

Notes:

- A smart LED strip (WS2812) is a device driver on top of a GPIO/RMT/SPI
  peripheral; its timing belongs to the driver, not to device logic.
- Raw ADC values are converted to physical units in the device driver.
- One monotonic microsecond counter is required. Wall-clock time is optional
  because many controllers have no RTC; certificate expiry checks cannot
  depend on it.
- Storage stores configuration and non-secret policy (the current firmware
  uses NVS for `allow_plain` and `require_secure`). It is not a key store.
  Factory reset is a policy decision of the platform, not a HAL call on its
  own.
- Device logic and communication tasks feed the watchdog through a policy
  module; the HAL only talks to the hardware timer.
- Radio stacks (Wi-Fi, BLE) are not HAL peripherals: they belong to platform
  communication adapters because they carry network protocols, not raw
  signals. A serial transceiver for RS-485 is a GPIO direction control plus
  a UART.

**Current reference mapping.**

| HAL area | Current reference code | Notes |
|---|---|---|
| GPIO, LED, button | `FreeRTOS/main/gpio_manager.hpp/.cpp` | Direct ESP-IDF GPIO and RMT LED strip |
| Temperature | `FreeRTOS/main/temp_sensor_manager.hpp` | ESP-IDF temperature sensor driver |
| LED output logic | `FreeRTOS/main/modules/led_module.*` | Device module above `GpioManager` |
| Relay output | `FreeRTOS/main/modules/relay_module.*` | Device module above GPIO |
| Persistent storage | `FreeRTOS/main/policy_store.*` | NVS read/write of security policy |
| Watchdog | `FreeRTOS/main/watchdog_policy.hpp`, ESP-IDF task watchdog | Policy is host-testable |
| Time base | FreeRTOS ticks / `esp_timer`, `radio_policy.*` | Used for leases and loss thresholds |
| Wi-Fi adapter | `FreeRTOS/main/wifi_manager.hpp`, `network_processor.hpp/.cpp`, `net/net_*` | Communication adapter |
| BLE adapter | `FreeRTOS/main/transport/ble_server.*`, `ble_*_session.*` | Communication adapter |
| TLS/TCP adapter | `FreeRTOS/main/transport/tls_tcp_server.*` | Communication adapter |
| Device selection | `FreeRTOS/main/modules/active_module.cpp`, Kconfig | Selects the module type at build time |

The table is a map for future extraction. Today these files call ESP-IDF
directly, which is correct for a reference implementation.

### Drivers above the HAL

Between the HAL and the Device Application Layer sits a small set of device
drivers:

- temperature sensor (on the ESP32-S3 reference: internal temperature
  sensor);
- WS2812 RGB LED strip;
- simple button with debounce;
- relay or power output;
- future: current sensor, end switch, encoder, pressure sensor.

A driver uses HAL interfaces (or a platform peripheral directly when it is
part of the platform driver set) and exposes a device-level API such as
`sensor.read_celsius()` or `light.set_rgb(r, g, b)`. Device logic does not
touch registers.

### Porting checklist for a new MCU

1. **Inventory.** List GPIOs, PWM channels, ADC channels and bits, timers,
   storage, watchdog, UART/SPI/I2C/CAN and radio interfaces.
2. **Time base.** Provide a monotonic microsecond counter and a periodic
   tick for the hardware task.
3. **Board header.** Describe pins and peripheral instances in one board
   file, not in device logic.
4. **HAL implementation.** Implement the interfaces used by the target
   device type. Unsupported areas return `NOT_SUPPORTED` and show zero in
   `Capabilities`.
5. **Storage.** Map `Storage` to the platform key-value store. Keep secrets
   out of it.
6. **Watchdog.** Bind the policy feed calls to the platform watchdog; make
   sure a blocked communication task cannot hide a blocked hardware task.
7. **Security provider.** Implement or select a PSP provider for the MCU
   and report its real capabilities (see Platform Security Provider).
8. **Communication adapter.** Implement the transport interface and map the
   existing frame format; do not add a new protocol.
9. **Host build.** Provide fake HAL implementations so common logic and
   device modules can be tested without the board.
10. **Board bring-up.** Check output safe states at reset, time base drift,
    storage wear and watchdog behavior before connecting any actuator.

### HAL testing

- **Host tests** use fake HAL objects to check device logic, interlocks and
  state transitions without hardware.
- **HAL contract tests** run on the target and check each implemented call:
  write/read back GPIO, PWM limits, ADC range, storage persistence after
  reset, watchdog timeout.
- **Board tests** check electrical behavior and timing (LED timing, relay
  minimum off time, sensor reading) with the real hardware.

## Platform Security Provider

The Platform Security Provider (PSP) is the only part of Zypher that touches
device identities and hardware cryptography. It hides MCU-specific details
behind one interface and reports honestly what the platform can do. This
section defines the interface and the rules; it does not change the current
firmware. The current ESP32-S3 reference uses ECDSA P-256 keys from
generated firmware assets and calls mbedTLS directly. The code does not
implement `PlatformSecurityProvider`, has no provider interface, no
capability report and no mode model; the `security/` folder is a direct
implementation, not a PSP provider. Everything in this section is the
planned interface and rules.

**Goals.**

- Give Zypher a device identity and cryptographic operations without
  exposing private keys to application code where hardware allows it.
- Support MCUs with very different security hardware: eFuse, OTP, secure
  flash, TrustZone, secure elements, PUF, hardware crypto accelerators.
- Never pretend that a software key is hardware protected.
- Support key lifecycle: provisioning, registration, rotation, revocation,
  re-enrollment.
- Keep identity keys separate from the keys used to sign firmware.
- Provide the same operations to TLS, session authentication, device proof
  and future security features.

**Non-goals.**

- The PSP does not define the access control policy of the plant. It
  provides keys and capabilities; Zypher Core decides who may do what.
- The PSP does not sign firmware on the device. The firmware signing private
  key stays offline. The device only verifies signatures.
- The PSP does not replace the HAL. Random numbers and crypto operations
  are here because they are security functions; GPIO, timers and storage
  remain in the HAL.
- The PSP does not guarantee physical tamper resistance. It reports the
  protection level the platform provides.

### Key origin and identity

A key is referenced by a handle or alias, not by raw bytes. Each key has an
origin that describes how it is stored:

| Origin | Meaning |
|---|---|
| `HardwareProtected` | Key material is generated in or held by a protected hardware area; it cannot be read out by application code or debug tools under the platform threat model. |
| `ProtectedStorage` | Key is stored in protected flash or an encrypted store tied to the device; the platform enforces read protection, but raw access may exist in the platform domain. |
| `SoftwareTest` | Key is stored as ordinary data (firmware asset, file). Used only in Development Mode. |
| `ExternalSecureElement` | Key is held by an external secure element or secure subsystem. |

Operations return the origin. Policy code can require a minimum origin, for
example `HardwareProtected` for Product Security Mode.

An **identity** is the public view of a device key:

```cpp
struct Identity {
    char        serial[16];       // device serial, matches certificate
    KeyAlgorithm algorithm;       // EcdsaP256, Rsa2048, ...
    KeyOrigin   origin;
    uint8_t     public_key_hash[32]; // SHA-256 of the public key encoding
    uint8_t     key_id[16];       // stable id for logs and access lists
};
```

The public key itself and its certificate are available through the provider
and credential store. The private part never leaves the provider.

### Capability report

The capability report is the contract between the platform and Zypher Core:

```cpp
enum class KeyAlgorithm : uint16_t {
    EcdsaP256 = 0,   // ECDSA over NIST P-256 with SHA-256
    Rsa2048   = 1,   // RSASSA-PKCS1-v1_5, RSA-PSS where stated
    Rsa3072   = 2,
    Rsa4096   = 3,
    HmacSha256 = 4,
    Aes128Gcm = 5,
    Aes256Gcm = 6,
    Sha256    = 7,
};

enum class ProvisioningMethod : uint8_t {
    None,
    ExternalTool,          // key generated outside, burned or written by a tool
    OnDeviceGenerated,     // key generated on the device in a protected area
    FactoryService,        // vendor or factory tool with authenticated session
    SecureElement,         // provisioned through a secure element or subsystem
    TlsCredentialImport,   // imported by a protected commissioning session
};

struct SecurityCapabilities {
    bool secure_key_storage;           // at least ProtectedStorage
    bool key_generation_in_protected_domain;
    bool hardware_sign;
    bool hardware_hmac;
    bool hardware_symmetric;
    bool secure_boot;
    bool flash_protection;
    bool hardware_rng;
    bool key_attestation;              // proves key is hardware-bound (future)
    uint16_t supported_algorithms;     // bitmask of KeyAlgorithm
    uint16_t signature_algorithms;     // padding/mode details, e.g. PSS
    ProvisioningMethod provisioning;
    KeyOrigin max_key_origin;
};
```

Boolean fields mean "supported and enabled by this build". A capability that
exists in silicon but is not enabled (for example Secure Boot in the current
reference build) is reported as `false`.

### Provider interface

```cpp
namespace ZypherSecurity {

enum class Status : uint8_t {
    Ok = 0,
    InvalidArgument,
    NotSupported,          // platform does not provide this operation
    NoKey,                 // key alias not provisioned
    KeyExists,             // alias already holds a key
    PermissionDenied,      // key is read-protected or policy blocks use
    HardwareError,
    VerifyFailed,
    ProvisioningRequired,
    FallbackNotAllowed,    // caller asked for hardware and only software exists
};

struct KeyAlias {
    uint8_t id[16];
};

enum class KeyPurpose : uint8_t {
    DeviceIdentity,
    TlsServer,
    FirmwareVerify,        // public key only: verification
    Hmac,
    Symmetric,
};

class PlatformSecurityProvider {
public:
    virtual SecurityCapabilities capabilities() const = 0;
    virtual Identity device_identity() const = 0;
    virtual Status public_key(const KeyAlias& alias, uint8_t* out, size_t cap, size_t& len) = 0;

    // Key lifecycle. Only available when capabilities allow it.
    virtual Status generate_key(const KeyAlias& alias, KeyPurpose purpose,
                                KeyAlgorithm alg, KeyOrigin min_origin) = 0;
    virtual Status import_key(const KeyAlias& alias, KeyPurpose purpose,
                              KeyAlgorithm alg, const uint8_t* material, size_t len) = 0;
    virtual Status erase_key(const KeyAlias& alias) = 0;
    virtual Status key_info(const KeyAlias& alias, KeyOrigin& origin,
                            KeyAlgorithm& alg) const = 0;

    // Asymmetric operations.
    // sign_message hashes and pads according to alg when the provider owns
    // the full scheme. sign_digest is used when the caller already computed
    // the digest and the exact padding is part of the scheme contract.
    virtual Status sign_message(const KeyAlias& alias, KeyAlgorithm alg,
                                const uint8_t* msg, size_t len,
                                uint8_t* sig, size_t cap, size_t& sig_len) = 0;
    virtual Status sign_digest(const KeyAlias& alias, KeyAlgorithm alg,
                               const uint8_t* digest, size_t len,
                               uint8_t* sig, size_t cap, size_t& sig_len) = 0;
    virtual Status verify(KeyAlgorithm alg, const uint8_t* pub, size_t pub_len,
                          const uint8_t* msg, size_t len,
                          const uint8_t* sig, size_t sig_len) = 0;

    // Symmetric operations.
    virtual Status hmac(const KeyAlias& alias, const uint8_t* msg, size_t len,
                        uint8_t* out, size_t cap, size_t& out_len) = 0;
    virtual Status encrypt(const KeyAlias& alias, KeyAlgorithm alg,
                           const uint8_t* nonce, size_t nonce_len,
                           const uint8_t* aad, size_t aad_len,
                           const uint8_t* in, size_t len,
                           uint8_t* out, size_t cap, size_t& out_len) = 0;
    virtual Status decrypt(const KeyAlias& alias, KeyAlgorithm alg,
                           const uint8_t* nonce, size_t nonce_len,
                           const uint8_t* aad, size_t aad_len,
                           const uint8_t* in, size_t len,
                           uint8_t* out, size_t cap, size_t& out_len) = 0;

    virtual Status random(uint8_t* out, size_t len) = 0;

    // Provisioning and revocation hooks provided by the platform.
    virtual Status provisioning_state(uint8_t* state, size_t cap) const = 0;
    virtual Status revoke(const KeyAlias& alias) = 0;
};

} // namespace ZypherSecurity
```

**Notes on signing.**

- `sign_message` is the normal call. The provider computes the hash and the
  signature with the scheme named by `KeyAlgorithm`.
- `sign_digest` exists because some hardware (for example the ESP32-S3 Digital
  Signature peripheral) performs the private RSA operation on a prepared
  block and does not hash. The provider reports which schemes support which
  call in `signature_algorithms`.
- Signing messages keep the existing domain separation (`ZYPHER-OTP-v1`,
  `ZYPHER-DEV-v1`, `ZYPHER-FW-v1`). A signature over one domain must never
  be accepted in another.
- `verify` uses only a public key; it may run in software when the platform
  has no hardware verifier. Verification never needs a private key.

### No silent fallback and error handling

This is a hard rule:

- If a caller passes `min_origin = HardwareProtected` and the platform only
  has `SoftwareTest` or `ProtectedStorage`, `generate_key` and `import_key`
  return `FallbackNotAllowed` or `NotSupported`.
- `key_info` always returns the true origin. Logs and diagnostics show it.
- Zypher Core may refuse to enter Product Security Mode when required origins
  are not met. It must not quietly use a weaker key.
- In the target design Development Mode may use `SoftwareTest` keys, but the
  session and diagnostics must mark the mode as development. Neither
  marking exists in the code yet.

Error handling:

- `HardwareError` means the peripheral failed; callers do not retry in a
  tight loop and never fall back to software signing for a hardware key.
- `NoKey` and `ProvisioningRequired` mean the device is not commissioned;
  the controller can still offer the plain development flow if policy allows
  it, or stay unavailable for secure sessions.
- Signature verification failures are logged with a rate limit and close
  the attempt; they never downgrade authentication.

### Key lifecycle

**Generation and registration.**

- **On-device generation** (`OnDeviceGenerated`): the provider creates a key
  pair in protected storage. The public key is exported; the private key is
  not. The device serial and public key are registered with the project CA or
  a registration authority.
- **External generation** (`ExternalTool`, `FactoryService`): a factory tool
  creates a key or a secret, provisions it into the device (eFuse, OTP,
  encrypted key blob) and records the public key. Irreversible provisioning
  steps are done once per device and must be planned.
- **Certificate enrollment**: the private key stays on the device or in the
  factory tool; the public key gets a certificate whose subject and SAN carry
  the device serial.

**Use.**

- Session authentication: challenge nonce from the device, signature by the
  Android installation key, verification on the device with the enrolled
  public key.
- Device proof: challenge nonce from the Operator Interface, signature by the
  device identity key, verification by the app against the trust anchor and
  serial.
- TLS: server presents certificate; handshake signature uses the TLS alias.

**Rotation, revocation, re-enrollment, decommissioning.**

- **Rotation**: a new key pair is generated or provisioned in a free key
  slot; the new public key is registered; the old key is revoked after the
  new one is confirmed. Hardware with one irreversible slot cannot rotate
  the identity key in the field; this must be known before choosing the
  platform and algorithm.
- **Revocation**: the controller keeps an access list per enrolled Android
  identity and can mark an entry revoked locally. For device identity
  revocation, the project CA can publish a revocation list or the Operator
  Interface can refuse a device key fingerprint; an online check is optional
  and must not block local control.
- **Re-enrollment**: a factory reset or a privileged local procedure removes
  the access list and allows a new owner key. The bootstrap step must prove
  physical presence (button, serial console, NFC tag or factory tool) so a
  remote attacker cannot claim an unowned device.
- **Decommissioning**: erase keys when the platform allows it, revoke the
  device certificate, wipe the enrollment list on operators.

**Purposes and separation.** Device identity keys are used for device proof
and (in Development Mode) the TLS server certificate key; in Product Mode
identity and TLS keys are separate aliases with separate lifetimes. The
firmware verification key is public only; the private firmware signing key
stays offline and is never on the device. HMAC/symmetric keys are for future
challenge-response or local encryption and are never mixed with identity.
Separation rules:

1. The device identity key never signs firmware and never leaves the device.
2. The firmware signing private key is never stored on a device or in the
   Android app.
3. The Android installation key is not the device key and is not shared
   between installations.
4. A TLS server key may be the identity key in Development Mode, but Product
   Mode should keep them distinct so that certificate rotation does not
   change the device identity.
5. No provider operation takes a raw private key from common code. If a
   platform needs key material for provisioning, that happens in the
   provisioning tool or factory service, not in Zypher Core.

### Provider implementations

**Development provider** (planned, not implemented). It would wrap the
existing project PKI and generated firmware assets: an ECDSA P-256 device
key in firmware/flash, the master public key pinned, the firmware verify key
pinned. It would report
`secure_key_storage=false`, `key_generation_in_protected_domain=false`,
`hardware_sign=false`, `hardware_hmac=false`, `hardware_symmetric=false`,
`secure_boot=false`, `flash_protection=false`, `hardware_rng` depending on
the platform build, and `max_key_origin=SoftwareTest`. In the target design
it is used only in Development Mode; it lets the system run on any board,
including boards without security features. No `capabilities()` call or
provider class exists in the code today.

**ESP32-S3 hardware provider** (future, separate experiments). ESP32-S3
offers several possible mappings, compared in the ESP32-S3 hardware
security section above:
eFuse key blocks for secrets and key purposes; the HMAC peripheral with an
eFuse key for HMAC-based operations and internal key protection; the Digital
Signature peripheral for RSA private operations with encrypted RSA
parameters stored in flash; the RNG peripheral; AES and SHA accelerators
(HAL/PSP depending on use); Secure Boot V2 (RSA) and Flash Encryption
(XTS-AES) as boot and storage protection on a future provisioned board. On
the current reference board none of the irreversible eFuse, Secure Boot or
Flash Encryption features are enabled; a future provider would report them
as unavailable in this build.

**STM32 and NXP providers** (future). Families differ widely: some have
TrustZone and a hardware key store or PUF, some only have a crypto
accelerator with keys in flash and readout protection, and some need an
external secure element for real key protection. The provider reports the
true origin and capabilities for each part. See the matrix in the Hardware
security capability matrix section below;
entries marked "requires verification" must be checked against the exact
reference manual and security documentation of the chosen part.

### TLS integration

The TLS server in the current firmware loads its certificate and key from
the generated credential store. In the target model:

- the TLS private key lives under a PSP alias (`TlsServer`);
- mbedTLS signs the handshake through a PK sign callback or a platform
  mbedTLS port that calls `PSP::sign_digest` or `sign_message`;
- the provider reports whether the needed scheme (for example TLS 1.3
  CertificateVerify with RSA-PSS) is supported in hardware; if not, TLS
  uses an algorithm the provider can perform, or falls back to the current
  Development Mode behavior when policy allows;
- certificate parsing, CA pinning and serial checks do not change.

On the Android side, the target design gives the installation identity its
own security provider concept (not implemented yet): a key pair generated in
Android Keystore with purpose `SIGN`,
`setUserAuthenticationRequired` optional by policy, StrongBox requested when
the device supports it and falling back only with a visible report. The
private key is not exportable; signing happens through `Signature` with the
Keystore key. The public key is enrolled to the controller during pairing;
the controller stores it in its access list with a role. Attestation
(key hardware-backed status) can be requested from the Keystore and shown to
the user or sent during enrollment; on emulators or software-only devices the
app must show "software key". The demo master key from
`res/raw/zypher_master_dev.p8` belongs to Development Mode only and must not
be accepted as an installation identity in Product Security Mode.

## Hardware security capability matrix

This matrix collects the hardware security features of ESP32-S3, STM32 and
NXP MCU families that matter for the Platform Security Provider. It is a
planning aid, not a data sheet. The tables below summarize each family.

Legend: **confirmed** — yes for the reference SoC or from a primary source;
**partial** — partial or conditional; **verify** — requires verification
against the exact part documentation; **no** — not available.

- **ESP32-S3** entries are confirmed from the local ESP-IDF 5.5.4 headers
  and SoC capability files.
- **STM32 and NXP** entries come from vendor documentation and public
  material available during the analysis. Many exact features depend on the
  part number, package, option bytes and security firmware. Entries marked
  **verify** must be checked against the reference manual, security
  reference manual and vendor application notes for the exact part before
  design. They are not guarantees.
- Families differ inside one series (for example STM32U5 vs U3, i.MX RT1060
  vs RT1064). Always select the exact part.

### ESP32-S3

Reference platform, ESP-IDF 5.5.4.

| Capability | Status | Details |
|---|---|---|
| Secure key storage | confirmed | eFuse key blocks (6 blocks of 256 bits), read/write protected, purpose field per block; encrypted DS key blob in flash decrypted by eFuse HMAC key |
| Key generation in protected domain | partial | TRNG hardware RNG; DS does not generate keys; eFuse key burning is done by provisioning tools; no HUK/key manager on S3 (`SOC_KEY_MANAGER_SUPPORTED` absent) |
| Hardware signing | confirmed | Digital Signature peripheral: raw RSA private operation, RSA 1024/2048/3072/4096; no hardware ECDSA peripheral (`SOC_ECDSA_SUPPORTED` absent) |
| Supported algorithms | confirmed | SHA-1/224/256/384/512, AES-128/256 (with DMA), RSA up to 4096 via DS or software maths, ECDSA P-256 in software with hardware bignum acceleration |
| Hardware HMAC | confirmed | HMAC-SHA-256 with eFuse key (`SOC_HMAC_SUPPORTED`, `esp_hmac_calculate`), upstream/downstream |
| Hardware symmetric crypto | confirmed | AES-128/256 (`SOC_AES_SUPPORTED`) |
| Secure boot | confirmed | Secure Boot V2 RSA (`SOC_SECURE_BOOT_V2_RSA=1`), 3 key digest slots, key revocation supported; ECDSA Secure Boot V2 not present in S3 caps for IDF 5.5.4 |
| Flash protection / encryption | confirmed | Flash Encryption XTS-AES-128/256 (`SOC_FLASH_ENC_SUPPORTED`); debug lock eFuses (JTAG, download cache/ROM, direct boot) |
| Hardware RNG | confirmed | `SOC_RNG_SUPPORTED=1` |
| Provisioning mechanisms | confirmed | eFuse burning tools (`espefuse`), Secure Boot/Flash Encryption provisioning (`espsecure`), DS encrypted key parameters; irreversible eFuse steps |
| TrustZone / secure enclave | no | Xtensa core, no TrustZone, no key manager peripheral |
| Enabled in current build | no | None of Secure Boot / Flash Encryption / eFuses are enabled in the reference project |

### STM32 families

| Capability | U5 (M33) | H5 (M33) | L5 (M33) | H7 (M7) | L4 / L4+ (M4) |
|---|---|---|---|---|---|
| Secure key storage | verify (KEYSTOR, HUK, derived keys) | verify (PUF/HUK-based root; check part) | verify (TrustZone secure flash; no dedicated key store) | verify (no TrustZone; RDP/secure firmware; flash + RDP usually) | verify (no hardware key vault; RDP, PCROP) |
| Key generation in protected domain | verify | verify | verify (software RNG) | verify | verify (software RNG) |
| Hardware signing | verify (PKA RSA/ECC; non-exportable use?) | verify (PKA) | verify (crypto accelerators; PKA presence per part) | verify (some parts) | verify (usually software; AES/RNG on many parts) |
| Supported algorithms | verify (PKA RSA/ECC; AES, HASH; exact set) | verify (PKA, AES, HASH, RNG) | verify per part | verify per part | verify per part |
| Hardware HMAC | verify | verify | verify | verify | verify (HASH may support HMAC) |
| Hardware symmetric crypto | verify (AES modes; RNG) | verify (AES modes, key protection) | verify (AES) | verify | verify (AES on many parts) |
| Secure boot | verify (option bytes/secure firmware; scheme and key storage) | verify | verify | verify (SBSFU/secure firmware install) | verify (limited) |
| Flash protection / encryption | verify (TrustZone, RDP, protected flash, on-the-fly encryption?) | verify (TrustZone, RDP, secure flash, encryption?) | verify (TrustZone, RDP level 2, encryption?) | verify (RDP, PCROP, on-the-fly decryption per part) | verify (RDP, PCROP) |
| Hardware RNG | verify | verify | verify | verify (crypto parts) | verify |
| Provisioning mechanisms | verify (ST tools / Secure Manager; OEM key and HUK flow) | verify (ST provisioning / Secure Manager) | verify (STM32CubeProgrammer option bytes) | verify (STM32CubeProgrammer) | verify (STM32CubeProgrammer) |
| TrustZone | confirmed | confirmed | confirmed | no (Cortex-M7) | no (Cortex-M4) |
| External secure element | partial (optional) | partial (optional) | partial (recommended if no hardware key vault) | partial (consider for non-exportable identity) | confirmed (recommended for Product Mode identity) |

### NXP families

| Capability | LPC55Sxx (M33) | MCX N (M33) | i.MX RT1060/1064 (M7) | S32K3 (M7) |
|---|---|---|---|---|
| Secure key storage | verify (SRAM PUF root, protected key store) | verify (EdgeLock security subsystem) | verify (OTP fuses; private keys in CAAM or OTP only?) | verify (HSE secure key storage; non-exportable usable keys?) |
| Key generation in protected domain | verify (PUF derivation, on-chip generation) | verify (PUF/key generation in security subsystem) | verify (CAAM/OTP per part) | verify (HSE key generation) |
| Hardware signing | verify (CASPER; non-exportable private key use?) | verify (accelerators; protected key operations?) | verify (HAB and accelerators; CAAM availability per part) | verify (HSE crypto services) |
| Supported algorithms | verify (CASPER RSA/ECC/AES/SHA) | verify per part | verify per part | verify (HSE: AES, SHA, RSA, ECC per part and firmware) |
| Hardware HMAC | verify | verify | verify | verify |
| Hardware symmetric crypto | verify (AES/SHA) | verify | verify (CAAM/BEE per part) | verify (HSE symmetric) |
| Secure boot | verify (ROM secure boot; key storage and revocation) | verify (flow and provisioning, NXP AN) | verify (HAB ROM secure boot) | verify (HSE/ROM secure boot, NXP AN13465) |
| Flash protection / encryption | verify (PRINCE on-the-fly encryption, debug authentication) | verify (debug authentication, lifecycle states) | verify (OTP, HAB, bus encryption engine per part) | verify (HSE, lifecycle states, secure flash) |
| Hardware RNG | verify | verify | verify | verify |
| Provisioning mechanisms | verify (NXP tools, PUF initialization) | verify (EdgeLock provisioning / OEM key tools) | verify (srktool, CST, OTP fuses) | verify (HSE firmware install, key provisioning) |
| TrustZone | confirmed | confirmed | no (Cortex-M7) | no (Cortex-M7) |
| External secure element | partial (optional) | partial (optional) | partial (consider for non-exportable identity) | partial (optional) |

### External secure elements

When an MCU lacks a protected key store, an external secure element can
hold the Zypher device identity key and perform signatures. Candidates to
evaluate (all **verify** against the part data sheet and availability):

| Device | Role | Notes |
|---|---|---|
| Microchip ATECC608 (A/B/T) | Key storage, ECDSA sign/verify, HMAC, RNG | I2C; ECDSA P-256; provisioning and certificate support; check TLS support library and protocol fit |
| NXP SE050 | Key storage, RSA/ECC crypto, secure boot companion | I2C; larger feature set; check provisioning and price/package |
| NXP EdgeLock SE05x / similar | Key storage, crypto services | Verify family details |
| ST STSAFE-A / ST33 | Key storage, authentication services | Verify model and interfaces |

Using an external secure element changes the provisioning flow and the
board design. It is an architecture option for MCUs like STM32L4/L5 or
i.MX RT1060 that do not offer a strong internal key vault, and it is not
part of the current board.

### Product Security Mode requirements

Minimum requirements on a platform for Product Security Mode:

1. A key store that keeps the identity private key out of application read
   access (`HardwareProtected`, `ExternalSecureElement` or an accepted
   `ProtectedStorage`).
2. A way to generate or provision that key in a controlled process.
3. A signature operation on that key (hardware or protected storage) that
   does not export the private key.
4. A trustworthy boot chain (Secure Boot or equivalent) and storage
   protection (flash encryption or equivalent) on production devices.
5. Random number generation suitable for nonces and keys.
6. Provisioning and debug lock-down mechanisms.

A platform that meets fewer requirements can still run Development Mode
and must report the missing capabilities in `SecurityCapabilities`.

### Verification procedure

Before selecting a part for a product:

1. Read the reference manual and the security reference manual for the exact
   part number.
2. Confirm each feature used by the chosen PSP provider, including access
   rules for key usage from application code.
3. Check how key provisioning works in production and whether it is
   reversible.
4. Check secure boot key handling, key revocation and anti-rollback.
5. Run a bench test on an evaluation board: key generation/provisioning,
   sign operation, read-back attempt from application, Secure Boot and debug
   lock-out.
6. Record the confirmed result in this matrix with the part, SDK version
   and test date.

## Migration roadmap

This roadmap lists the ordered changes needed to move from the current
reference implementation (Development Mode, ESP32-S3) to the target platform
architecture (platform layers, PSP, Product Security Mode). It supersedes no
existing tests or features: every step must keep the working firmware and
Android app usable.

### Ground rules

1. **Documentation first.** The architecture and security model are agreed
   in writing before code moves.
2. **Current board stays in Development Mode.** No Secure Boot, Flash
   Encryption, eFuse writes, key changes or TLS handshake changes on the
   single ESP32-S3 board used for development.
3. **Irreversible hardware operations only on a spare board.** eFuse, DS,
   HMAC, Secure Boot and Flash Encryption experiments are done last and on
   a separate test board.
4. **No protocol break without a version bump.** Any wire format change
   needs a protocol version and a compatibility plan for the existing app
   and firmware.
5. **Tests stay green.** Host tests and Android unit tests must pass after
   every step; new interfaces get host fakes and tests before hardware use.
6. **One decision gate per phase.** Do not start the next phase until the
   previous phase exit criteria are met and the product security direction
   is confirmed.

### Phases

**Phase 0 — Documentation.** Status: done as documentation. The architecture
and security model are described in this README and reviewed by the project
owner. Exit criteria: no code, keys,
eFuse, TLS or protocol changes.

**Phase 1 — Architecture preparation (no behavior change).** Planned;
nothing in this phase exists in the code yet. The plan is to introduce the
structure in common code while the firmware behaves exactly as today.

1. Architecture headers for HAL, PSP and security capabilities in
   `common/include/` (or a new `common/architecture/`), with no vendor
   includes.
2. A development PSP provider that wraps the existing generated credentials
   and ECDSA code (`security/`) and reports `max_key_origin = SoftwareTest`,
   hardware flags false.
3. A fake HAL / fake PSP for host tests.
4. Keep `FreeRTOS/main/` calling the same code paths; the provider interface
   is used first by the security layer.
5. Define `SecurityMode` (`Development`, `Product`) with the capability
   requirements for each. Development Mode would be the only enabled mode;
   Product Mode would be compiled in but return `NotSupported` when
   capabilities are insufficient.
6. Report the active mode in diagnostics and to the Operator Interface (new
   optional field or capability flag; only with a protocol version bump and
   backward compatibility).
7. Add a check (script or test) that common headers do not include
   `esp_*.h`, `driver/*.h` or vendor headers; document the dependency rules.

Exit criteria: host tests pass; firmware builds for all profiles; wire
protocol unchanged; unit tests for the development provider and capability
report added.

**Phase 2 — Device application layer and HAL extraction.** Separate
equipment logic from ESP-IDF calls step by step.

1. Extract the LED module path: `LedModule` → HAL LED driver interface →
   ESP32-S3 implementation (GPIO/RMT). Keep behavior and tests.
2. Extract relay and button paths the same way.
3. Extract temperature sensor behind a driver interface.
4. Extract persistent storage (policy store) behind the HAL `Storage`
   interface.
5. Extract watchdog feed policy and time base.
6. Move device type selection to a board/device configuration header.
7. Add fake HAL implementations and host tests for each extracted module.

Radio stacks stay as platform communication adapters in this phase. Exit
criteria: device modules include no ESP-IDF headers; all host tests pass;
board behavior identical (LED patterns, control latency, telemetry).

**Phase 3 — Communication layer and capability reporting.** Make transports
pluggable and capabilities explicit.

1. Define the communication adapter interface (open, send frame, receive
   frame, close, link state) in common code.
2. Move plain UDP, TLS/TCP and BLE GATT behind it on ESP32-S3.
3. Move transport selection and radio power policy into Zypher Core.
4. Define protocol versioning for capability reporting: add hardware
   security capabilities to discovery or a dedicated status request in a
   new protocol version, keeping old clients working.
5. Android: parse the new capability data when present; disable unavailable
   modes; show security mode.

Exit criteria: existing transports interoperate with the current Android
build; new capability reporting tested with old and new clients; negative
tests for missing capabilities.

**Phase 4 — PSP implementation and per-installation identity (software).**
Implement the identity model in software before hardware keys.

1. Firmware and Android: per-installation Android Keystore key (ECDSA
   P-256) used for OTP; public key enrollment to the controller; access list
   with roles and revocation in NVS/PSP storage; local pairing bootstrap
   (button or serial console).
2. Keep the demo master key flow behind Development Mode and a separate app
   build flavor; release flavor does not include the demo key.
3. TLS server uses the PSP `TlsServer` alias (software provider on the
   current board).
4. Device proof verification in Android uses the CA and serial as now,
   extended to read the identity from the PSP provider report.
5. Negative tests: unknown key, revoked key, replay, wrong serial, role not
   allowed.

Exit criteria: enrollment, revocation, role checks and domain separation
tested on host and hardware; current development flow still available in
the development flavor.

**Phase 5 — Android Operator Interface changes.** Product-ready operator
features on the app side.

1. Build flavors: development (demo helpers, local OTA server, debug logs)
   and release/product (no demo keys, strict trust).
2. Enrollment UI: owner pairing procedure, show device identity and key
   origin, list enrolled identities with roles, revoke/replace.
3. Status display: security mode (development/product), key origin
   (`HardwareProtected`, `ProtectedStorage`, `SoftwareTest`), TLS protocol
   and cipher, certificate pin result.
4. OTA UI: show firmware manifest policy (minimum security version when
   present), reject images below the policy, display signature and
   anti-rollback status.
5. Optional: Keystore attestation display (hardware-backed yes/no,
   StrongBox used).
6. Transport: keep TLS/Wi-Fi as primary; BLE continues as alternative with
   app-layer identity proof; plain modes disabled in product flavor.
7. If option B (RSA DS) is chosen later: add RSA device proof verification
   and certificate algorithm handling; otherwise keep ECDSA P-256.

Exit criteria: Android unit tests cover enrollment, roles, revocation,
manifest policy; release flavor contains no demo key; field flow tested
with the current firmware in Development Mode.

**Phase 6 — OTA policy and recovery (software parts).** Prepare OTA security
before enabling hardware root of trust.

1. Firmware: add manifest fields for security version and key id in a new
   protocol version; enforce a minimum security version stored in protected
   storage (software first, eFuse/OTP later on a spare board).
2. Firmware: confirmed-boot self-check after update; roll back to the
   previous slot if the new image does not confirm (using existing A/B
   slots).
3. Android: verify manifest policy before upload; show current security
   version; block downgrade below minimum.
4. Tools: `sign_firmware.py` emits security version and key id; document
   offline signing procedure and key rotation plan.
5. Keep the current "any signed image accepted" behavior available in
   Development Mode only.

Exit criteria: failed-update recovery tested with power loss; downgrade
blocked in product policy; existing OTA flow works in Development Mode.

**Phase 7 — Hardware experiments (spare ESP32-S3 board only).**
Preconditions: Phases 1–4 done; product security direction chosen after the
option comparison; a separate spare ESP32-S3 board is available and clearly
marked as the experiment board. The current board is not touched.
Experiments, one per step, each with recorded results:

1. **Flash Encryption** (XTS-AES) with a development build; verify boot,
   OTA, key read-back from application is blocked; measure performance.
2. **Secure Boot V2 (RSA)** with a development signing key; verify boot
   with signed image, failure with unsigned image, key slot layout.
3. **eFuse HMAC** key block with purpose HMAC; test `esp_hmac_calculate`
   and read protection.
4. **DS RSA**: generate an RSA key pair, encrypt parameters with
   `esp_ds_encrypt_params`, burn the eFuse HMAC key with DS purpose, write
   the encrypted blob, sign a test message; measure timing and RAM.
5. **DS + TLS**: test TLS 1.2 with RSA certificate using the DS key; test
   TLS 1.3 to confirm the RSA-PSS question; decide the integration path.
6. **Anti-rollback**: test eFuse/OTP counter for the minimum security
   version with Secure Boot enabled.
7. **Provisioning flow rehearsal**: script the factory steps on the spare
   board and verify repeatability, failure modes and irreversibility.

Exit criteria: each experiment produces a short report with commands,
results and limits; no experiment touches the main board; the results feed
the final choice between option A and B (option C is not recommended by the
current analysis because it breaks per-installation public-key trust).

**Phase 8 — Other MCU families (STM32, NXP).** After the ESP32-S3 hardware
experiments:

1. Pick one STM32 and one NXP evaluation board with documented security
   features from the matrix.
2. Verify the matrix entries marked **verify** for the exact parts.
3. Implement the HAL for the board peripherals and the PSP provider using
   the platform key/crypto facilities.
4. Run the same device application tests (LED or relay module) and the
   same protocol compatibility tests.
5. Add a new row/result note to the capability matrix with test date and
   SDK version.

Exit criteria: at least one STM32 and one NXP board run the same Zypher
protocol and Development Mode tests; Product Mode hardware key origin
verified or documented as requiring an external secure element.

**Phase 9 — Product release readiness.** Production provisioning plan
(factory tool, key generation/registration, certificates, debug lock,
secure boot key digests, Flash Encryption); firmware signing key ceremony
(offline root, signing key, rotation procedure, key id in manifest);
recovery procedure for bricked or lost-key devices; security documentation
for operators (what the mode means, how to enroll a phone, how to revoke a
lost phone, how to verify the device identity); final verification on
product hardware; audit of capabilities reported by the PSP.

### Order summary

| Phase | Area | Touches current board? | Irreversible? |
|---|---|---|---|
| 0 | Documentation | No | No |
| 1 | Architecture headers, dev PSP, mode model | Builds only | No |
| 2 | HAL extraction for modules | Yes (normal flash) | No |
| 3 | Communication interface, capability reporting | Yes (normal flash) | No |
| 4 | PSP + enrollment/ACL in software | Yes (normal flash) | No |
| 5 | Android enrollment/roles/OTA UI | Phone app | No |
| 6 | OTA policy and confirmed boot | Yes (normal flash) | No |
| 7 | ESP32-S3 hardware security experiments | Spare board only | Yes (on spare board) |
| 8 | STM32 / NXP boards | Evaluation boards | Depends on test |
| 9 | Product release provisioning | Product hardware | Yes (per device) |

## Project layout

```text
Zypher_and_Android/
├── common/include/            shared protocol, framing, identity and signing definitions
│   ├── protocol.hpp           discovery packet, packet types, capability flags, PSK
│   └── framing.hpp            frame header and encode/decode helpers
├── FreeRTOS/                  ESP-IDF 5.5.4 firmware for ESP32-S3
│   ├── version.txt            major.minor, edited by hand
│   ├── build_number.txt       major minor build counter
│   ├── partitions.csv         A/B OTA partition table for 16 MB flash
│   ├── sdkconfig.defaults*    base and profile defaults (plain, tls, ble, esp32s3)
│   └── main/
│       ├── main.cpp           startup, tasks, watchdog
│       ├── network_processor.hpp/.cpp  plain UDP, discovery, telemetry,
│       │                                  watchdog, Wi-Fi state
│       ├── net/               split network modules and pure rules:
│       │                      discovery_rules, plain_session_rules,
│       │                      telemetry_rules, net_discovery,
│       │                      net_plain_session, net_telemetry, net_watchdog
│       ├── session_registry.* lease-based single owner
│       ├── radio_policy.*     radio power policy and loss thresholds
│       ├── policy_store.*     NVS policy (allow_plain, require_secure)
│       ├── device_identity.*  serial, board name, firmware version
│       ├── wifi_manager.hpp   Wi-Fi station management
│       ├── gpio_manager.*     GPIO, button, RGB LED strip
│       ├── temp_sensor_manager.hpp  chip temperature
│       ├── watchdog_policy.hpp      watchdog feed policy
│       ├── modules/           device modules: LED, relay, active module selection
│       ├── transport/         TLS server, BLE server/sessions, frame handler/assembler
│       ├── security/          credentials, TLS config, OTP verifier, device proof
│       ├── ota/               signed OTA service, post-boot self-check
│       ├── cmake/bump_version.cmake  version header generator
│       └── certs/             generated credentials (gitignored)
├── Zephyr/                    early Zephyr port (plain UDP only)
├── Android_Ctrl/             Android app (Kotlin, Jetpack Compose)
│   └── app/src/main/
│       ├── java/com/embeddedwiz/mcunix/
│       │   ├── MainActivity.kt  lifecycle and UI host
│       │   ├── MainViewModel.kt  screen state, OTA flow, permissions
│       │   ├── AppConfig.kt, DeviceModel.kt, ZypherProtocol.kt
│       │   ├── ControlService.kt  foreground service keeping the session alive
│       │   ├── network/       NetworkEngine, SessionManager,
│       │   │                  BleInventoryScanner, PacketCodec, OtaPolicy
│       │   ├── transport/     ControlTransport, TransportMode, TransportSettings,
│       │   │                  TlsTcpSession
│       │   ├── transport/ble/ BleGattSession, BleScanner, BleAdvertisementParser,
│       │   │                  BleFrameAssembler, BleIds
│       │   ├── framing/       FrameCodec
│       │   ├── security/      DeviceProofVerifier, FirmwareTrust, OtpSigner,
│       │   │                  ZypherCaTrust, ZypherIdentityVerifier
│       │   ├── ota/           FirmwareOtaClient
│       │   ├── ui/            MainScreen, SettingsScreen, SplashScreen, Table,
│       │   │                  TechnicalLogo, OpenFirmwareDocuments
│       │   ├── ui/device/     DevicePanel (header and device type switch),
│       │   │                  LedDevicePanel, RelayDevicePanel,
│       │   │                  GenericDevicePanel, PanelParts (StatusCard)
│       │   └── ui/theme/      Compose theme (Color, Theme, Type)
│       └── res/raw/           CA, firmware public key, demo master key (gitignored)
├── tools/tls/                 PKI generation, firmware signing, PC firmware server
├── tests/host/                host-side C++ tests
├── assets/                    screenshots
├── otp_server.cmd             one-click PC firmware server
└── README.md
```

Generated or private files are gitignored: `common/include/wifi_credentials.hpp`,
`tools/tls/out/`, `FreeRTOS/main/certs/zypher_certs_generated.*`,
`Android_Ctrl/app/src/main/res/raw/zypher_*.{pem,p8}` and build
directories.

## Build

### Requirements

- ESP-IDF 5.5.4 for ESP32-S3, with the PowerShell environment profile
  installed by ESP-IDF (the build commands below run from that environment).
- Android Studio or a command-line Android SDK with JDK 11+ for the app.
- Python 3 with `cryptography`, `pytz` and OpenSSL 3.x for the provisioning tools.
- A C++17 compiler (`g++`) for the host tests.
- A phone on the same Wi-Fi network (or nearby for BLE) for the app.

### Wi-Fi credentials

Copy `common/include/wifi_credentials.hpp.template` to
`common/include/wifi_credentials.hpp` and fill in your network name and
password. The real file is gitignored.

### Keys and certificates

```powershell
python tools/tls/gen_pki.py --serial SN-ESP541-01
python tools/tls/gen_esp_assets.py --serial SN-ESP541-01
```

`gen_pki.py` creates the project CA (ECDSA P-256, self-signed, 10 years),
the device certificate and key (CN and SAN `urn:zypher:serial:<serial>`,
5 years), the master signing key and its PKCS#8 copy, the firmware signing
key and a `metadata.json` with SHA-256 pins. It also copies
`zypher_ca.pem` and `zypher_master_dev.p8` into
`Android_Ctrl/app/src/main/res/raw/`. All private files go to
`tools/tls/out/<serial>/` and are gitignored.
`gen_esp_assets.py` embeds the device certificate/key and both public keys
into `FreeRTOS/main/certs/zypher_certs_generated.{hpp,cpp}` (also
gitignored). The OTA from the PC section below shows the server commands.

### Firmware profiles and version scheme

Load the ESP-IDF environment, then build the wanted profile:

```powershell
# Plain UDP only (legacy, no mbedTLS listeners)
idf.py -B build_plain -D SDKCONFIG=build_plain/sdkconfig `
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.plain" build

# TLS 1.3 over TCP + signed OTA
idf.py -B build_tls -D SDKCONFIG=build_tls/sdkconfig `
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.tls" build

# TLS + OTA + BLE GATT (full profile, used by the OTA server)
idf.py -B build_tls_ble -D SDKCONFIG=build_tls_ble/sdkconfig `
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.tls;sdkconfig.defaults.ble" build

idf.py -B build_tls_ble -p COM3 flash monitor
```

The version scheme is `v<major>.<minor>.<build>`. `major.minor` is written
by hand in `FreeRTOS/version.txt` (currently 1.4); `build` is the counter
in `FreeRTOS/build_number.txt` and is incremented by
`FreeRTOS/main/cmake/bump_version.cmake` on every build. When `major.minor`
changes, the build number starts again at 1. The build must fit in 8 bits;
the minor is raised before it would overflow. The version is reported in
discovery and used as the OTA image version.

The board uses a 16 MB flash with an A/B OTA partition table
(`FreeRTOS/partitions.csv`: two 2 MB app slots). Build-time policy defaults
are in `FreeRTOS/main/Kconfig.projbuild` (`CONFIG_ZYPHER_ENABLE_TLS`,
`CONFIG_ZYPHER_ALLOW_PLAIN`, `CONFIG_ZYPHER_REQUIRE_SECURE`,
`CONFIG_ZYPHER_LED_IDLE_PATTERNS`, BLE and OTA options). The running policy
(`allow_plain`, `require_secure`) is stored in NVS and can be changed from
an authenticated secure session; `CONFIG_ZYPHER_LED_IDLE_PATTERNS` keeps
the optional blue flash / breathing status pattern on an idle LED module.

`sdkconfig.defaults` enables `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`
(anti-rollback stays off) and `CONFIG_ESP_TASK_WDT_PANIC=y` for the OTA
confirmed boot. The self-check options are in the `Zypher OTA self-check`
menu (`CONFIG_ZYPHER_OTA_SELFTEST_DELAY_MS`, default 10000;
`CONFIG_ZYPHER_OTA_SELFTEST_FAIL`, off). Changing the rollback option
changes the bootloader binary, so a board with an older bootloader needs
one USB flash (`idf.py -B build_tls_ble -p COM3 flash monitor`) before the
rollback path works. A fresh build from these defaults gets the new
bootloader automatically.

### Android app

Open `Android_Ctrl` in Android Studio, sync Gradle and run on a phone in
the same network. From the command line:

```powershell
cd Android_Ctrl
gradlew.bat :app:assembleDebug
```

The folder name is `Android_Ctrl`; the application id is
`com.EmbeddedWiz.mcUnix` and stays unchanged, the Kotlin package/namespace
is `com.embeddedwiz.mcunix` and the activity is
`com.embeddedwiz.mcunix.MainActivity`. Minimum Android version: 7.0
(API 24). Target API 35. The app needs Bluetooth permissions for BLE
scan/connect, location permission on Android 11 and older, and notification
permission for the foreground service on Android 13+.

### Host tests

```powershell
powershell -ExecutionPolicy Bypass -File tests\host\run_tests.ps1
```

On Linux and macOS the same suite runs with the Bash script:

```bash
bash tests/host/run_tests.sh
```

The script builds and runs the host tests with `g++ -std=c++17 -Wall -Wextra
-Werror -pthread`. On the first run it downloads GoogleTest v1.15.2 into
`tests/host/out/googletest` (gitignored, needs network once) and links the
core test suite against it. Android unit tests:

```powershell
cd Android_Ctrl
gradlew.bat :app:testDebugUnitTest
```

### Continuous integration

`.github/workflows/ci.yml` runs three jobs on GitHub Actions for every push
and pull request:

- **Host tests (Linux)** — builds and runs all host test targets, including
  the GoogleTest suite, with `tests/host/run_tests.sh`.
- **Firmware build** — generates temporary Wi-Fi credentials from
  `common/include/wifi_credentials.hpp.template` and temporary test keys with
  `tools/tls/gen_pki.py` and `tools/tls/gen_esp_assets.py`, then builds the
  `build_tls_ble` profile inside the `espressif/idf:v5.5.4` image.
- **Android build and unit tests** — generates temporary test keys with
  `tools/tls/gen_pki.py`, then runs `:app:testDebugUnitTest` and
  `:app:assembleDebug`.

The generated credentials, keys and build outputs exist only on the runner
and are not uploaded as artifacts or printed to logs.

### Zephyr port

`Zephyr/` is an early port of the same device role on Zephyr RTOS for the
same ESP32-S3 board. It is **not at feature parity** with the FreeRTOS
firmware: it implements only plain UDP — join Wi-Fi, UDP discovery,
capture/control/release, telemetry, and the LED on GPIO plus the BOOT
button. It shares `common/include/protocol.hpp` and
`common/include/wifi_credentials.hpp` with the FreeRTOS firmware. Build and
flash with `west`:

```powershell
cd Zephyr
west build -b esp32s3_devkitm .
west flash
west espressif monitor
```

## Using the app

1. The board starts in the resting state and broadcasts UDP discovery on
   port 1234 and BLE advertisements.
2. Open the app. The inventory lists one row per interface per device
   serial: IP row first, then BT row. The IP row shows the board IP, the
   BT row shows the BLE address; latency for each row comes from the
   existing traffic, not from extra probes.
3. Pick the transport mode in Settings:
   - IP row uses TLS when the selected mode is not `PLAIN_UDP` and the
     board advertises TLS support; otherwise it uses plain UDP.
   - BT row uses `BT_SECURE` only in secure mode, otherwise `BT_PLAIN`.
4. Press Connect. A device already connected over the other interface is
   shown as "IN USE OVER IP/BT" and its button is disabled.
5. The control screen shows the device header, three status cards (BOOT BTN,
   DIE TEMP, UPTIME), the panel selected by device type (RGB sliders for LED,
   a relay switch for relay, or an info-only panel for other types), latency
   from the last exchange and the transport/protocol in use. The RGB output
   follows the last CONTROL frame in all phases; telemetry is 16 bytes.
6. Disconnect or release the session to return the board to the resting
   state with both radios on.

The device type is selected at build time: LED (1) or relay (2) in the
current firmware. Values 3 (motor) and 4 (microphone) are reserved in the
protocol; the Android UI shows an info-only panel for them because those
firmware modules do not exist yet. Devices with different types run side by
side in the inventory as independent nodes.

## OTA from the PC

1. Build the firmware (the `build_tls_ble` profile is used by the server).
   The build number is used as the image version and is stamped into the
   image (`ZYPHTV01`).
2. Run `otp_server.cmd` in the repository root. It signs the newest
   `FreeRTOS/build_tls_ble/wifi_station.bin` when the sidecar is missing or
   old (falling back to `FreeRTOS/build_number.txt` for old images) and
   serves every signed image it can find — the live build plus all
   `out/<serial>/ota/*.bin` that have a `.ota.json` — on port 8080:
   - `GET /list` — JSON catalog of all images
   - `GET /manifest?image=<id>` — sidecar JSON
   - `GET /image?image=<id>` — firmware binary
   - bare `/manifest` and `/image` — newest image (old app compatibility)
3. In the app open Settings, enter the PC address printed by the server
   (for example `192.168.1.193`), press `REFRESH FIRMWARE LIST`, pick an
   image newer than the running firmware and tap it. The list marks the
   running version as `current` and older versions as `rollback`.
4. The app downloads and verifies the manifest signature with the pinned
   firmware public key (`res/raw/zypher_fw_pub.pem`), then uploads the
   image over the authenticated TLS session. The image is saved to
   `Downloads/Zypher`; if one ESP32 is visible on Wi-Fi, the app connects
   over TLS and installs it automatically, otherwise the file waits for the
   next update.
5. The board checks size, offset, SHA-256 and the ECDSA signature before
   switching the boot slot and restarting. After restart the new image runs
   as `PENDING_VERIFY`: the self-check waits 10 s, logs
   `self-check window ... rollback pending: yes`, and confirms the image
   (`OTA image confirmed, rollback cancelled`) when NVS, the core tasks,
   the UDP socket and the built-in transports are ready. Then the new
   firmware appears in discovery with the new version. If the self-check
   fails, or the board loses power or resets before confirmation, the
   bootloader marks the new slot `ABORTED` and boots the previous image.

There is no server key and OTA does not need one. The channel is plain
HTTP; trust is in the sidecar signature. The private signing key
`out/<serial>/fw.key.pem` stays on the PC; the public key is pinned in the
app and built into the ESP firmware. The app checks the sidecar before
upload (`FirmwareTrust.requireValid`) and the device checks it again in
`OTA_BEGIN`. Only one process can own port 8080; if startup says "cannot
listen on port 8080", close the other server window first.

Manual server commands:

```powershell
python tools/tls/serve_firmware.py --sign-build --port 8080
# serve only one image (no catalog):
python tools/tls/serve_firmware.py --bin FreeRTOS/build_tls_ble/wifi_station.bin --sign-build
# choose one image in the console:
python tools/tls/serve_firmware.py --pick --sign-build --port 8080
```

Rollback to any correctly signed image (older or newer) is allowed on
purpose for this demo. The boot slot changes only after the whole image is
verified, so a failed transfer or power loss during upload keeps the old
firmware bootable. After restart the new image must pass its self-check
inside the confirmation window; if the check fails, or the board resets or
loses power before the image is confirmed, the bootloader boots the
previous image again (see OTA security). OTA and policy changes are
accepted only on the secure IP session and are rejected over BLE by
design.

## Testing

**Host tests** (`tests/host/run_tests.ps1` on Windows,
`tests/host/run_tests.sh` on Linux/macOS):

| Test file | What it covers |
|---|---|
| `test_framing.cpp` | frame encode/decode, malformed headers, partial reads, oversize frames |
| `test_protocol_layout.cpp` | packet structures, discovery packet layout, constants |
| `test_session_registry.cpp` | session ownership, lease rules, single owner |
| `test_frame_assembler.cpp` | BLE/stream frame assembly boundaries |
| `test_watchdog_policy.cpp` | watchdog feed policy |
| `test_plain_session_id.cpp` | plain UDP master id size and compare |
| `test_net_rules.cpp` | pure network rules: discovery challenge rotation and packet fill, plain session capture/control/release/resume, telemetry timing |
| `test_ota_selfcheck.cpp` | OTA self-check decision: confirmation window, failed checks, forced failure |
| `test_core_gtest.cpp` | GoogleTest suite: core modules, LED/relay logic, policies |

**Android unit tests** (`gradlew.bat :app:testDebugUnitTest`): frame codec,
packet codec, transport policy, BLE advertisement parser, BLE frame
assembler, device proof message and verifier, identity verifier and OTP
signer.

**Manual hardware checks.** For findings on a real ESP32-S3 and Android
phone, verify at least:

- plain UDP discovery on port 1234, capture, control, telemetry, release;
- TLS 1.2/1.3 on port 8443 with the project CA, wrong serial or wrong
  fingerprint rejected;
- BT PLAIN and BT SECURE with device proof, wrong key/nonce rejected;
- one owner at a time: a second interface shows "IN USE" and plain control
  is blocked while a secure session owns the device;
- radio power policy: the other radio goes off during an active session
  and returns immediately on graceful release, or after the loss threshold
  (Wi-Fi association loss 30 s, Wi-Fi up without session 60 s, BLE link
  loss 30 s) after a link drop;
- OTA: correct image updates and reports a new version; bad signature,
  swapped image and power loss during upload keep the old firmware running;
- OTA confirmed boot: a good image is confirmed after the 10 s self-check
  window; an image built with `CONFIG_ZYPHER_OTA_SELFTEST_FAIL=y` and a
  power cut before confirmation both return to the previous image;
- policy change (`SET_POLICY`) from a secure IP session only, persisted in
  NVS after reboot.

## License

All rights reserved. You can read the code. Copying, changing or
redistributing it needs written permission from the author. See the
[LICENSE](LICENSE) file.


