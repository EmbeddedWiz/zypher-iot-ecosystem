"""Anti-downgrade check for the B0 ownership refactor, on real hardware.

Scenario:
  1. Plain UDP: discovery -> CAPTURE (PSK) -> CONTROL, telemetry echoes color.
  2. Open a secure TLS session (OTP) and keep plain CONTROL sending.
     A plain CONTROL with the old token must be ignored, so the secure
     telemetry keeps the old color.
  3. Close the secure session (RELEASE). The old plain session was revoked
     at takeover, so a plain CONTROL with the old token must be rejected
     (verified from the ESP UART log by the caller).
  4. A fresh plain CAPTURE must work again, proving plain was unblocked.

Only stdlib + cryptography are used.
"""

from __future__ import annotations

import socket
import struct
import sys
import time
from pathlib import Path

from e2e_pc_client import (
    MASTER_ID,
    PT_CAPTURE_ACK,
    PT_CONTROL,
    PT_RELEASE_ACK,
    PT_SECURE_HELLO,
    PT_TELEMETRY,
    connect,
    control_packet,
    make_context,
    otp_packet,
    parse_telemetry,
    recv_frame,
    release_packet,
    send_frame,
)
from cryptography.hazmat.primitives import serialization

PSK = 0x5A59504845525333  # "ZYPHERS3"
MASK64 = (1 << 64) - 1
# The plain path stores the master id with safe_strncpy, so the last byte
# must stay NUL: keep the name at 15 characters or shorter.
PLAIN_MASTER = "PC-Plain-Test"
DISCOVERY_SIZE = 92
CHALLENGE_OFFSET = 67

PT_DISCOVERY = 0x01
PT_CAPTURE = 0x02


def compute_response(challenge: int, secret: int = PSK) -> int:
    """Mirror of ZypherProtocol::compute_response (FNV-1a + Murmur3)."""
    value = 0xCBF29CE484222325
    value ^= challenge & MASK64
    value = (value * 0x100000001B3) & MASK64
    value ^= secret & MASK64
    value = (value * 0x100000001B3) & MASK64
    value ^= value >> 33
    value = (value * 0xFF51AFD7ED558CCD) & MASK64
    value ^= value >> 33
    value = (value * 0xC4CEB9FE1A85EC53) & MASK64
    value ^= value >> 33
    return value & MASK64


def wait_discovery(sock: socket.socket, seconds: float) -> int:
    """Return the challenge nonce from the next discovery broadcast."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            data, _addr = sock.recvfrom(1024)
        except socket.timeout:
            break
        if len(data) >= DISCOVERY_SIZE and data[0] == PT_DISCOVERY:
            return struct.unpack_from("<Q", data, CHALLENGE_OFFSET)[0]
    raise TimeoutError("no discovery broadcast received")


def plain_capture(sock: socket.socket, esp: tuple, nonce: int) -> int:
    response = compute_response(nonce)
    packet = struct.pack("<B16sQ", PT_CAPTURE,
                         PLAIN_MASTER.encode("ascii").ljust(16, b"\x00"),
                         response)
    sock.sendto(packet, esp)
    return response


def plain_control(sock: socket.socket, esp: tuple, token: int,
                  status: int, red: int, green: int, blue: int) -> None:
    packet = (bytes([PT_CONTROL])
              + PLAIN_MASTER.encode("ascii").ljust(16, b"\x00")
              + struct.pack("<Q", token)
              + bytes([status, red, green, blue]))
    sock.sendto(packet, esp)


def wait_plain_state(sock: socket.socket, seconds: float):
    """Return the last telemetry seen on the plain UDP channel."""
    last = None
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            data, _addr = sock.recvfrom(1024)
        except socket.timeout:
            break
        if len(data) == 16 and data[0] == PT_TELEMETRY:
            last = parse_telemetry(data)
    return last


def main() -> int:
    failures = 0

    def check(cond, text):
        nonlocal failures
        if cond:
            print(f"  [ok] {text}")
        else:
            print(f"  [FAIL] {text}")
            failures += 1

    esp_port = 1234
    esp_host = "192.168.1.15"
    esp = (esp_host, esp_port)

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.bind(("0.0.0.0", esp_port))

    print("--- plain UDP capture")
    nonce = wait_discovery(udp, 10.0)
    print(f"  challenge nonce: {nonce:#018x}")
    token = plain_capture(udp, esp, nonce)
    time.sleep(0.3)
    plain_control(udp, esp, token, 1, 0, 255, 0)  # green
    state = wait_plain_state(udp, 3.0)
    check(state is not None, "plain telemetry received")
    if state:
        print(f"  plain telemetry: {state}")
        check(state["rgb"] == (0, 255, 0), "plain CONTROL applied (green)")

    print("--- secure takeover while plain is active")
    out = Path(__file__).parent / "out" / "SN-ESP541-01"
    key = serialization.load_pem_private_key((out / "master.key.pem").read_bytes(),
                                             password=None)
    ctx = make_context(out / "ca.crt.pem")
    tls = connect(ctx, esp_host, 8443, timeout=8.0)
    try:
        tls.settimeout(3.0)
        ptype, hello = recv_frame(tls)
        check(ptype == PT_SECURE_HELLO, "SECURE_HELLO received")
        nonce_tls = struct.unpack_from("<Q", hello, 4)[0]
        send_frame(tls, 0x09, otp_packet(key, "SN-ESP541-01", nonce_tls, MASTER_ID))

        token_tls = None
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and token_tls is None:
            tls.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                ptype, payload = recv_frame(tls)
            except (socket.timeout, TimeoutError):
                break
            if ptype == PT_CAPTURE_ACK:
                token_tls = struct.unpack_from("<Q", payload, 1)[0]
        check(token_tls is not None, "secure session authenticated")

        # A plain CONTROL with the old plain token must not reach the module.
        plain_control(udp, esp, token, 1, 255, 0, 0)  # red
        time.sleep(0.2)

        # Keep the secure session alive (3 s idle watchdog) while the frame
        # loop checks that the secure telemetry keeps the old green color.
        still_green = False
        closed_early = False
        deadline = time.monotonic() + 4.5
        last_keepalive = 0.0
        while time.monotonic() < deadline:
            now = time.monotonic()
            if (now - last_keepalive) > 0.7:
                send_frame(tls, PT_CONTROL, control_packet(token_tls, 1, 0, 255, 0))
                last_keepalive = now
            tls.settimeout(0.3)
            try:
                ptype, payload = recv_frame(tls)
            except (socket.timeout, TimeoutError):
                continue
            except ConnectionError:
                closed_early = True
                break
            if ptype == PT_TELEMETRY:
                state = parse_telemetry(payload)
                print(f"  secure telemetry: {state}")
                still_green = state["rgb"] == (0, 255, 0)
                if not still_green:
                    break
        check(not closed_early, "secure session stayed up (keepalive)")
        check(still_green, "plain CONTROL during secure session had no effect")

        if token_tls is not None:
            send_frame(tls, 0x05, release_packet(token_tls))
            tls.settimeout(3.0)
            released = False
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not released:
                tls.settimeout(max(0.05, deadline - time.monotonic()))
                try:
                    ptype, _payload = recv_frame(tls)
                except (socket.timeout, TimeoutError):
                    continue
                except ConnectionError:
                    break
                if ptype == PT_RELEASE_ACK:
                    released = True
            check(released, "secure session released")
    finally:
        try:
            tls.close()
        except OSError:
            pass

    print("--- stale plain token after secure release")
    # The plain session was revoked at takeover. The stale token must be
    # rejected; the ESP logs "Rejected unauthorized control packet".
    plain_control(udp, esp, token, 1, 0, 0, 255)  # blue
    time.sleep(1.5)

    print("--- fresh plain capture must work again")
    nonce = wait_discovery(udp, 8.0)
    token = plain_capture(udp, esp, nonce)
    time.sleep(0.3)
    plain_control(udp, esp, token, 1, 255, 0, 0)  # red
    state = wait_plain_state(udp, 3.0)
    check(state is not None, "plain telemetry after re-capture")
    if state:
        print(f"  plain telemetry: {state}")
        check(state["rgb"] == (255, 0, 0), "fresh plain CAPTURE + CONTROL applied (red)")

    # Never leave a bright LED behind: switch it off and end the plain session.
    plain_control(udp, esp, token, 0, 0, 0, 0)
    time.sleep(0.3)
    udp.sendto(bytes([0x05]) + PLAIN_MASTER.encode("ascii").ljust(16, b"\x00")
               + struct.pack("<Q", token), esp)

    udp.close()
    if failures == 0:
        print("plain guard: OK")
        return 0
    print(f"plain guard: {failures} failure(s)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
