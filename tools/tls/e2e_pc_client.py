"""PC stand-in for the Android master: full TLS E2E against the ESP32.

Runs the same wire exchange as the app:
  1. TLS 1.3 handshake, verify the device certificate with the project CA.
  2. Read SECURE_HELLO (session nonce issued by the device).
  3. Sign "ZYPHER-OTP-v1" || serial || nonce LE64 || master_id with the
     master key and send OTP_CAPTURE.
  4. Expect CAPTURE_ACK + TELEMETRY.
  5. Send CONTROL frames and check the echoed actuator state.
  6. RELEASE, expect RELEASE_ACK and a closed socket.
  7. Repeat the cycle to prove the lease is released between connections.
  8. Negative run: OTP signed by a foreign key must be rejected (socket
     closed), and a valid run after it must still work.

Only stdlib + cryptography are used. All keys come from tools/tls/out.
"""

from __future__ import annotations

import argparse
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

# --- Protocol constants (mirror of common/include/protocol.hpp) ------------
PT_DISCOVERY = 0x01
PT_CAPTURE = 0x02
PT_CONTROL = 0x03
PT_TELEMETRY = 0x04
PT_RELEASE = 0x05
PT_CAPTURE_ACK = 0x06
PT_RELEASE_ACK = 0x07
PT_SECURE_HELLO = 0x08
PT_OTP_CAPTURE = 0x09

OTP_DOMAIN = b"ZYPHER-OTP-v1"
SERIAL_FIELD = 16
MASTER_FIELD = 16
CONTROL_SIZE = 29
RELEASE_SIZE = 25
OTP_PACKET_SIZE = 90

MASTER_ID = "PC-E2E-Master-01"

FRAME_HDR = struct.Struct("<HBB")


def fixed_str(text: str, length: int) -> bytes:
    raw = text.encode("ascii")
    if len(raw) > length:
        raise ValueError(f"{text!r} does not fit into {length} bytes")
    return raw + b"\x00" * (length - len(raw))


def send_frame(sock: ssl.SSLSocket, ptype: int, payload: bytes) -> None:
    sock.sendall(FRAME_HDR.pack(len(payload), ptype, 0) + payload)


def recv_exact(sock: ssl.SSLSocket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("peer closed the TLS session")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock: ssl.SSLSocket):
    header = recv_exact(sock, FRAME_HDR.size)
    length, ptype, flags = FRAME_HDR.unpack(header)
    if length == 0 or length > 4096:
        raise ValueError(f"bad frame length {length}")
    payload = recv_exact(sock, length)
    if payload[0] != ptype:
        raise ValueError(f"type mismatch header={ptype:#02x} payload={payload[0]:#02x}")
    return ptype, payload


def parse_telemetry(payload: bytes):
    (ptype, uptime, temp, button, core0, core1,
     led, red, green, blue) = struct.unpack("<BIfBBBBBBB", payload)
    return {
        "uptime": uptime,
        "temp": round(temp, 2),
        "button": button,
        "cores": (core0, core1),
        "led": led,
        "rgb": (red, green, blue),
    }


def otp_signature(key: ec.EllipticCurvePrivateKey, serial: str,
                  nonce: int, master_id: str) -> bytes:
    message = (OTP_DOMAIN
               + fixed_str(serial, SERIAL_FIELD)
               + struct.pack("<Q", nonce & 0xFFFFFFFFFFFFFFFF)
               + fixed_str(master_id, MASTER_FIELD))
    return key.sign(message, ec.ECDSA(hashes.SHA256()))


def otp_packet(key: ec.EllipticCurvePrivateKey, serial: str,
               nonce: int, master_id: str) -> bytes:
    der = otp_signature(key, serial, nonce, master_id)
    packet = (bytes([PT_OTP_CAPTURE]) + fixed_str(master_id, MASTER_FIELD)
              + bytes([len(der)]) + der)
    return packet + b"\x00" * (OTP_PACKET_SIZE - len(packet))


def control_packet(token: int, status: int, red: int, green: int, blue: int) -> bytes:
    return (bytes([PT_CONTROL]) + fixed_str(MASTER_ID, MASTER_FIELD)
            + struct.pack("<Q", token) + bytes([status, red, green, blue]))


def release_packet(token: int) -> bytes:
    return (bytes([PT_RELEASE]) + fixed_str(MASTER_ID, MASTER_FIELD)
            + struct.pack("<Q", token))


def make_context(ca_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False  # the app identifies the device by cert + serial
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_path))
    return ctx


def connect(ctx: ssl.SSLContext, host: str, port: int, timeout: float):
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    tls = ctx.wrap_socket(raw, server_hostname="zypher.local")
    return tls


def certificate_serial(tls: ssl.SSLSocket) -> str:
    der = tls.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    for attr in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME):
        return attr.value
    return ""


def drain_frames(tls: ssl.SSLSocket, seconds: float, wanted=None):
    """Read frames until deadline; return those that arrived."""
    got = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        tls.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            ptype, payload = recv_frame(tls)
        except (socket.timeout, TimeoutError):
            break
        got.append((ptype, payload))
        if wanted and ptype in wanted:
            break
    return got


def expect_closed(tls: ssl.SSLSocket, seconds: float) -> bool:
    tls.settimeout(seconds)
    try:
        data = tls.recv(1)
    except (socket.timeout, TimeoutError):
        return False
    return data == b""


def run_session(ctx, host, port, key, serial, label, control_colors,
                idle_between_controls=0.8) -> int:
    """One full authenticated session. Returns the number of failed checks."""
    failures = 0

    def check(cond, text):
        nonlocal failures
        if cond:
            print(f"  [ok] {text}")
        else:
            print(f"  [FAIL] {text}")
            failures += 1

    print(f"--- {label}: connecting to {host}:{port}")
    try:
        tls = connect(ctx, host, port, timeout=8.0)
    except Exception as exc:  # noqa: BLE001 - report and fail the scenario
        print(f"  [FAIL] TLS connect: {exc}")
        return failures + 1

    try:
        check(tls.version() in ("TLSv1.3", "TLSv1.2"), f"TLS version {tls.version()}")
        check(tls.version() == "TLSv1.3", f"expected TLSv1.3, got {tls.version()}")
        check(tls.cipher() is not None, f"cipher {tls.cipher()[0] if tls.cipher() else '?'}")
        cn = certificate_serial(tls)
        check(cn == serial, f"device certificate CN '{cn}'")

        tls.settimeout(3.0)
        ptype, hello = recv_frame(tls)
        check(ptype == PT_SECURE_HELLO, f"SECURE_HELLO received (type {ptype:#02x})")
        check(len(hello) == 20, f"SECURE_HELLO length {len(hello)}")
        nonce = struct.unpack_from("<Q", hello, 4)[0]
        print(f"  session nonce: {nonce:#018x}")

        packet = otp_packet(key, serial, nonce, MASTER_ID)
        send_frame(tls, PT_OTP_CAPTURE, packet)

        frames = []
        deadline = time.monotonic() + 5.0
        token = None
        telemetry = None
        while time.monotonic() < deadline and (token is None or telemetry is None):
            tls.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                ptype, payload = recv_frame(tls)
            except (socket.timeout, TimeoutError):
                break
            frames.append(ptype)
            if ptype == PT_CAPTURE_ACK:
                token = struct.unpack_from("<Q", payload, 1)[0]
            elif ptype == PT_TELEMETRY:
                telemetry = parse_telemetry(payload)

        check(token is not None, "CAPTURE_ACK with session token")
        check(telemetry is not None, "initial TELEMETRY after capture")
        if token is None:
            return failures + 1
        print(f"  session token: {token:#018x}")
        if telemetry:
            print(f"  initial telemetry: {telemetry}")

        # Repeat OTP inside the same session: must be ignored, not fatal.
        send_frame(tls, PT_OTP_CAPTURE, otp_packet(key, serial, nonce, MASTER_ID))

        last_telemetry = telemetry
        for (status, red, green, blue) in control_colors:
            send_frame(tls, PT_CONTROL, control_packet(token, status, red, green, blue))
            frames_now = drain_frames(tls, 1.2)
            for ptype, payload in frames_now:
                if ptype == PT_TELEMETRY:
                    last_telemetry = parse_telemetry(payload)
            time.sleep(idle_between_controls)

        # Telemetry ticks every 2 s, so the echo of the last CONTROL may
        # arrive after the loop. Keep the session alive and wait for it.
        last_status, *last_color = control_colors[-1]
        last_color = tuple(last_color)
        deadline = time.monotonic() + 3.5
        while time.monotonic() < deadline:
            if last_telemetry and last_telemetry["rgb"] == last_color:
                break
            send_frame(tls, PT_CONTROL,
                       control_packet(token, last_status, *last_color))
            for ptype, payload in drain_frames(tls, 0.7):
                if ptype == PT_TELEMETRY:
                    last_telemetry = parse_telemetry(payload)

        check(last_telemetry is not None, "TELEMETRY kept flowing")
        if last_telemetry:
            print(f"  last telemetry: {last_telemetry}")
            check(last_telemetry["rgb"] == last_color,
                  f"device echoed last CONTROL color {last_color} "
                  f"(got {last_telemetry['rgb']})")

        send_frame(tls, PT_RELEASE, release_packet(token))
        tls.settimeout(3.0)
        released = False
        closed = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not closed:
            tls.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                ptype, payload = recv_frame(tls)
            except (socket.timeout, TimeoutError):
                continue
            except ConnectionError:
                closed = True
                break
            if ptype == PT_RELEASE_ACK:
                released = True
            elif ptype == PT_TELEMETRY:
                pass
        check(released, "RELEASE_ACK received")
        if not closed:
            closed = expect_closed(tls, 2.0)
        check(closed, "device closed the session after RELEASE")
    finally:
        try:
            tls.close()
        except OSError:
            pass

    return failures


def run_bad_otp(ctx, host, port, serial) -> int:
    """OTP signed with a foreign key must be rejected and close the socket."""
    failures = 0

    def check(cond, text):
        nonlocal failures
        if cond:
            print(f"  [ok] {text}")
        else:
            print(f"  [FAIL] {text}")
            failures += 1

    print(f"--- negative: OTP with a foreign key")
    foreign = ec.generate_private_key(ec.SECP256R1())
    try:
        tls = connect(ctx, host, port, timeout=8.0)
    except Exception as exc:  # noqa: BLE001
        print(f"  [FAIL] TLS connect: {exc}")
        return failures + 1

    try:
        tls.settimeout(3.0)
        ptype, hello = recv_frame(tls)
        check(ptype == PT_SECURE_HELLO, "SECURE_HELLO received")
        nonce = struct.unpack_from("<Q", hello, 4)[0]
        send_frame(tls, PT_OTP_CAPTURE,
                   otp_packet(foreign, serial, nonce, MASTER_ID))
        closed = expect_closed(tls, 4.0)
        check(closed, "device rejected the foreign OTP and closed the socket")
    finally:
        try:
            tls.close()
        except OSError:
            pass

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Zypher TLS E2E from a PC")
    parser.add_argument("--host", default="192.168.1.15")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--serial", default="SN-ESP541-01")
    parser.add_argument("--cycles", type=int, default=3)
    parser.add_argument("--out-dir", default=str(Path(__file__).parent / "out" /
                                                "SN-ESP541-01"))
    args = parser.parse_args()

    out = Path(args.out_dir)
    ca_path = out / "ca.crt.pem"
    key_path = out / "master.key.pem"
    for required in (ca_path, key_path):
        if not required.exists():
            print(f"missing provisioning file: {required}")
            return 2

    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        print("master.key.pem is not an EC key")
        return 2

    ctx = make_context(ca_path)

    total = 0
    colors = [
        (1, 0, 255, 0),    # green
        (1, 255, 0, 0),    # red
        (0, 0, 0, 0),      # off
    ]
    for cycle in range(1, args.cycles + 1):
        total += run_session(ctx, args.host, args.port, key, args.serial,
                             f"cycle {cycle}/{args.cycles}", colors)

    total += run_bad_otp(ctx, args.host, args.port, args.serial)

    # The device must still accept a valid owner after the rejected attempt.
    # End with "off" so the test never leaves a bright LED behind.
    total += run_session(ctx, args.host, args.port, key, args.serial,
                         "recovery after bad OTP", [(1, 0, 0, 255), (0, 0, 0, 0)])

    if total == 0:
        print("E2E: OK")
        return 0
    print(f"E2E: {total} failure(s)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
