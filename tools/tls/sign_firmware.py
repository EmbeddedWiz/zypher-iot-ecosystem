"""Sign an ESP32 image for the OTA channel.

The result is a sidecar `<firmware>.ota.json`:
  { version, size, sha256, signature }

The signed bytes are exactly
  "ZYPHER-FW-v1" || size (LE32) || version (LE32) || sha256(image)
The signature is DER ECDSA P-256 with SHA-256, 70-72 bytes. It matches
`ZypherProtocol::make_firmware_sign_message` on the device.

Usage:
  python tools/tls/sign_firmware.py --bin FreeRTOS/build_tls_ble/wifi_station.bin \
      --version 1.3.001 [--serial SN-ESP541-01] [--out path.ota.json]

Each CMake configure increments the build part from FreeRTOS/build_number.txt.
The build part starts again at 1 when the minor in FreeRTOS/version.txt changes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import zy_lib


def parse_version(text: str) -> int:
    parts = [int(part) for part in text.split(".")]
    if len(parts) > 3:
        raise argparse.ArgumentTypeError("version must be major[.minor[.patch]]")
    while len(parts) < 3:
        parts.append(0)
    major, minor, patch = parts
    if not all(0 <= value <= 0xFF for value in parts):
        raise argparse.ArgumentTypeError("version parts must fit in 8 bits")
    return (major << 16) | (minor << 8) | patch


def format_version(version: int) -> str:
    return "%d.%d.%03d" % ((version >> 16) & 0xFF, (version >> 8) & 0xFF, version & 0xFF)


def sign_image(
    bin_path: Path,
    version: int,
    serial: str = zy_lib.DEFAULT_SERIAL,
    key_path: Path | None = None,
    out_path: Path | None = None,
) -> dict:
    """Sign one image and write the sidecar; returns its metadata."""
    key_path = key_path or (zy_lib.out_dir(serial) / "fw.key.pem")
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise SystemExit("firmware key must be an EC P-256 private key")

    image = bin_path.read_bytes()
    digest = hashlib.sha256(image).digest()
    message = zy_lib.FW_DOMAIN + struct.pack("<II", len(image), version) + digest
    signature = key.sign(message, ec.ECDSA(hashes.SHA256()))

    sidecar = {
        "version": version,
        "version_string": format_version(version),
        "size": len(image),
        "sha256": digest.hex(),
        "signature": base64.b64encode(signature).decode("ascii"),
        "image": bin_path.name,
    }

    target = out_path or bin_path.with_suffix(bin_path.suffix + ".ota.json")
    target.write_text(json.dumps(sidecar, indent=2), encoding="utf-8")
    return sidecar


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--version", required=True, type=parse_version)
    parser.add_argument("--serial", default=zy_lib.DEFAULT_SERIAL)
    parser.add_argument("--key", type=Path, help="defaults to out/<serial>/fw.key.pem")
    parser.add_argument("--out", type=Path, help="defaults to <bin>.ota.json")
    args = parser.parse_args()

    sidecar = sign_image(args.bin, args.version, args.serial, args.key, args.out)
    out_path = args.out or args.bin.with_suffix(args.bin.suffix + ".ota.json")
    print(f"signed {args.bin} ({sidecar['size']} bytes, version {sidecar['version_string']})")
    print(f"sidecar: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
