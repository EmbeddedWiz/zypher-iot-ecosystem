"""Small HTTP server that gives signed firmware to the Android app.

The server just runs. It finds all signed images (the live TLS + BLE build
plus every *.bin with a *.ota.json in the output folder), signs the live
build again when needed, and lets the Android app choose.

  GET /list                   -> JSON catalog of all images
  GET /manifest?image=<id>    -> sidecar for one image
  GET /image?image=<id>       -> the .bin for one image
  GET /info                   -> short JSON for the newest image
  GET /manifest, GET /image   -> newest image (old app compatibility)

Plain HTTP is fine here. The image has an ECDSA P-256 signature in the
sidecar. The signed bytes are
  "ZYPHER-FW-v1" || size (LE32) || version (LE32) || sha256(image)
The app checks the signature before upload (pinned public key), and the
device checks it again in OTA_BEGIN. A wrong or swapped image fails on
both sides.

Keys:
  - public key: pinned in the app (`res/raw/zypher_fw_pub.pem`) and in the
    firmware. It tells which images are real.
  - private key: `out/<serial>/fw.key.pem`. Keep it safe. Only this key can
    make a sidecar that the app accepts.

Usage:
  python tools/tls/serve_firmware.py [--sign-build]
                                     [--dir tools/tls/out/SN-ESP541-01/ota]
                                     [--port 8080] [--host 0.0.0.0]

Optional:
  --bin path/to/image.bin   serve only this image
  --pick                    choose one image in the console and serve only it
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import sign_firmware
import zy_lib

BUILD_DIR = zy_lib.REPO_ROOT / "FreeRTOS" / "build_tls_ble"
BUILD_IMAGE = BUILD_DIR / "wifi_station.bin"
BUILD_COUNTER = zy_lib.REPO_ROOT / "FreeRTOS" / "build_number.txt"

CATALOG_LOCK = threading.Lock()


def sidecar_path(image: Path) -> Path:
    return image.with_suffix(image.suffix + ".ota.json")


def read_sidecar(sidecar: Path) -> dict:
    return json.loads(sidecar.read_text(encoding="utf-8"))


def build_version() -> int | None:
    """Version from build_number.txt (same format as bump_version.cmake)."""
    try:
        parts = BUILD_COUNTER.read_text(encoding="utf-8").split()
        if len(parts) != 3:
            return None
        major, minor, build = (int(part) for part in parts)
    except (OSError, ValueError):
        return None
    if not (0 <= major <= 0xFF and 0 <= minor <= 0xFF and 0 <= build <= 0xFF):
        return None
    return (major << 16) | (minor << 8) | build


BUILD_STAMP = b"ZYPHTV01"


def embedded_version(image: Path) -> int | None:
    """Version stamped inside the image by DeviceIdentity::kBuildStamp.

    The counter file can run ahead of the linked binary (for example after
    `idf.py flash`), and signing with the counter would claim a version the
    binary does not have. The stamp is written by the compiler, so it is the
    truth.
    """
    try:
        data = image.read_bytes()
    except OSError:
        return None
    at = data.rfind(BUILD_STAMP)
    if at < 0 or at + len(BUILD_STAMP) + 4 > len(data):
        return None
    return int.from_bytes(data[at + len(BUILD_STAMP):at + len(BUILD_STAMP) + 4], "little")


def ensure_build_signed() -> tuple[Path, Path] | None:
    """Sign the current build if the sidecar is missing or older than the image."""
    if not BUILD_IMAGE.exists():
        return None
    sidecar = sidecar_path(BUILD_IMAGE)
    fresh = sidecar.exists() and sidecar.stat().st_mtime >= BUILD_IMAGE.stat().st_mtime
    if fresh:
        return BUILD_IMAGE, sidecar
    counter_version = build_version()
    version = embedded_version(BUILD_IMAGE)
    if version is None:
        version = counter_version
        if version is not None:
            sys.stderr.write("warning: no build stamp in the image, using the counter\n")
    elif counter_version is not None and counter_version != version:
        sys.stderr.write(
            "warning: counter says %s but the binary carries %s; signing the binary\n"
            % (sign_firmware.format_version(counter_version),
               sign_firmware.format_version(version))
        )
    if version is None:
        sys.stderr.write(
            "warning: no usable version in build_number.txt, "
            "build image stays unsigned\n"
        )
        return (BUILD_IMAGE, sidecar) if sidecar.exists() else None
    metadata = sign_firmware.sign_image(BUILD_IMAGE, version)
    print(f"auto-signed {BUILD_IMAGE.name} as {metadata['version_string']}")
    return BUILD_IMAGE, sidecar


def collect_pairs(folder: Path, include_build: bool) -> list[tuple[Path, Path]]:
    """Signed pairs from the output folder and, if asked, from the live build."""
    pairs: dict[Path, tuple[Path, Path]] = {}
    if include_build:
        build = ensure_build_signed()
        if build is not None:
            pairs[build[1].resolve()] = build
    if folder.is_dir():
        for image in folder.glob("*.bin"):
            sidecar = sidecar_path(image)
            if sidecar.exists():
                pairs.setdefault(sidecar.resolve(), (image, sidecar))
    return sorted(pairs.values(), key=lambda pair: pair[0].stat().st_mtime, reverse=True)


def make_entry(image: Path, sidecar: Path) -> dict | None:
    """Catalog entry for one signed image. None when the sidecar is broken."""
    try:
        meta = read_sidecar(sidecar)
    except (OSError, ValueError):
        return None
    is_build = image.resolve() == BUILD_IMAGE.resolve()
    return {
        "id": "build" if is_build else image.name,
        "name": image.name,
        "version": meta.get("version", 0),
        "version_string": meta.get("version_string", "?"),
        "size": meta.get("size", 0),
        "sha256": meta.get("sha256", ""),
        "date": datetime.fromtimestamp(image.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
        "source": "build" if is_build else "folder",
        "image_path": str(image),
        "sidecar_path": str(sidecar),
    }


def pick_pair(folder: Path, include_build: bool) -> tuple[Path, Path]:
    """Show a numbered list of signed images. Enter picks the newest."""
    pairs = collect_pairs(folder, include_build)
    if not pairs:
        raise SystemExit(f"no signed *.bin + *.ota.json found in {folder}")
    if len(pairs) == 1:
        return pairs[0]

    print("Available signed firmware images:")
    for index, (image, sidecar) in enumerate(pairs, start=1):
        meta = read_sidecar(sidecar)
        stamp = datetime.fromtimestamp(image.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        print(
            "  %d) v%s  %s B  %s  %s"
            % (index, meta.get("version_string", "?"), meta.get("size", 0), stamp, image.name)
        )
    while True:
        try:
            text = input("Choose image [1-%d] (Enter = 1): " % len(pairs)).strip()
        except EOFError:
            text = ""
        if not text:
            return pairs[0]
        if text.isdigit() and 1 <= int(text) <= len(pairs):
            return pairs[int(text) - 1]
        print("  enter a number from the list")


def build_catalog(folder: Path, include_build: bool,
                  only_pair: tuple[Path, Path] | None) -> list[dict]:
    """Fresh list of signed images. The live build is signed when stale."""
    if only_pair is not None:
        entry = make_entry(*only_pair)
        return [entry] if entry is not None else []
    with CATALOG_LOCK:
        pairs = collect_pairs(folder, include_build)
    entries = [make_entry(image, sidecar) for image, sidecar in pairs]
    return [entry for entry in entries if entry is not None]


def local_addresses() -> list[str]:
    addresses: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addresses.add(info[4][0])
    except OSError:
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))  # no packets are sent for UDP connect
        addresses.add(probe.getsockname()[0])
        probe.close()
    except OSError:
        pass
    return sorted(address for address in addresses if not address.startswith("127."))


class FirmwareHandler(BaseHTTPRequestHandler):
    # Filled in by main().
    folder: Path = zy_lib.out_dir(zy_lib.DEFAULT_SERIAL) / "ota"
    include_build = True
    only_pair: tuple[Path, Path] | None = None

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("  [%s] %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _catalog(self) -> list[dict]:
        return build_catalog(self.folder, self.include_build, self.only_pair)

    def _chosen(self, entries: list[dict], want: str | None) -> dict | None:
        if want:
            for entry in entries:
                if entry["id"] == want:
                    return entry
            return None
        return entries[0] if entries else None

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        want = query.get("image", [None])[0]
        entries = self._catalog()

        if parsed.path == "/list":
            public = [
                {key: entry[key] for key in
                 ("id", "name", "version", "version_string", "size", "sha256", "date", "source")}
                for entry in entries
            ]
            body = json.dumps({"images": public}, indent=2).encode("utf-8")
            self._send(200, body, "application/json")
            return

        entry = self._chosen(entries, want)
        if entry is None:
            self._send(404, b"no such image\n", "text/plain")
            return

        if parsed.path in ("/manifest", "/info"):
            sidecar = Path(entry["sidecar_path"])
            if parsed.path == "/info":
                info = {
                    "id": entry["id"],
                    "image": entry["name"],
                    "version": entry["version"],
                    "version_string": entry["version_string"],
                    "size": entry["size"],
                    "sha256": entry["sha256"],
                }
                body = json.dumps(info, indent=2).encode("utf-8")
            else:
                body = sidecar.read_bytes()
            self._send(200, body, "application/json")
            return

        if parsed.path == "/image":
            self._send(200, Path(entry["image_path"]).read_bytes(), "application/octet-stream")
            return

        self._send(404, b"use /list, /info, /manifest or /image\n", "text/plain")


class FirmwareServer(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets a second server bind the same port and
    # steal connections, so do not reuse the address there.
    allow_reuse_address = os.name != "nt"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--dir",
        type=Path,
        default=zy_lib.out_dir(zy_lib.DEFAULT_SERIAL) / "ota",
        help="folder with signed .bin + .ota.json",
    )
    parser.add_argument("--bin", type=Path, help="serve only this image")
    parser.add_argument("--pick", action="store_true", help="choose one image in the console")
    parser.add_argument(
        "--sign-build",
        action="store_true",
        help="sign FreeRTOS/build_tls_ble/wifi_station.bin first if stale or unsigned",
    )
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--host", default="0.0.0.0")
    args = parser.parse_args()

    if args.sign_build:
        ensure_build_signed()

    only_pair: tuple[Path, Path] | None = None
    if args.pick:
        only_pair = pick_pair(args.dir, include_build=args.sign_build)
    elif args.bin is not None:
        if args.sign_build:
            ensure_build_signed()
        sidecar = sidecar_path(args.bin)
        if not sidecar.exists():
            raise SystemExit(f"sidecar not found for {args.bin}; sign the image first")
        only_pair = (args.bin, sidecar)

    FirmwareHandler.folder = args.dir
    FirmwareHandler.include_build = not (args.pick or args.bin)
    FirmwareHandler.only_pair = only_pair

    try:
        server = FirmwareServer((args.host, args.port), FirmwareHandler)
    except OSError as exc:
        print(f"cannot listen on port {args.port}: {exc}")
        print("is another otp_server already running? close it and try again.")
        return 1

    entries = build_catalog(args.dir, FirmwareHandler.include_build, only_pair)
    print(f"Zypher firmware server on port {args.port}")
    print(f"  serving {len(entries)} signed image(s):")
    for entry in entries:
        print(
            "    v%s  %s B  %s  %s  [%s]"
            % (
                entry["version_string"],
                entry["size"],
                entry["date"],
                entry["name"],
                entry["source"],
            )
        )
    print("  app: enter the PC address, press REFRESH FIRMWARE LIST, then pick an image.")
    print("  endpoints: /list  /info  /manifest?image=<id>  /image?image=<id>")
    print("  trust:   public key pinned in the app and the ESP firmware")
    print("           app/src/main/res/raw/zypher_fw_pub.pem")
    print("           private signing key: tools/tls/out/%s/fw.key.pem (keep private)"
          % zy_lib.DEFAULT_SERIAL)
    for address in local_addresses():
        print(f"  PC address: {address}")
    print("Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
