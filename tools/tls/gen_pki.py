"""One-shot PKI generation for the Zypher demo.

Creates (under tools/tls/out/<serial>/):
  ca.key.pem / ca.crt.pem          project CA (ECDSA P-256, 10 years)
  device.key.pem / device.crt.pem  per-device TLS server certificate (5 years)
  master.key.pem / master.pub.pem  Android master identity (OTP signing)
  master.pk8.der                   unencrypted PKCS#8 for dev import only
  fw.key.pem / fw.pub.pem          firmware signing key
  metadata.json                    serial, versions, SHA-256 pins

Also copies the CA into the Android raw resources and the dev master key into
res/raw for local testing. Every generated secret is gitignored.

Usage:
  python tools/tls/gen_pki.py [--serial SN-ESP541-01]
"""

from __future__ import annotations

import argparse
import json

import zy_lib


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--serial", default=zy_lib.DEFAULT_SERIAL)
    args = parser.parse_args()

    serial = args.serial
    dst = zy_lib.out_dir(serial)

    ca_key, ca_cert = zy_lib.make_ca()
    zy_lib.write_pem(dst / "ca.key.pem", zy_lib.key_to_pem(ca_key))
    zy_lib.write_pem(dst / "ca.crt.pem", zy_lib.cert_to_pem(ca_cert))

    device_key = zy_lib.new_ec_key()
    device_cert = zy_lib.make_device_cert(serial, device_key, ca_key, ca_cert)
    zy_lib.write_pem(dst / "device.key.pem", zy_lib.key_to_pem(device_key))
    zy_lib.write_pem(dst / "device.crt.pem", zy_lib.cert_to_pem(device_cert))

    master_key = zy_lib.new_ec_key()
    zy_lib.write_pem(dst / "master.key.pem", zy_lib.key_to_pem(master_key))
    zy_lib.write_pem(dst / "master.pub.pem", zy_lib.pubkey_to_pem(master_key.public_key()))
    (dst / "master.pk8.der").write_bytes(zy_lib.key_to_pkcs8_der(master_key))

    fw_key = zy_lib.new_ec_key()
    zy_lib.write_pem(dst / "fw.key.pem", zy_lib.key_to_pem(fw_key))
    zy_lib.write_pem(dst / "fw.pub.pem", zy_lib.pubkey_to_pem(fw_key.public_key()))

    ca_digest = zy_lib.sha256_fingerprint(zy_lib.cert_to_der(ca_cert))
    device_digest = zy_lib.sha256_fingerprint(zy_lib.cert_to_der(device_cert))

    metadata = {
        "serial": serial,
        "ca_sha256": ca_digest.hex(),
        "ca_fingerprint": zy_lib.format_fingerprint(ca_digest),
        "device_sha256": device_digest.hex(),
        "device_fingerprint": zy_lib.format_fingerprint(device_digest),
        "device_cert_fp_8": device_digest[:8].hex(),
        "master_pub_sha256": zy_lib.sha256_fingerprint(
            zy_lib.pubkey_to_pem(master_key.public_key())
        ).hex(),
    }
    (dst / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    # ---- Android dev resources (gitignored) ----
    android_raw = zy_lib.REPO_ROOT / "Android_Ctrl" / "app" / "src" / "main" / "res" / "raw"
    android_raw.mkdir(parents=True, exist_ok=True)
    (android_raw / "zypher_ca.pem").write_bytes(zy_lib.cert_to_pem(ca_cert))
    (android_raw / "zypher_master_dev.p8").write_bytes((dst / "master.pk8.der").read_bytes())
    # Public firmware key: pinned by the app to verify OTA images before upload.
    (android_raw / "zypher_fw_pub.pem").write_bytes((dst / "fw.pub.pem").read_bytes())

    print(f"PKI generated for {serial} in {dst}")
    print(f"  CA SHA-256:     {zy_lib.format_fingerprint(ca_digest)}")
    print(f"  Device SHA-256: {zy_lib.format_fingerprint(device_digest)}")
    print("  Android res/raw: zypher_ca.pem, zypher_master_dev.p8 (dev only)")
    print("Next: python tools/tls/gen_esp_assets.py --serial " + serial)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
