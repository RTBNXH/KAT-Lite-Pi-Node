#!/usr/bin/env python3
"""Developer release tool: Ed25519 keygen + manifest signing (stdlib).

Usage:
  sign_release.py keygen --out release-key.json     # keep seed OFFLINE/secret
  sign_release.py sign --key release-key.json --manifest manifest.json \
      --package kat-1.2.0-linux-aarch64.tar.gz      # fills hash+signature
Publish only the public key hex in operator config trusted_ed25519_pubkey_hex.
"""
import argparse, hashlib, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from kat_update import ReleaseManifest, ed25519_publickey, ed25519_sign, sha256_file

def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen"); k.add_argument("--out", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--key", required=True); s.add_argument("--manifest", required=True)
    s.add_argument("--package")
    a = ap.parse_args()
    if a.cmd == "keygen":
        seed = os.urandom(32)
        pub, _, _ = ed25519_publickey(seed)
        with open(a.out, "w") as f:
            json.dump({"seed_hex": seed.hex(), "public_key_hex": pub.hex()}, f, indent=2)
        os.chmod(a.out, 0o600)
        print(f"public_key_hex: {pub.hex()}")
        print("KEEP seed_hex SECRET/OFFLINE. Put public_key_hex in operator config.")
        return 0
    key = json.load(open(a.key)); manifest = json.load(open(a.manifest))
    if a.package:
        manifest["package_sha256"] = sha256_file(a.package)
    manifest["signature"] = ""
    m = ReleaseManifest(manifest)
    manifest["signature"] = ed25519_sign(bytes.fromhex(key["seed_hex"]),
                                         m.canonical()).hex()
    with open(a.manifest, "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    print(f"signed {manifest['version']} sha256={manifest['package_sha256']}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
