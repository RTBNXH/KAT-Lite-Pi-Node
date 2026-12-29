#!/usr/bin/env python3
"""KAT-2026-071 schema-2 manifest tests (offline). Run: python3 -m unittest."""
import hashlib, json, os, sys, tempfile, time, unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import kat_update as ku

SEED = bytes(range(32)); PUB, _, _ = ku.ed25519_publickey(SEED)
NOW = int(time.time())

def manifest2(**over):
    m = {"schema": 2, "surface": "pi-node", "version": "1.1.0",
         "channel": "stable", "network": "kat-testnet",
         "platforms": ["linux-aarch64"], "commit": "a" * 40,
         "release_date": "2026-12-29", "issued_at": NOW - 60,
         "expires_at": NOW + 86400,
         "package_url": "https://example.invalid/kat-1.1.0.tar.gz",
         "package_sha256": "b" * 64, "signature": "", "min_version": "1.0.0",
         "classification": "consensus", "migrations": [],
         "release_notes": "fixes", "operator_action_required": True,
         "rollback": {"version": "1.0.0", "notes": "previous version dir kept"}}
    m.update(over)
    m["signature"] = ku.ed25519_sign(SEED, ku.ReleaseManifest(m).canonical()).hex()
    return m

class TestSchema2(unittest.TestCase):
    def cfg(self, d, **over):
        c = dict(ku.DEFAULT_CONFIG, current_version="1.0.0",
                 platform="linux-aarch64", trusted_ed25519_pubkey_hex=PUB.hex(),
                 state_file=str(Path(d) / "s.json"),
                 notification_file=str(Path(d) / "n.json"))
        c.update(over); return c
    def check(self, m, **cfg_over):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "manifest.json"; f.write_text(json.dumps(m))
            cfg = self.cfg(d, manifest_url=f.as_uri(), **cfg_over)
            return ku.ReleaseChecker(cfg).check()
    def test_valid_schema2_notice_only(self):
        man, summary = self.check(manifest2())
        self.assertIsNotNone(man)
        self.assertEqual(summary["commit"], "a" * 40)
        self.assertEqual(summary["rollback_version"], "1.0.0")
        self.assertTrue(summary["consensus_critical"])
        self.assertFalse(summary["auto_install"])
        self.assertTrue(summary["requires_explicit_approval"])
    def test_tamper_rejected(self):
        m = manifest2(); m["release_notes"] = "evil"
        with self.assertRaises(ku.UpdateError): self.check(m)
    def test_expired_rejected(self):
        man, why = self.check(manifest2(issued_at=NOW - 100, expires_at=NOW - 1))
        self.assertIsNone(man); self.assertIn("expired", why)
    def test_wrong_surface_rejected(self):
        man, why = self.check(manifest2(surface="tv"))
        self.assertIsNone(man); self.assertIn("surface", why)
    def test_bad_commit_rejected(self):
        with self.assertRaises(ku.UpdateError): manifest2(commit="xyz")
    def test_rollback_required(self):
        m = manifest2(); del m["rollback"]
        with self.assertRaises(ku.UpdateError): ku.ReleaseManifest(m)
    def test_schema3_refused(self):
        with self.assertRaises(ku.UpdateError): manifest2(schema=3)
    def test_legacy_schema1_still_accepted(self):
        m = manifest2()
        for k in ("schema", "surface", "commit", "issued_at", "expires_at", "rollback"):
            del m[k]
        m["signature"] = ku.ed25519_sign(SEED, ku.ReleaseManifest(m).canonical()).hex()
        man, summary = self.check(m)
        self.assertIsNotNone(man); self.assertEqual(summary["schema"], 1)
    def test_no_key_fail_closed(self):
        with self.assertRaises(ku.UpdateError):
            self.check(manifest2(), trusted_ed25519_pubkey_hex="")

if __name__ == "__main__":
    unittest.main(verbosity=2)
