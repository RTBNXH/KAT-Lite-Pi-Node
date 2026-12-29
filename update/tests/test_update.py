#!/usr/bin/env python3
import io, json, os, sys, tarfile, tempfile, unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import kat_update as ku
from wallet_hook import pending_update

SEED = bytes(range(32))
PUB, _, _ = ku.ed25519_publickey(SEED)

def make_package(dirpath, version="1.1.0", katd_body="#!/bin/sh\necho katd 1.1.0\n"):
    pkg = Path(dirpath) / f"kat-{version}.tar.gz"
    with tarfile.open(pkg, "w:gz") as tf:
        for name, body in [("katd", katd_body), ("kat-cli", "#!/bin/sh\necho cli\n")]:
            data = body.encode(); info = tarfile.TarInfo(name)
            info.size = len(data); info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))
    return pkg

def make_manifest(pkg, **over):
    m = {"version": "1.1.0", "channel": "stable", "network": "kat-testnet",
         "platforms": ["linux-aarch64", "linux-x86_64"], "release_date": "2026-12-29",
         "package_url": Path(pkg).as_uri(), "package_sha256": ku.sha256_file(pkg),
         "signature": "", "min_version": "1.0.0", "classification": "bugfix",
         "migrations": [], "release_notes": "fixes", "operator_action_required": False}
    m.update(over)
    m["signature"] = ku.ed25519_sign(SEED, ku.ReleaseManifest(m).canonical()).hex()
    return ku.ReleaseManifest(m)

class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); d = Path(self.tmp.name)
        self.d = d
        (d / "katd").write_text("#!/bin/sh\necho katd 1.0.0\n"); os.chmod(d / "katd", 0o755)
        (d / ".kat").mkdir(); (d / ".kat" / "wallet.dat").write_text("keys")
        self.cfg = dict(ku.DEFAULT_CONFIG, current_version="1.0.0",
                        platform="linux-aarch64", katd_binary=str(d / "katd"),
                        datadir=str(d / ".kat"), install_root=str(d / "versions"),
                        staging_dir=str(d / "staging"),
                        state_file=str(d / "state.json"),
                        notification_file=str(d / "note.json"),
                        trusted_ed25519_pubkey_hex=PUB.hex(),
                        service_stop_cmd="true", service_start_cmd="true",
                        health_check="none", min_free_disk_mb=1)
        self.pkg = make_package(d)
    def tearDown(self): self.tmp.cleanup()

class TestVerify(Base):
    def test_ed25519_roundtrip_and_tamper(self):
        m = make_manifest(self.pkg)
        self.assertEqual(ku.SignatureVerifier(self.cfg).verify_manifest(m), "ed25519")
        bad = dict(m.data, release_notes="evil")
        with self.assertRaises(ku.UpdateError):
            ku.SignatureVerifier(self.cfg).verify_manifest(ku.ReleaseManifest(bad))
    def test_invalid_signature_rejected(self):
        m = make_manifest(self.pkg)
        m.data["signature"] = "00" * 64
        with self.assertRaises(ku.UpdateError):
            ku.SignatureVerifier(self.cfg).verify_manifest(m)
    def test_unsigned_refused_without_key(self):
        cfg = dict(self.cfg, trusted_ed25519_pubkey_hex="")
        with self.assertRaises(ku.UpdateError):
            ku.SignatureVerifier(cfg).verify_manifest(make_manifest(self.pkg))
    def test_modified_package_rejected(self):
        m = make_manifest(self.pkg)
        with open(self.pkg, "ab") as f: f.write(b"tamper")
        with self.assertRaises(ku.UpdateError):
            ku.SignatureVerifier.verify_package(self.pkg, m)
    def test_malicious_endpoint_http_rejected(self):
        cfg = dict(self.cfg, manifest_url="http://evil.example/manifest.json")
        with self.assertRaises(ku.UpdateError):
            ku.ReleaseChecker(cfg).fetch_manifest()
    def test_network_outage_check_fails_soft(self):
        cfg = dict(self.cfg, manifest_url="file:///nonexistent/manifest.json")
        with self.assertRaises(ku.UpdateError):
            ku.ReleaseChecker(cfg).check()  # node itself unaffected

class TestCompat(Base):
    def test_unsupported_platform(self):
        m = make_manifest(self.pkg, platforms=["linux-x86_64"])
        with self.assertRaises(ku.UpdateError):
            ku.CompatibilityChecker(self.cfg).check(m, "1.0.0")
    def test_network_mismatch(self):
        m = make_manifest(self.pkg, network="kat-mainnet")
        with self.assertRaises(ku.UpdateError):
            ku.CompatibilityChecker(self.cfg).check(m, "1.0.0")
    def test_downgrade_blocked(self):
        m = make_manifest(self.pkg, version="0.9.0", min_version="0.1.0")
        with self.assertRaises(ku.UpdateError):
            ku.CompatibilityChecker(self.cfg).check(m, "1.0.0")
    def test_db_migration_requires_optin(self):
        m = make_manifest(self.pkg, migrations=["chainstate-v2"])
        with self.assertRaises(ku.UpdateError):
            ku.CompatibilityChecker(self.cfg).check(m, "1.0.0")
        ku.CompatibilityChecker(self.cfg).check(m, "1.0.0", allow_migration=True)

class TestNotify(Base):
    def test_decline_skip_remind_suppress(self):
        nm = ku.NotificationManager(self.cfg); m = make_manifest(self.pkg)
        note = nm.notify(m, m.summary("1.0.0"))
        self.assertTrue(note["available"])
        self.assertIsNotNone(pending_update(self.cfg["notification_file"]))
        nm.decline("1.1.0")
        self.assertFalse(nm.notify(m, m.summary("1.0.0"))["available"])
        nm2 = ku.NotificationManager(self.cfg); nm2.skip("1.2.0")
        self.assertFalse(nm2.should_notify("1.2.0")[0])
        self.assertTrue(nm2.should_notify("1.3.0")[0])
        nm2.remind_later(24)
        self.assertFalse(nm2.should_notify("1.3.0")[0])
    def test_manual_link_only_when_configured(self):
        self.assertIsNone(ku.manual_release_url(self.cfg, make_manifest(self.pkg)))
        cfg = dict(self.cfg, official_repo_url="https://github.com/example/kat")
        self.assertTrue(ku.manual_release_url(cfg, make_manifest(self.pkg))
                        .endswith("/releases/tag/v1.1.0"))
    def test_disabled_check(self):
        cfg = dict(self.cfg, enabled=False)
        manifest, reason = ku.ReleaseChecker(cfg).check()
        self.assertIsNone(manifest); self.assertIn("disabled", reason)

class TestInstall(Base):
    def test_install_preserves_datadir_and_keeps_previous(self):
        m = make_manifest(self.pkg)
        pkg = ku.UpdateDownloader(self.cfg).download(m, self.cfg["staging_dir"])
        result = ku.UpdateInstaller(self.cfg).install(m, pkg)
        self.assertEqual(result["installed"], "1.1.0")
        self.assertEqual((self.d / ".kat" / "wallet.dat").read_text(), "keys")
        self.assertTrue(Path(result["previous_kept"]).exists())
        self.assertTrue((Path(result["version_dir"]) / "katd").exists())
        link = Path(self.cfg["install_root"]) / "current"
        self.assertEqual(link.resolve(), Path(result["version_dir"]).resolve())
    def test_failed_restart_rolls_back(self):
        counter = self.d / "starts"
        script = self.d / "start.sh"
        script.write_text(f"#!/bin/sh\nn=$(cat {counter} 2>/dev/null || echo 0)\n"
                          f"echo $((n+1)) > {counter}\n[ \"$n\" -ge 1 ]\n")
        os.chmod(script, 0o755)
        cfg = dict(self.cfg, service_start_cmd=str(script))
        m = make_manifest(self.pkg)
        with self.assertRaises(ku.UpdateError) as ctx:
            ku.UpdateInstaller(cfg).install(m, self.pkg)
        self.assertIn("rolled back", str(ctx.exception))
    def test_manual_rollback(self):
        m = make_manifest(self.pkg)
        ku.UpdateInstaller(self.cfg).install(m, self.pkg)
        state = ku.load_json(self.cfg["state_file"], {})
        out = ku.RollbackManager(self.cfg).rollback(state)
        self.assertIn("known-good", out["rolled_back_to"])
    def test_disk_full_guard(self):
        cfg = dict(self.cfg, min_free_disk_mb=10**9)
        with self.assertRaises(ku.UpdateError):
            ku.UpdateDownloader(cfg).download(make_manifest(self.pkg),
                                              cfg["staging_dir"])
    def test_interrupted_download_hash_reject(self):
        m = make_manifest(self.pkg)
        trunc = self.d / "trunc.tar.gz"
        trunc.write_bytes(self.pkg.read_bytes()[:50])
        m2 = make_manifest(trunc)  # hash of truncated != signed pkg below
        m2.data["package_sha256"] = m.data["package_sha256"]
        m2.data["signature"] = ku.ed25519_sign(SEED, m2.canonical()).hex()
        with self.assertRaises(ku.UpdateError):
            ku.UpdateDownloader(self.cfg).download(m2, self.cfg["staging_dir"])
    def test_unsafe_package_path_rejected(self):
        evil = self.d / "evil.tar.gz"
        with tarfile.open(evil, "w:gz") as tf:
            data = b"x"; info = tarfile.TarInfo("../escape"); info.size = 1
            tf.addfile(info, io.BytesIO(data))
        m = make_manifest(evil)
        with self.assertRaises(ku.UpdateError):
            ku.UpdateInstaller(self.cfg).stage(evil, m)
    def test_permissions_failure_safe(self):
        blocker = self.d / "blocker"; blocker.write_text("file, not a dir")
        cfg = dict(self.cfg, install_root=str(blocker / "versions"))
        with self.assertRaises(Exception):
            ku.UpdateInstaller(cfg).install(make_manifest(self.pkg), self.pkg)
        self.assertEqual((self.d / ".kat" / "wallet.dat").read_text(), "keys")
    def test_cli_refuses_without_yes(self):
        manifest_path = self.d / "manifest.json"
        manifest_path.write_text(json.dumps(make_manifest(self.pkg).data))
        cfg_path = self.d / "config.json"; cfg_path.write_text(json.dumps(self.cfg))
        rc = ku.main(["--config", str(cfg_path), "accept-install",
                      "--manifest", str(manifest_path), "--package", str(self.pkg)])
        self.assertEqual(rc, 2)
        rc = ku.main(["--config", str(cfg_path), "accept-install", "--yes",
                      "--manifest", str(manifest_path), "--package", str(self.pkg)])
        self.assertEqual(rc, 0)

if __name__ == "__main__":
    unittest.main(verbosity=2)
