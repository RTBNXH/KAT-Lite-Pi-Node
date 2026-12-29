import json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kat_recovery import (Config, SnapshotManager, RecoveryManager,
                          RecoveryError, check_wal_records, GENESIS_TEST)

class FakeRPC:
    def __init__(self, height=10):
        self.height = height; self.running = True; self.stopped = 0
    def reachable(self): return self.running
    def chain_info(self):
        return {"height": self.height, "headers": self.height,
                "block_hash": "ab" * 32, "chain": "test",
                "initialblockdownload": False,
                "commitment": {"type": "muhash", "value": "cd" * 32,
                               "txouts": 5, "total_amount": 123.75}}
    def call(self, method, params=None):
        if method == "stop":
            self.running = False; self.stopped += 1; return None
        if method == "getblockhash": return "ab" * 32
        if method == "addnode": return None
        raise RecoveryError(method)

def make_cfg(tmp, **kw):
    datadir = Path(tmp) / ".kat"
    chain = datadir / "testnet3"
    (chain / "blocks").mkdir(parents=True)
    (chain / "chainstate").mkdir(parents=True)
    (chain / "blocks" / "blk00000.dat").write_bytes(b"B" * 4096)
    (chain / "blocks" / "rev00000.dat").write_bytes(b"R" * 512)
    (chain / "chainstate" / "000001.ldb").write_bytes(b"C" * 2048)
    (chain / "chainstate" / "CURRENT").write_text("MANIFEST-000001\n")
    (chain / ".cookie").write_text("__cookie__:test-fixture-not-a-real-secret")
    kw.setdefault("min_free_bytes", 0)
    cfg = Config(datadir=datadir, restart_command=["true"],
                 stop_command=["true"], **kw)
    return cfg

class TestRecovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = make_cfg(self.tmp)
        self.rpc = FakeRPC()
        self.sm = SnapshotManager(self.cfg, self.rpc)

    def create(self, h=10):
        self.rpc.height = h; self.rpc.running = True
        return self.sm.create(mode="rpc-stop")

    def test_create_verify_manifest_fields(self):
        sid = self.create()
        m = self.sm.verify(sid)
        for k in ("schema_version","network","epoch","height","block_hash",
                  "state_commitment","parent_checkpoint","created_at",
                  "db_format","artifacts","total_size","wal_boundary",
                  "validation","finality"):
            self.assertIn(k, m)
        self.assertEqual(m["finality"], "none-probabilistic-pow")
        self.assertEqual(m["wal_boundary"]["replay_from_height"], 11)
        self.assertEqual(self.sm.current_id(), sid)
        self.assertFalse(any(".cookie" in a["path"] for a in m["artifacts"]))

    def test_corrupt_snapshot_detected(self):
        sid = self.create()
        p = self.cfg.snapshots / sid / "data" / "blocks" / "blk00000.dat"
        data = bytearray(p.read_bytes()); data[0] ^= 0xFF; p.write_bytes(bytes(data))
        with self.assertRaises(RecoveryError):
            self.sm.verify(sid)

    def test_invalid_manifest(self):
        sid = self.create()
        (self.cfg.snapshots / sid / "manifest.json").write_text("{not json")
        with self.assertRaises(RecoveryError):
            self.sm.verify(sid)

    def test_missing_file(self):
        sid = self.create()
        os.unlink(self.cfg.snapshots / sid / "data" / "chainstate" / "000001.ldb")
        with self.assertRaises(RecoveryError):
            self.sm.verify(sid)

    def test_current_failure_fallback(self):
        s1 = self.create(10); s2 = self.create(20)
        # corrupt CURRENT target (s2)
        p = self.cfg.snapshots / s2 / "data" / "blocks" / "blk00000.dat"
        p.write_bytes(b"X" * 4096)
        rm = RecoveryManager(self.cfg, self.rpc)
        sid, m = rm.pick_snapshot()
        self.assertEqual(sid, s1)
        report = rm.startup_check()
        self.assertFalse(report["current_valid"])
        self.assertEqual(report["fallback"], s1)

    def test_restore_and_duplicate_guard(self):
        sid = self.create(10)
        # damage live chainstate
        (self.cfg.chain_dir / "chainstate" / "000001.ldb").write_bytes(b"Z" * 10)
        self.rpc.running = True
        rm = RecoveryManager(self.cfg, self.rpc)
        # restart_command=true; rpc won't come back -> resync reports not-up,
        # but restore itself must succeed with backup preserved
        out = rm.restore(sid, start=False)
        self.assertEqual(out["height"], 10)
        self.assertTrue(Path(out["backup_dir"]).exists())
        restored = (self.cfg.chain_dir / "chainstate" / "000001.ldb").read_bytes()
        self.assertEqual(restored, b"C" * 2048)
        with self.assertRaises(RecoveryError):  # duplicate replay guard
            rm.restore(sid, start=False)
        rm.restore(sid, force=True, start=False)  # force allowed

    def test_retention_never_deletes_only_valid_or_current(self):
        ids = [self.create(h) for h in (10, 20, 30, 40, 50)]
        removed = self.sm.prune()
        valid = [s for s, _ in self.sm.valid_snapshots()]
        self.assertEqual(len(valid), 3)
        self.assertIn(self.sm.current_id(), valid)
        self.assertEqual(sorted(removed), sorted(ids[:2]))
        # prune again: nothing more
        self.assertEqual(self.sm.prune(), [])

    def test_disk_full_guard(self):
        cfg = make_cfg(tempfile.mkdtemp(), max_snapshot_bytes=10)
        sm = SnapshotManager(cfg, FakeRPC())
        with self.assertRaises(RecoveryError):
            sm.create(mode="rpc-stop")
        cfg2 = make_cfg(tempfile.mkdtemp(), min_free_bytes=10**18)
        sm2 = SnapshotManager(cfg2, FakeRPC())
        with self.assertRaises(RecoveryError):
            sm2.create(mode="rpc-stop")

    def test_interrupted_publication_tmp_not_current(self):
        sid = self.create()
        tmp = self.cfg.snapshots / ".tmp-epoch-999999-h00000099-123"
        (tmp / "data").mkdir(parents=True)
        (tmp / "data" / "partial").write_bytes(b"half")
        self.assertEqual(self.sm.current_id(), sid)
        self.assertNotIn(tmp.name, self.sm.snapshot_ids())
        # stale cleanup
        old = 1000000000
        os.utime(tmp, (old, old))
        self.assertIn(tmp.name, self.sm.cleanup_stale_tmp(max_age_s=60))

    def test_wal_continuity_and_duplicates(self):
        recs = [{"height": 11, "hash": "aa" * 32, "prev_hash": "ab" * 32},
                {"height": 12, "hash": "bb" * 32, "prev_hash": "aa" * 32}]
        out = check_wal_records(recs, 10, "ab" * 32)
        self.assertEqual(out["next_height"], 13)
        with self.assertRaises(RecoveryError):  # duplicate
            check_wal_records(recs + [recs[1]], 10, "ab" * 32)
        with self.assertRaises(RecoveryError):  # gap
            check_wal_records([recs[1]], 10, "ab" * 32)
        with self.assertRaises(RecoveryError):  # broken linkage
            check_wal_records([{"height": 11, "hash": "aa" * 32,
                                "prev_hash": "ff" * 32}], 10, "ab" * 32)

    def test_parent_chain_and_epoch(self):
        s1 = self.create(10); s2 = self.create(20)
        m2 = self.sm.verify(s2)
        self.assertEqual(m2["parent_checkpoint"], s1)
        self.assertEqual(m2["epoch"], self.sm.verify(s1)["epoch"] + 1)

    def test_offline_refuses_to_guess_height(self):
        self.rpc.running = False
        with self.assertRaises(RecoveryError):
            self.sm.create(mode="offline")

if __name__ == "__main__":
    unittest.main(verbosity=2)
