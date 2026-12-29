import fcntl, json, os, shutil, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from kat_recovery import Config, SnapshotManager, RecoveryError
from kat_recovery_phase2 import (RecoveryEngine, MultiCheckpoint,
    PeerSnapshotAcquirer, State, SimulatedCrash, backoff_delay, sign_manifest)
from test_recovery import FakeRPC, make_cfg

class FakeRPC2(FakeRPC):
    def __init__(self, height=10, ibd=False, peers=2, hash_at=None):
        super().__init__(height); self.ibd=ibd; self.peers=peers
        self.hash_at=hash_at or ("ab"*32)
    def chain_info(self):
        d=super().chain_info(); d["initialblockdownload"]=self.ibd; return d
    def call(self, method, params=None):
        if method=="getconnectioncount": return self.peers
        if method=="getblockhash": return self.hash_at
        return super().call(method, params)

def setup(tmp=None, rpc=None, **kw):
    tmp=tmp or tempfile.mkdtemp()
    cfg=make_cfg(tmp, **kw); rpc=rpc or FakeRPC2()
    sm=SnapshotManager(cfg, rpc)
    return tmp,cfg,rpc,sm

def create(sm,rpc,h=10):
    rpc.height=h; rpc.running=True; return sm.create(mode="rpc-stop")

class TestPhase2(unittest.TestCase):
    def test_ready_happy_path_and_metrics(self):
        tmp,cfg,rpc,sm=setup(); sid=create(sm,rpc,10); rpc.running=True
        eng=RecoveryEngine(cfg,rpc,sleep=lambda s:None)
        out=eng.run()
        self.assertEqual(out["state"],"READY"); self.assertTrue(out["mining_safe"])
        self.assertEqual(out["active_checkpoint_id"],sid)
        self.assertEqual(out["peer_count"],2)
        self.assertIsNotNone(out["last_successful_recovery"])
        states=[d["state"] for d in out["decisions"] if "state" in d]
        self.assertIn("CONSENSUS_VALIDATION",states)
        self.assertTrue((cfg.datadir/"recovery-metrics.json").exists())

    def test_not_ready_when_ibd_headers0(self):
        tmp,cfg,rpc,sm=setup(rpc=FakeRPC2(ibd=True)); create(sm,rpc,10); rpc.running=True
        out=RecoveryEngine(cfg,rpc,sleep=lambda s:None).run()
        self.assertEqual(out["state"],"RECOVERY_FAILED"); self.assertFalse(out["ready"])

    def test_repeated_crash_during_recovery_then_success(self):
        tmp,cfg,rpc,sm=setup(); create(sm,rpc,10)
        for _ in range(3):
            rpc.running=True
            eng=RecoveryEngine(cfg,rpc,sleep=lambda s:None,
                               crash_at=State.SNAPSHOT_VALIDATION,crash_times=1)
            with self.assertRaises(SimulatedCrash): eng.run()
            # checkpoint untouched by crashes
            self.assertEqual(len(sm.valid_snapshots()),1)
        rpc.running=True
        out=RecoveryEngine(cfg,rpc,sleep=lambda s:None).run()
        self.assertEqual(out["state"],"READY")

    def test_corrupt_current_and_multiple_corrupt_fallback(self):
        tmp,cfg,rpc,sm=setup()
        s1=create(sm,rpc,10); s2=create(sm,rpc,20); s3=create(sm,rpc,30)
        for sid in (s2,s3):
            (cfg.snapshots/sid/"data"/"blocks"/"blk00000.dat").write_bytes(b"X"*4096)
        (cfg.snapshots/"CURRENT").write_text("epoch-999999-h99999999\n")  # corrupt pointer
        decisions=[]
        sid,m=MultiCheckpoint(cfg).pick(decisions)
        self.assertEqual(sid,s1)
        self.assertTrue(any(d["decision"]=="rejected" for d in decisions))

    def test_pinned_survives_prune(self):
        tmp,cfg,rpc,sm=setup(retain=2)
        ids=[create(sm,rpc,h) for h in (10,20,30,40)]
        mc=MultiCheckpoint(cfg); mc.pin(ids[0]); mc.prune_respecting_pins()
        self.assertTrue((cfg.snapshots/ids[0]).exists())

    def test_backoff_bounded_jitter(self):
        import random
        rng=random.Random(1)
        ds=[backoff_delay(i,base=2,cap=300,rng=rng) for i in range(12)]
        self.assertTrue(all(d<=375 for d in ds))
        self.assertGreater(ds[-1],ds[0])

    def test_network_interruption_bounded_retries(self):
        tmp,cfg,rpc,sm=setup(); create(sm,rpc,10); rpc.running=False
        out=RecoveryEngine(cfg,rpc,sleep=lambda s:None).run(max_peer_attempts=4)
        self.assertEqual(out["state"],"RECOVERY_FAILED")
        self.assertIn("bounded",out["error"])

    def test_wal_failure(self):
        tmp,cfg,rpc,sm=setup(); create(sm,rpc,10); rpc.running=True
        bad=[{"height":12,"hash":"aa"*32,"prev_hash":"ab"*32}]
        out=RecoveryEngine(cfg,rpc,sleep=lambda s:None).run(wal_records=bad)
        self.assertEqual(out["state"],"RECOVERY_FAILED"); self.assertIn("WAL",out["error"])

    def test_reorg_during_sync_continuity_mismatch(self):
        rpc=FakeRPC2(hash_at="ff"*32)
        tmp,cfg,rpc,sm=setup(rpc=rpc); create(sm,rpc,10); rpc.running=True
        out=RecoveryEngine(cfg,rpc,sleep=lambda s:None).run()
        self.assertEqual(out["state"],"RECOVERY_FAILED")
        self.assertIn("continuity",out["error"])

    def test_peer_disagreement(self):
        tmp,cfg,rpc,sm=setup(); create(sm,rpc,10); rpc.running=True
        tips=[{"height":10,"hash":"ab"*32},{"height":10,"hash":"cd"*32}]
        out=RecoveryEngine(cfg,rpc,sleep=lambda s:None).run(peer_tips=tips)
        self.assertEqual(out["state"],"RECOVERY_FAILED")
        self.assertIn("disagreement",out["error"])

    def test_db_lock_corruption_safe_fail(self):
        tmp,cfg,rpc,sm=setup(); create(sm,rpc,10); rpc.running=False
        lock=open(cfg.chain_dir/".lock","a+")
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            out=RecoveryEngine(cfg,rpc,sleep=lambda s:None).run()
            self.assertEqual(out["state"],"RECOVERY_FAILED")
            self.assertIn("lock",out["error"])
        finally:
            fcntl.flock(lock,fcntl.LOCK_UN); lock.close()

    def test_disk_exhaustion_guard(self):
        tmp,cfg,rpc,sm=setup(max_snapshot_bytes=10)
        with self.assertRaises(RecoveryError): create(sm,rpc,10)

    def test_extended_downtime_recovers(self):
        tmp,cfg,rpc,sm=setup(); create(sm,rpc,10); rpc.running=True
        # stale last-success long ago
        (cfg.datadir/"recovery-metrics.json").write_text(json.dumps(
            {"recovery_failure_count":2,"last_successful_recovery":"2020-01-01T00:00:00Z"}))
        out=RecoveryEngine(cfg,rpc,sleep=lambda s:None).run()
        self.assertEqual(out["state"],"READY")
        self.assertNotEqual(out["last_successful_recovery"],"2020-01-01T00:00:00Z")

    def _peer_snapshot(self,cfg,sm,rpc,sign_key=None,corrupt=False):
        sid=create(sm,rpc,10)
        src=cfg.snapshots/sid
        peer=Path(tempfile.mkdtemp())/"peer-snap"
        shutil.copytree(src,peer)
        m=json.loads((peer/"manifest.json").read_text())
        if sign_key: m=sign_manifest(m,sign_key,"op1")
        (peer/"manifest.json").write_text(json.dumps(m,indent=2,sort_keys=True))
        if corrupt:
            (peer/"data"/"blocks"/"blk00000.dat").write_bytes(b"X"*4096)
        return peer

    def test_peer_snapshot_quarantine_unsigned_rejected(self):
        tmp,cfg,rpc,sm=setup(); peer=self._peer_snapshot(cfg,sm,rpc)
        acq=PeerSnapshotAcquirer(cfg,trusted_keys={b"op1":b"k"} if False else {"op1":b"test-fixture-not-a-real-secret"})
        with self.assertRaises(RecoveryError): acq.acquire(peer)
        self.assertTrue((cfg.snapshots/"quarantine"/"peer-snap").exists())

    def test_peer_snapshot_signed_quarantined_not_activated_by_default(self):
        tmp,cfg,rpc,sm=setup()
        peer=self._peer_snapshot(cfg,sm,rpc,sign_key=b"test-fixture-not-a-real-secret")
        acq=PeerSnapshotAcquirer(cfg,trusted_keys={"op1":b"test-fixture-not-a-real-secret"})
        out=acq.acquire(peer)
        self.assertTrue(out["verified"]); self.assertFalse(out["activated"])

    def test_peer_snapshot_invalid_corrupt_and_bad_sig(self):
        tmp,cfg,rpc,sm=setup()
        peer=self._peer_snapshot(cfg,sm,rpc,sign_key=b"test-fixture-not-a-real-secret",corrupt=True)
        acq=PeerSnapshotAcquirer(cfg,trusted_keys={"op1":b"test-fixture-not-a-real-secret"})
        with self.assertRaises(RecoveryError): acq.acquire(peer)
        tmp2,cfg2,rpc2,sm2=setup()
        peer2=self._peer_snapshot(cfg2,sm2,rpc2,sign_key=b"wrong")
        acq2=PeerSnapshotAcquirer(cfg2,trusted_keys={"op1":b"test-fixture-not-a-real-secret"})
        with self.assertRaises(RecoveryError): acq2.acquire(peer2)

    def test_peer_snapshot_activate_only_when_allowed_current_unchanged(self):
        tmp,cfg,rpc,sm=setup(allow_peer_snapshot=True)
        peer=self._peer_snapshot(cfg,sm,rpc,sign_key=b"test-fixture-not-a-real-secret")
        cur_before=sm.current_id()
        acq=PeerSnapshotAcquirer(cfg,trusted_keys={"op1":b"test-fixture-not-a-real-secret"})
        out=acq.acquire(peer)
        self.assertTrue(out["activated"])
        self.assertEqual(sm.current_id(),cur_before)

if __name__=="__main__":
    unittest.main(verbosity=2)
