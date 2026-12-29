#!/usr/bin/env python3
"""KAT Phase 2: automated recovery state machine, multi-checkpoint fallback,
peer-snapshot quarantine, network resilience, monitoring metrics.

Builds on Phase 1 kat_recovery.py. Consensus remains katd's alone: this
module never validates blocks itself, never trusts peer snapshots, and never
reports READY while continuity/IBD checks fail. Checksums/signatures prove
integrity/provenance only, never blockchain validity. No finality exists
(probabilistic PoW); checkpoints are recovery accelerators, not finality.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import json
import os
import random
import resource
import shutil
import sys
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kat_recovery import (Config, KatRPC, RecoveryError, RecoveryManager,
                          SnapshotManager, check_wal_records, fsync_dir,
                          fsync_file, sha256_file, utcnow)


class State(str, Enum):
    INITIALIZING = "INITIALIZING"
    DATABASE_CHECK = "DATABASE_CHECK"
    SNAPSHOT_DISCOVERY = "SNAPSHOT_DISCOVERY"
    SNAPSHOT_VALIDATION = "SNAPSHOT_VALIDATION"
    WAL_REPLAY = "WAL_REPLAY"
    CHAINSTATE_RECOVERY = "CHAINSTATE_RECOVERY"
    PEER_DISCOVERY = "PEER_DISCOVERY"
    CHAIN_SYNCHRONIZATION = "CHAIN_SYNCHRONIZATION"
    CONSENSUS_VALIDATION = "CONSENSUS_VALIDATION"
    READY = "READY"
    RECOVERY_FAILED = "RECOVERY_FAILED"


# entry condition / success criterion / failure handling per state
STATE_SPEC = {
    State.INITIALIZING: ("process start, config loaded",
                         "metrics/state files writable",
                         "RECOVERY_FAILED, no datadir mutation"),
    State.DATABASE_CHECK: ("INITIALIZING ok",
                           "chainstate present or cleanly absent; no foreign DB lock",
                           "missing/corrupt -> snapshot path; lock held -> fail safe"),
    State.SNAPSHOT_DISCOVERY: ("database checked",
                               "candidates enumerated newest-first incl. pinned",
                               "none -> RECOVERY_FAILED unless chainstate healthy"),
    State.SNAPSHOT_VALIDATION: ("candidates discovered",
                                "manifest+checksums+network/genesis valid",
                                "reject candidate, fall back earlier epoch (bounded)"),
    State.WAL_REPLAY: ("valid checkpoint chosen",
                       "replay records continuous, no dup/gap/linkage break",
                       "stop replay, RECOVERY_FAILED, checkpoint preserved"),
    State.CHAINSTATE_RECOVERY: ("WAL ok / no WAL",
                                "restore applied or existing chainstate kept",
                                "rollback to pre-restore backup (Phase 1)"),
    State.PEER_DISCOVERY: ("chainstate recovered",
                           "katd RPC up, addnodes re-added with backoff",
                           "bounded retries, then RECOVERY_FAILED (diagnosable)"),
    State.CHAIN_SYNCHRONIZATION: ("peers connected",
                                  "headers/blocks advancing or already at tip",
                                  "stall -> backoff/re-add; never fake progress"),
    State.CONSENSUS_VALIDATION: ("sync attempted",
                                 "getblockhash(snapshot_h)==manifest hash and IBD clear",
                                 "mismatch/reorg/disagreement -> not READY"),
    State.READY: ("consensus validation passed",
                  "mining_safe true",
                  "any later failure re-enters recovery"),
    State.RECOVERY_FAILED: ("any unrecoverable failure",
                            "safe state, last good checkpoint untouched",
                            "operator intervention / next scheduled retry"),
}

ORDER = [State.INITIALIZING, State.DATABASE_CHECK, State.SNAPSHOT_DISCOVERY,
         State.SNAPSHOT_VALIDATION, State.WAL_REPLAY,
         State.CHAINSTATE_RECOVERY, State.PEER_DISCOVERY,
         State.CHAIN_SYNCHRONIZATION, State.CONSENSUS_VALIDATION, State.READY]


class SimulatedCrash(Exception):
    """Failure-injection: process death at a named state."""


def backoff_delay(attempt: int, base: float = 2.0, cap: float = 300.0,
                  jitter: float = 0.25, rng: random.Random | None = None) -> float:
    """Bounded exponential backoff with jitter. attempt>=0."""
    if attempt < 0:
        raise ValueError("attempt must be >= 0")
    raw = min(cap, base * (2 ** attempt))
    r = rng or random
    return raw * (1.0 + r.uniform(-jitter, jitter))


@dataclass
class Metrics:
    state: str = State.INITIALIZING.value
    last_durable_height: int | None = None
    last_validated_height: int | None = None
    active_checkpoint_epoch: int | None = None
    active_checkpoint_id: str | None = None
    checkpoint_verification: str = "unknown"
    wal_replay_progress: dict = field(default_factory=dict)
    peer_count: int | None = None
    sync_progress: dict = field(default_factory=dict)
    recovery_duration_s: float | None = None
    snapshot_storage_bytes: int = 0
    recovery_failure_count: int = 0
    last_successful_recovery: str | None = None
    decisions: list = field(default_factory=list)
    timings_s: dict = field(default_factory=dict)
    ready: bool = False
    mining_safe: bool = False

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class StateMachine:
    def __init__(self, cfg: Config, crash_at: State | None = None,
                 crash_times: int = 0):
        self.cfg = cfg
        self.state = State.INITIALIZING
        self.metrics = Metrics()
        self.crash_at = crash_at
        self.crash_times = crash_times
        self._load_persisted()

    @property
    def metrics_path(self) -> Path:
        return self.cfg.datadir / "recovery-metrics.json"

    def _load_persisted(self):
        if self.metrics_path.exists():
            try:
                d = json.loads(self.metrics_path.read_text())
                self.metrics.recovery_failure_count = int(
                    d.get("recovery_failure_count", 0))
                self.metrics.last_successful_recovery = d.get(
                    "last_successful_recovery")
            except Exception:
                pass

    def persist(self):
        self.cfg.datadir.mkdir(parents=True, exist_ok=True)
        self.metrics.state = self.state.value
        tmp = self.metrics_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.metrics.to_dict(), indent=2))
        fsync_file(tmp)
        os.replace(tmp, self.metrics_path)
        fsync_dir(self.cfg.datadir)

    def transition(self, to: State, reason: str = ""):
        if to not in (State.READY, State.RECOVERY_FAILED):
            cur = ORDER.index(self.state) if self.state in ORDER else -1
            nxt = ORDER.index(to)
            if nxt != cur + 1 and not (self.state == State.INITIALIZING
                                       and to == State.INITIALIZING):
                raise RecoveryError(
                    f"illegal transition {self.state.value} -> {to.value}")
        entry, success, failure = STATE_SPEC[to]
        self.state = to
        self.metrics.decisions.append({
            "ts": utcnow(), "state": to.value, "reason": reason,
            "entry": entry, "success_criterion": success,
            "failure_handling": failure})
        self.metrics.ready = to == State.READY
        if to != State.READY:
            self.metrics.mining_safe = False
        self.persist()
        if self.crash_at == to and self.crash_times > 0:
            self.crash_times -= 1
            raise SimulatedCrash(f"injected crash at {to.value}")

    def fail(self, reason: str):
        self.metrics.recovery_failure_count += 1
        self.metrics.decisions.append(
            {"ts": utcnow(), "state": State.RECOVERY_FAILED.value,
             "reason": reason})
        self.state = State.RECOVERY_FAILED
        self.metrics.ready = False
        self.metrics.mining_safe = False
        self.persist()


class MultiCheckpoint:
    """Discovery/validation/fallback with pinned checkpoints and bounded,
    loop-free fallback. Never overwrites last known-good before replacement
    validates (Phase 1 CURRENT semantics preserved)."""

    def __init__(self, cfg: Config, max_fallback: int = 10):
        self.cfg = cfg
        self.sm = SnapshotManager(cfg)
        self.max_fallback = max_fallback

    def pinned_ids(self) -> set[str]:
        p = self.cfg.snapshots / "PINNED"
        if not p.exists():
            return set()
        return {l.strip() for l in p.read_text().splitlines() if l.strip()}

    def pin(self, snap_id: str):
        self.cfg.snapshots.mkdir(parents=True, exist_ok=True)
        pins = self.pinned_ids() | {snap_id}
        (self.cfg.snapshots / "PINNED").write_text("\n".join(sorted(pins)) + "\n")

    def discover(self) -> list[str]:
        """Newest epoch first; CURRENT first if present; pinned included."""
        ids = self.sm.snapshot_ids()
        def epoch(sid):
            try:
                return int(self.sm.manifest(sid).get("epoch", 0))
            except RecoveryError:
                return -1
        ids.sort(key=lambda s: (epoch(s), s), reverse=True)
        cur = self.sm.current_id()
        if cur and cur in ids:
            ids.remove(cur)
            ids.insert(0, cur)
        return ids

    def pick(self, decisions: list | None = None) -> tuple[str, dict]:
        seen = set()
        attempts = 0
        errors = []
        for sid in self.discover():
            if sid in seen:
                continue  # loop prevention
            seen.add(sid)
            attempts += 1
            if attempts > self.max_fallback:
                errors.append(f"fallback bound {self.max_fallback} reached")
                break
            try:
                m = self.sm.verify(sid)
                if decisions is not None:
                    decisions.append({"ts": utcnow(), "checkpoint": sid,
                                      "decision": "accepted",
                                      "epoch": m["epoch"],
                                      "height": m["height"],
                                      "pinned": sid in self.pinned_ids()})
                return sid, m
            except RecoveryError as e:
                errors.append(f"{sid}: {e}")
                if decisions is not None:
                    decisions.append({"ts": utcnow(), "checkpoint": sid,
                                      "decision": "rejected",
                                      "reason": str(e)})
        raise RecoveryError("no valid checkpoint (" + "; ".join(errors) + ")")

    def prune_respecting_pins(self) -> list[str]:
        """Phase 1 prune, but pinned checkpoints are never removed."""
        pins = self.pinned_ids()
        removed = []
        valid = self.sm.valid_snapshots()
        current = self.sm.current_id()
        keep = {sid for sid, _ in valid[-self.cfg.retain:]} if valid else set()
        keep |= pins
        if current:
            keep.add(current)
        remaining = len(valid)
        for sid, _m in valid:
            if remaining <= max(self.cfg.retain, 1):
                break
            if sid in keep or remaining <= 1:
                continue
            shutil.rmtree(self.cfg.snapshots / sid)
            removed.append(sid)
            remaining -= 1
        return removed


def canonical_manifest_bytes(manifest: dict) -> bytes:
    m = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(m, sort_keys=True, separators=(",", ":")).encode()


def sign_manifest(manifest: dict, key: bytes, key_id: str) -> dict:
    sig = hmac.new(key, canonical_manifest_bytes(manifest),
                   hashlib.sha256).hexdigest()
    manifest = dict(manifest)
    manifest["signature"] = {"alg": "hmac-sha256", "key_id": key_id,
                             "value": sig}
    return manifest


class PeerSnapshotAcquirer:
    """Peer snapshots land in quarantine/, are verified there, and only move
    into snapshots/ after every check passes AND allow_peer_snapshot is on.
    Even then katd must validate consensus on restore/resync; a peer
    snapshot can never override consensus rules."""

    def __init__(self, cfg: Config, trusted_keys: dict[str, bytes] | None = None,
                 require_signature: bool = True):
        self.cfg = cfg
        self.trusted_keys = trusted_keys or {}
        self.require_signature = require_signature

    @property
    def quarantine(self) -> Path:
        return self.cfg.snapshots / "quarantine"

    def verify_dir(self, base: Path) -> dict:
        mpath = base / "manifest.json"
        if not mpath.exists():
            raise RecoveryError("peer snapshot: missing manifest")
        try:
            m = json.loads(mpath.read_text())
        except json.JSONDecodeError as e:
            raise RecoveryError(f"peer snapshot: invalid manifest {e}") from e
        if m.get("network") != self.cfg.network:
            raise RecoveryError("peer snapshot: network mismatch")
        if m.get("genesis_hash") != self.cfg.genesis_hash:
            raise RecoveryError("peer snapshot: genesis mismatch")
        if not isinstance(m.get("height"), int) or m["height"] < 0:
            raise RecoveryError("peer snapshot: bad height")
        bh = m.get("block_hash", "")
        if not (isinstance(bh, str) and len(bh) == 64):
            raise RecoveryError("peer snapshot: bad block_hash")
        sc = m.get("state_commitment") or {}
        if sc.get("type") in (None, "none") or not sc.get("value"):
            raise RecoveryError("peer snapshot: missing state commitment")
        total = 0
        for art in m.get("artifacts", []):
            p = base / "data" / art["path"]
            # path traversal guard
            if not str(p.resolve()).startswith(str((base / "data").resolve())):
                raise RecoveryError("peer snapshot: artifact path escapes data/")
            if not p.is_file():
                raise RecoveryError(f"peer snapshot: missing {art['path']}")
            if p.stat().st_size != art["size"]:
                raise RecoveryError(f"peer snapshot: size mismatch {art['path']}")
            if sha256_file(p) != art["sha256"]:
                raise RecoveryError(f"peer snapshot: sha256 mismatch {art['path']}")
            total += art["size"]
        if total != m.get("total_size"):
            raise RecoveryError("peer snapshot: total_size mismatch")
        sig = m.get("signature")
        if sig:
            key = self.trusted_keys.get(sig.get("key_id", ""))
            if key is None:
                raise RecoveryError("peer snapshot: untrusted signature key_id")
            expect = hmac.new(key, canonical_manifest_bytes(m),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, sig.get("value", "")):
                raise RecoveryError("peer snapshot: signature invalid")
        elif self.require_signature:
            raise RecoveryError("peer snapshot: signature required, absent")
        return m

    def acquire(self, source_dir: Path, name: str | None = None) -> dict:
        """Copy into quarantine, verify isolated, activate only if allowed."""
        self.quarantine.mkdir(parents=True, exist_ok=True)
        name = name or source_dir.name
        dest = self.quarantine / name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(source_dir, dest)
        try:
            m = self.verify_dir(dest)
        except RecoveryError:
            # stays quarantined for forensics; never activated
            raise
        result = {"quarantine_path": str(dest), "height": m["height"],
                  "epoch": m.get("epoch"), "verified": True,
                  "activated": False}
        if not self.cfg.allow_peer_snapshot:
            result["reason"] = "allow_peer_snapshot=false; kept in quarantine"
            return result
        snap_id = f"epoch-{int(m.get('epoch', 0)):06d}-h{m['height']:08d}-peer"
        target = self.cfg.snapshots / snap_id
        if target.exists():
            raise RecoveryError(f"peer snapshot target exists: {snap_id}")
        os.rename(dest, target)
        fsync_dir(self.cfg.snapshots)
        # NOTE: CURRENT is NOT moved to a peer snapshot automatically.
        result.update({"activated": True, "snapshot_id": snap_id,
                       "reason": "verified; CURRENT unchanged; katd must "
                                 "validate on restore/resync"})
        return result


class RecoveryEngine:
    def __init__(self, cfg: Config, rpc=None, crash_at: State | None = None,
                 crash_times: int = 0, sleep=time.sleep,
                 rng: random.Random | None = None):
        self.cfg = cfg
        self.rpc = rpc or KatRPC(cfg)
        self.sm = SnapshotManager(cfg, self.rpc)
        self.rm = RecoveryManager(cfg, self.rpc)
        self.multi = MultiCheckpoint(cfg)
        self.machine = StateMachine(cfg, crash_at=crash_at,
                                    crash_times=crash_times)
        self.sleep = sleep
        self.rng = rng or random.Random(1234)

    # ---- helpers ----
    def _timed(self, name, fn):
        t0 = time.time()
        try:
            return fn()
        finally:
            self.machine.metrics.timings_s[name] = round(time.time() - t0, 4)

    def _db_check(self) -> dict:
        cs = self.cfg.chain_dir / "chainstate"
        lock_path = self.cfg.chain_dir / ".lock"
        locked = False
        if lock_path.exists():
            f = open(lock_path, "a+")
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(f, fcntl.LOCK_UN)
            except OSError:
                locked = True
            finally:
                f.close()
        present = cs.is_dir() and any(cs.iterdir())
        return {"chainstate_present": present, "db_lock_held": locked}

    def _peer_reconnect(self, max_attempts: int = 5) -> dict:
        delays = []
        for attempt in range(max_attempts):
            if self.rpc.reachable():
                for node in self.cfg.addnodes:
                    try:
                        self.rpc.call("addnode", [node, "add"])
                    except RecoveryError:
                        pass
                peers = None
                try:
                    peers = int(self.rpc.call("getconnectioncount"))
                except Exception:
                    peers = None
                return {"rpc_up": True, "attempts": attempt + 1,
                        "backoff_delays_s": delays, "peer_count": peers}
            d = backoff_delay(attempt, rng=self.rng)
            delays.append(round(d, 3))
            self.sleep(min(d, 0.01) if self.sleep is not time.sleep else d)
        return {"rpc_up": False, "attempts": max_attempts,
                "backoff_delays_s": delays, "peer_count": None}

    def run(self, auto_restore: bool = False, wal_records: list | None = None,
            peer_tips: list[dict] | None = None,
            max_peer_attempts: int = 5) -> dict:
        m = self.machine
        t_start = time.time()
        try:
            m.transition(State.INITIALIZING, "config loaded")
            # DATABASE_CHECK
            m.transition(State.DATABASE_CHECK)
            db = self._timed("database_check", self._db_check)
            if db["db_lock_held"] and not self.rpc.reachable():
                raise RecoveryError("database lock held by unknown process; "
                                    "failing safe, datadir untouched")
            # SNAPSHOT_DISCOVERY
            m.transition(State.SNAPSHOT_DISCOVERY)
            candidates = self._timed("snapshot_discovery", self.multi.discover)
            # SNAPSHOT_VALIDATION
            m.transition(State.SNAPSHOT_VALIDATION)
            snap_id = manifest = None
            if candidates:
                snap_id, manifest = self._timed(
                    "snapshot_validation",
                    lambda: self.multi.pick(m.metrics.decisions))
                m.metrics.active_checkpoint_id = snap_id
                m.metrics.active_checkpoint_epoch = manifest["epoch"]
                m.metrics.checkpoint_verification = "valid"
                m.metrics.last_durable_height = manifest["height"]
            elif not db["chainstate_present"]:
                raise RecoveryError("no checkpoint and no chainstate")
            else:
                m.metrics.checkpoint_verification = "none-available"
            # WAL_REPLAY
            m.transition(State.WAL_REPLAY)
            if wal_records:
                if manifest is None:
                    raise RecoveryError("WAL records without checkpoint")
                out = check_wal_records(wal_records, manifest["height"],
                                        manifest["block_hash"])
                m.metrics.wal_replay_progress = out
            else:
                m.metrics.wal_replay_progress = {
                    "applied": 0,
                    "mechanism": "katd resync from snapshot height+1 "
                                 "(Core has no app WAL)"}
            # CHAINSTATE_RECOVERY
            m.transition(State.CHAINSTATE_RECOVERY)
            need_restore = auto_restore or not db["chainstate_present"]
            if need_restore and snap_id:
                self._timed("restore", lambda: self.rm.restore(
                    snap_id, force=auto_restore, start=False))
            # PEER_DISCOVERY
            m.transition(State.PEER_DISCOVERY)
            peer = self._timed("peer_reconnect",
                               lambda: self._peer_reconnect(max_peer_attempts))
            m.metrics.peer_count = peer["peer_count"]
            if not peer["rpc_up"]:
                raise RecoveryError(
                    f"katd RPC unreachable after {peer['attempts']} bounded "
                    f"attempts (backoff {peer['backoff_delays_s']}); "
                    "network interruption or daemon down")
            # CHAIN_SYNCHRONIZATION
            m.transition(State.CHAIN_SYNCHRONIZATION)
            info = self.rpc.chain_info()
            m.metrics.sync_progress = {
                "height": info["height"], "headers": info["headers"],
                "initialblockdownload": info["initialblockdownload"]}
            m.metrics.last_validated_height = info["height"]
            # peer disagreement: divergent hash at same height = not READY
            if peer_tips:
                by_h = {}
                for t in peer_tips:
                    by_h.setdefault(t["height"], set()).add(t["hash"])
                if any(len(v) > 1 for v in by_h.values()):
                    raise RecoveryError(
                        "peer disagreement: divergent tip hashes at same "
                        "height; refusing READY")
            # CONSENSUS_VALIDATION
            m.transition(State.CONSENSUS_VALIDATION)
            continuity = None
            if manifest is not None and info["height"] >= manifest["height"]:
                try:
                    continuity = self.rpc.call(
                        "getblockhash",
                        [manifest["height"]]) == manifest["block_hash"]
                except RecoveryError:
                    continuity = False
            if manifest is not None and continuity is not True:
                raise RecoveryError(
                    "continuity check failed at snapshot height "
                    f"{manifest['height']} (reorg or unsynced; "
                    f"local height {info['height']}, headers "
                    f"{info['headers']}); not READY, mining unsafe")
            if info["initialblockdownload"]:
                raise RecoveryError(
                    "initial block download incomplete; not READY "
                    "(seed getheaders may be unanswered)")
            # READY
            m.transition(State.READY, "continuity + IBD clear")
            m.metrics.mining_safe = True
            m.metrics.last_successful_recovery = utcnow()
            m.metrics.recovery_duration_s = round(time.time() - t_start, 4)
            m.metrics.snapshot_storage_bytes = self._storage_bytes()
            m.persist()
            return self.status()
        except SimulatedCrash:
            m.metrics.recovery_duration_s = round(time.time() - t_start, 4)
            m.persist()
            raise
        except RecoveryError as e:
            m.metrics.recovery_duration_s = round(time.time() - t_start, 4)
            m.metrics.snapshot_storage_bytes = self._storage_bytes()
            m.fail(str(e))
            return self.status(error=str(e))

    def _storage_bytes(self) -> int:
        root = self.cfg.snapshots
        if not root.exists():
            return 0
        return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())

    def status(self, error: str | None = None) -> dict:
        m = self.machine.metrics
        out = m.to_dict()
        out["state"] = self.machine.state.value
        out["snapshot_storage_bytes"] = self._storage_bytes()
        out["peak_rss_kb"] = resource.getrusage(
            resource.RUSAGE_SELF).ru_maxrss
        if error:
            out["error"] = error
        # live fields if RPC up (never blocks long: KatRPC timeout)
        if self.rpc.reachable():
            try:
                info = self.rpc.chain_info()
                out["live_height"] = info["height"]
                out["live_headers"] = info["headers"]
                out["initialblockdownload"] = info["initialblockdownload"]
                try:
                    out["peer_count"] = int(
                        self.rpc.call("getconnectioncount"))
                except Exception:
                    pass
            except RecoveryError:
                pass
        return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="kat-recovery-phase2")
    ap.add_argument("--config", type=Path)
    ap.add_argument("--datadir", type=Path)
    ap.add_argument("--snapshot-dir", type=Path, dest="snapshot_dir")
    ap.add_argument("--role")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("recover")
    r.add_argument("--auto-restore", action="store_true")
    r.add_argument("--max-peer-attempts", type=int, default=5)
    sub.add_parser("status")
    sub.add_parser("metrics")
    d = sub.add_parser("discover")
    p = sub.add_parser("pin"); p.add_argument("snap_id")
    pa = sub.add_parser("peer-acquire"); pa.add_argument("source", type=Path)
    pa.add_argument("--allow", action="store_true",
                    help="activate after verification (default quarantine)")
    args = ap.parse_args(argv)
    cfg = Config.load(args.config, {"datadir": args.datadir,
                                    "snapshot_dir": args.snapshot_dir,
                                    "role": args.role})
    engine = RecoveryEngine(cfg)
    try:
        if args.cmd == "recover":
            out = engine.run(auto_restore=args.auto_restore,
                             max_peer_attempts=args.max_peer_attempts)
            print(json.dumps(out, indent=2))
            return 0 if out["state"] == "READY" else 2
        if args.cmd in ("status", "metrics"):
            print(json.dumps(engine.status(), indent=2))
            return 0
        if args.cmd == "discover":
            print(json.dumps({"candidates": engine.multi.discover(),
                              "pinned": sorted(engine.multi.pinned_ids())},
                             indent=2))
            return 0
        if args.cmd == "pin":
            engine.multi.pin(args.snap_id)
            print(f"pinned {args.snap_id}")
            return 0
        if args.cmd == "peer-acquire":
            cfg.allow_peer_snapshot = bool(args.allow)
            acq = PeerSnapshotAcquirer(cfg)
            print(json.dumps(acq.acquire(args.source), indent=2))
            return 0
    except RecoveryError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
