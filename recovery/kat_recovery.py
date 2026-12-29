#!/usr/bin/env python3
"""KAT node recovery / snapshot tooling.

Portable, stdlib-only. Integrates with reconstructed katd (Bitcoin Core v29
fork, LevelDB chainstate + flat block files in ~/.kat/testnet3) via RPC and
systemd. Does NOT implement or duplicate consensus: katd validates every
block/header/UTXO transition on restore and during resync. Checksums here
prove artifact integrity only, never blockchain validity.

Consistent snapshot modes:
  rpc-stop (default) query RPC -> RPC stop (Core flushes chainstate) ->
                     copy -> restart. Brief, planned downtime.
  offline            daemon already stopped; copy only.
  paused             SIGSTOP katd, copy, SIGCONT. Opt-in only: manifest
                     height is the pre-pause tip and may lag the copied
                     state by blocks connected before the signal landed.
                     LevelDB WAL recovery + katd validation on next start
                     are the safety net; rpc-stop is preferred.

There is no application WAL in Bitcoin Core. "WAL boundary" in the manifest
records the LevelDB WAL position implicitly (snapshot height/hash); replay
after restore = katd re-syncing blocks height+1.. from peers through its
normal ConnectBlock path, with a deterministic continuity check
(getblockhash(snapshot_height) == manifest hash) before mining resumes.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1
GENESIS_TEST = "00000000099973128de7aa365e79c0ef1493fd8f1e7ece02b0d7e3ed18f4d878"
# Chain data copied into a snapshot. Wallets/secrets and volatile files are
# deliberately excluded: wallet is OFF in the Pi build and keys must never
# ride along in a snapshot artifact.
INCLUDE_DIRS = ["blocks", "chainstate", "indexes"]
INCLUDE_FILES = ["mempool.dat", "banlist.json", "peers.dat", "anchors.dat",
                 "fee_estimates.dat", "settings.json"]
EXCLUDE_NAMES = {".cookie", ".lock", "debug.log", "katd.pid", "bitcoind.pid"}

ROLE_PRESETS = {
    # role: (block_interval, time_interval_s, retain)
    "pi": (1000, 6 * 3600, 3),
    "desktop": (500, 3 * 3600, 5),
    "cloud": (250, 3600, 7),
}


class RecoveryError(Exception):
    pass


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fsync_file(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


@dataclass
class Config:
    datadir: Path = field(default_factory=lambda: Path.home() / ".kat")
    chain: str = "test"
    chain_subdir: str = "testnet3"
    snapshot_dir: Path | None = None
    rpc_host: str = "127.0.0.1"
    rpc_port: int = 19332
    rpc_cookie: Path | None = None
    role: str = "pi"
    block_interval: int = 1000
    time_interval_s: int = 6 * 3600
    retain: int = 3
    max_snapshot_bytes: int = 0          # 0 = unlimited (per snapshot)
    max_total_bytes: int = 0             # 0 = unlimited (all snapshots)
    min_free_bytes: int = 256 << 20
    addnodes: list = field(default_factory=lambda: [
        "testnet-seed.8ie8ieengine.xyz:19333", "testnet-seed.8ie8ieengine.xyz:19333"])
    restart_command: list = field(default_factory=lambda: [
        "systemctl", "start", "katd"])
    stop_command: list = field(default_factory=lambda: [
        "systemctl", "stop", "katd"])
    genesis_hash: str = GENESIS_TEST
    network: str = "kat-testnet"
    verify_on_startup: bool = True
    allow_peer_snapshot: bool = False    # never trust peer snapshots by default

    @property
    def chain_dir(self) -> Path:
        return self.datadir / self.chain_subdir

    @property
    def snapshots(self) -> Path:
        return self.snapshot_dir or (self.datadir / "snapshots")

    @property
    def cookie(self) -> Path:
        return self.rpc_cookie or (self.chain_dir / ".cookie")

    @classmethod
    def load(cls, path: Path | None, overrides: dict) -> "Config":
        data = {}
        if path and Path(path).exists():
            data = json.loads(Path(path).read_text())
        role = overrides.get("role") or data.get("role", "pi")
        if role in ROLE_PRESETS:
            bi, ti, ret = ROLE_PRESETS[role]
            data.setdefault("block_interval", bi)
            data.setdefault("time_interval_s", ti)
            data.setdefault("retain", ret)
        data["role"] = role
        for k, v in overrides.items():
            if v is not None:
                data[k] = v
        for k in ("datadir", "snapshot_dir", "rpc_cookie"):
            if data.get(k):
                data[k] = Path(os.path.expanduser(str(data[k])))
        # env overrides
        env_map = {"KAT_RECOVERY_DATADIR": "datadir",
                   "KAT_RECOVERY_SNAPSHOT_DIR": "snapshot_dir",
                   "KAT_RECOVERY_ROLE": "role"}
        for env, key in env_map.items():
            if os.environ.get(env):
                v = os.environ[env]
                data[key] = Path(os.path.expanduser(v)) if key != "role" else v
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


class KatRPC:
    def __init__(self, cfg: Config, timeout: float = 30.0):
        self.cfg = cfg
        self.timeout = timeout

    def call(self, method: str, params: list | None = None):
        cookie = self.cfg.cookie
        if not cookie.exists():
            raise RecoveryError(f"RPC cookie not found: {cookie} (katd down?)")
        auth = base64.b64encode(cookie.read_bytes().strip()).decode()
        body = json.dumps({"jsonrpc": "1.0", "id": "kat-recovery",
                           "method": method, "params": params or []}).encode()
        req = urllib.request.Request(
            f"http://{self.cfg.rpc_host}:{self.cfg.rpc_port}/",
            data=body, headers={"Authorization": f"Basic {auth}",
                                "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                out = json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                out = json.loads(e.read())
            except Exception:
                raise RecoveryError(f"RPC {method} HTTP {e.code}") from e
        except OSError as e:
            raise RecoveryError(f"RPC {method} unreachable: {e}") from e
        if out.get("error"):
            raise RecoveryError(f"RPC {method}: {out['error']}")
        return out.get("result")

    def reachable(self) -> bool:
        try:
            self.call("getblockcount")
            return True
        except RecoveryError:
            return False

    def chain_info(self) -> dict:
        info = self.call("getblockchaininfo")
        height = int(info["blocks"])
        block_hash = self.call("getbestblockhash")
        commitment = {"type": "none", "value": None, "txouts": None,
                      "total_amount": None}
        for hash_type in ("muhash", "hash_serialized_3", "none"):
            try:
                u = self.call("gettxoutsetinfo", [hash_type])
                commitment = {
                    "type": hash_type,
                    "value": u.get("muhash") or u.get("hash_serialized_3")
                             or u.get("hash_serialized_2"),
                    "txouts": u.get("txouts"),
                    "total_amount": u.get("total_amount"),
                    "height": u.get("height"),
                    "bestblock": u.get("bestblock"),
                }
                break
            except RecoveryError:
                continue
        return {"height": height, "headers": int(info.get("headers", height)),
                "block_hash": block_hash, "chain": info.get("chain"),
                "initialblockdownload": bool(info.get("initialblockdownload")),
                "commitment": commitment}


class SnapshotManager:
    def __init__(self, cfg: Config, rpc: KatRPC | None = None):
        self.cfg = cfg
        self.rpc = rpc or KatRPC(cfg)

    # ---------- listing / verification ----------
    def snapshot_ids(self) -> list[str]:
        root = self.cfg.snapshots
        if not root.exists():
            return []
        return sorted(p.name for p in root.iterdir()
                      if p.is_dir() and not p.name.startswith(".tmp-"))

    def current_id(self) -> str | None:
        cur = self.cfg.snapshots / "CURRENT"
        if cur.exists():
            v = cur.read_text().strip()
            return v or None
        return None

    def manifest(self, snap_id: str) -> dict:
        p = self.cfg.snapshots / snap_id / "manifest.json"
        if not p.exists():
            raise RecoveryError(f"missing manifest: {p}")
        try:
            return json.loads(p.read_text())
        except json.JSONDecodeError as e:
            raise RecoveryError(f"invalid manifest JSON {snap_id}: {e}") from e

    def verify(self, snap_id: str, deep: bool = True) -> dict:
        """Return manifest if valid; raise RecoveryError otherwise.
        Integrity + identity only — consensus validity is katd's job."""
        base = self.cfg.snapshots / snap_id
        if not base.is_dir():
            raise RecoveryError(f"snapshot not found: {snap_id}")
        m = self.manifest(snap_id)
        required = ["schema_version", "network", "epoch", "height",
                    "block_hash", "state_commitment", "parent_checkpoint",
                    "created_at", "db_format", "artifacts", "total_size",
                    "wal_boundary", "validation", "genesis_hash", "finality"]
        for k in required:
            if k not in m:
                raise RecoveryError(f"{snap_id}: manifest missing {k}")
        if m["schema_version"] != SCHEMA_VERSION:
            raise RecoveryError(f"{snap_id}: schema {m['schema_version']} "
                                f"!= {SCHEMA_VERSION}")
        if m["network"] != self.cfg.network:
            raise RecoveryError(f"{snap_id}: network {m['network']} "
                                f"!= {self.cfg.network}")
        if m["genesis_hash"] != self.cfg.genesis_hash:
            raise RecoveryError(f"{snap_id}: genesis mismatch")
        if not isinstance(m["height"], int) or m["height"] < 0:
            raise RecoveryError(f"{snap_id}: bad height")
        bh = m["block_hash"]
        if not (isinstance(bh, str) and len(bh) == 64
                and all(c in "0123456789abcdef" for c in bh)):
            raise RecoveryError(f"{snap_id}: bad block_hash")
        total = 0
        for art in m["artifacts"]:
            p = base / "data" / art["path"]
            if not p.is_file():
                raise RecoveryError(f"{snap_id}: missing artifact {art['path']}")
            if p.stat().st_size != art["size"]:
                raise RecoveryError(f"{snap_id}: size mismatch {art['path']}")
            total += art["size"]
            if deep and sha256_file(p) != art["sha256"]:
                raise RecoveryError(f"{snap_id}: sha256 mismatch {art['path']}")
        if total != m["total_size"]:
            raise RecoveryError(f"{snap_id}: total_size mismatch")
        return m

    def valid_snapshots(self) -> list[tuple[str, dict]]:
        out = []
        for sid in self.snapshot_ids():
            try:
                out.append((sid, self.verify(sid)))
            except RecoveryError:
                continue
        return sorted(out, key=lambda t: (t[1]["epoch"], t[1]["height"]))

    # ---------- creation ----------
    def _source_files(self) -> list[Path]:
        files = []
        cd = self.cfg.chain_dir
        for d in INCLUDE_DIRS:
            base = cd / d
            if base.is_dir():
                for p in sorted(base.rglob("*")):
                    if p.is_file() and p.name not in EXCLUDE_NAMES:
                        files.append(p.relative_to(cd))
        for name in INCLUDE_FILES:
            if (cd / name).is_file():
                files.append(Path(name))
        return files

    def _katd_pid(self) -> int | None:
        out = subprocess.run(["pgrep", "-x", "katd"], capture_output=True,
                             text=True)
        pids = [int(x) for x in out.stdout.split() if x.isdigit()]
        return pids[0] if pids else None

    def create(self, mode: str = "rpc-stop", restart: bool = True) -> str:
        cfg = self.cfg
        if not cfg.chain_dir.is_dir():
            raise RecoveryError(f"chain dir missing: {cfg.chain_dir}")
        cfg.snapshots.mkdir(parents=True, exist_ok=True)
        lock = open(cfg.snapshots / ".create.lock", "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            raise RecoveryError("another snapshot creation is in progress") from e
        try:
            return self._create_locked(mode, restart)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()

    def _create_locked(self, mode: str, restart: bool) -> str:
        cfg = self.cfg
        was_running = self.rpc.reachable()
        info = None
        if was_running:
            info = self.rpc.chain_info()
            if info["chain"] not in (cfg.chain, None):
                raise RecoveryError(f"RPC chain {info['chain']} != {cfg.chain}")
        elif mode == "rpc-stop":
            mode = "offline"
        height = info["height"] if info else self._offline_height()
        block_hash = info["block_hash"] if info else cfg.genesis_hash
        parent = self.current_id()
        parent_epoch = 0
        if parent:
            try:
                parent_epoch = int(self.manifest(parent)["epoch"])
            except RecoveryError:
                parent = None
        epoch = parent_epoch + 1
        snap_id = f"epoch-{epoch:06d}-h{height:08d}"
        if (cfg.snapshots / snap_id).exists():
            snap_id += "-" + datetime.now(timezone.utc).strftime("%H%M%S")

        # Pre-flight space checks (disk-full guard).
        rel_files = self._source_files()
        src_bytes = sum((cfg.chain_dir / r).stat().st_size for r in rel_files)
        if cfg.max_snapshot_bytes and src_bytes > cfg.max_snapshot_bytes:
            raise RecoveryError(
                f"snapshot source {src_bytes}B exceeds limit "
                f"{cfg.max_snapshot_bytes}B; refusing (disk-full guard)")
        free = shutil.disk_usage(cfg.snapshots).free
        if free < src_bytes + cfg.min_free_bytes:
            raise RecoveryError(
                f"insufficient free space: free={free} need~{src_bytes} "
                f"+ reserve {cfg.min_free_bytes}")

        stopped = paused_pid = None
        tmp = cfg.snapshots / f".tmp-{snap_id}-{os.getpid()}"
        try:
            if was_running and mode == "rpc-stop":
                self.rpc.call("stop")   # Core flushes chainstate on shutdown
                stopped = True
                deadline = time.time() + 120
                while time.time() < deadline and self.rpc.reachable():
                    time.sleep(0.5)
                if self.rpc.reachable():
                    raise RecoveryError("katd did not stop within 120s")
            elif was_running and mode == "paused":
                paused_pid = self._katd_pid()
                if not paused_pid:
                    raise RecoveryError("paused mode: katd pid not found")
                os.kill(paused_pid, signal.SIGSTOP)
            elif was_running and mode == "offline":
                raise RecoveryError("offline mode but katd RPC is reachable; "
                                    "use rpc-stop")

            if tmp.exists():
                shutil.rmtree(tmp)
            data_dir = tmp / "data"
            artifacts = []
            for rel in rel_files:
                src = cfg.chain_dir / rel
                dst = data_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                fsync_file(dst)
                artifacts.append({"path": str(rel), "size": dst.stat().st_size,
                                  "sha256": sha256_file(dst)})
            manifest = {
                "schema_version": SCHEMA_VERSION,
                "network": cfg.network,
                "chain": cfg.chain,
                "genesis_hash": cfg.genesis_hash,
                "epoch": epoch,
                "height": height,
                "block_hash": block_hash,
                "state_commitment": (info["commitment"] if info else
                                     {"type": "none", "value": None}),
                "parent_checkpoint": parent,
                "created_at": utcnow(),
                "db_format": {"engine": "LevelDB (Bitcoin Core CCoinsViewDB) "
                                        "+ flat block/undo files",
                              "core_base": "Bitcoin Core v29.0 fork (katd)",
                              "datadir_layout": "testnet3/{blocks,chainstate,indexes}",
                              "compatibility_version": 1},
                "artifacts": artifacts,
                "total_size": sum(a["size"] for a in artifacts),
                "wal_boundary": {
                    "type": "core-leveldb-wal+block-files (no app WAL)",
                    "snapshot_height": height,
                    "snapshot_hash": block_hash,
                    "replay_from_height": height + 1,
                    "replay_mechanism": "katd peer resync via ConnectBlock; "
                                        "continuity = getblockhash(height) "
                                        "== snapshot_hash"},
                "validation": {
                    "status": "integrity-verified" if mode != "paused"
                              else "paused-copy-height-may-lag",
                    "mode": mode,
                    "checks": ["sha256", "sizes", "network", "genesis"],
                    "consensus_validated_by": "katd on restore/resync"},
                "finality": "none-probabilistic-pow",
                "role": cfg.role,
            }
            mpath = tmp / "manifest.json"
            mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True))
            fsync_file(mpath)
            for root, dirs, _ in os.walk(tmp):
                fsync_dir(Path(root))
            # Verify temp before publication; incomplete never becomes CURRENT.
            self._verify_dir(tmp, manifest)
            os.rename(tmp, cfg.snapshots / snap_id)
            fsync_dir(cfg.snapshots)
            cur_tmp = cfg.snapshots / f".CURRENT.tmp-{os.getpid()}"
            cur_tmp.write_text(snap_id + "\n")
            fsync_file(cur_tmp)
            os.replace(cur_tmp, cfg.snapshots / "CURRENT")
            fsync_dir(cfg.snapshots)
            return snap_id
        finally:
            if paused_pid:
                try:
                    os.kill(paused_pid, signal.SIGCONT)
                except OSError:
                    pass
            if tmp.exists():
                shutil.rmtree(tmp, ignore_errors=True)
            if stopped and restart:
                subprocess.run(cfg.restart_command, check=False)

    def _verify_dir(self, base: Path, manifest: dict) -> None:
        for art in manifest["artifacts"]:
            p = base / "data" / art["path"]
            if not p.is_file() or p.stat().st_size != art["size"] \
                    or sha256_file(p) != art["sha256"]:
                raise RecoveryError(f"temp snapshot failed verify: {art['path']}")

    def _offline_height(self) -> int:
        # No RPC: height unknown offline. Record 0/genesis only if chainstate
        # is absent; otherwise refuse to guess a height for the manifest.
        cs = self.cfg.chain_dir / "chainstate"
        if cs.is_dir() and any(cs.iterdir()):
            state = self.cfg.datadir / "recovery-state.json"
            if state.exists():
                return int(json.loads(state.read_text()).get("height", 0))
            raise RecoveryError(
                "offline snapshot with existing chainstate but no RPC and no "
                "recovery-state.json: refusing to guess height/hash. "
                "Start katd and use rpc-stop mode.")
        return 0

    # ---------- retention ----------
    def prune(self, include_invalid: bool = False) -> list[str]:
        cfg = self.cfg
        valid = self.valid_snapshots()
        current = self.current_id()
        keep = {sid for sid, _ in valid[-cfg.retain:]} if valid else set()
        if current:
            keep.add(current)
        removed = []
        total = sum(m["total_size"] for _, m in valid)
        for sid, m in valid:  # oldest first
            over_count = len(valid) - len(removed) > cfg.retain
            over_bytes = cfg.max_total_bytes and total > cfg.max_total_bytes
            if sid in keep and not (over_bytes and len(valid) - len(removed) > 1
                                    and sid != current):
                continue
            if not (over_count or over_bytes):
                continue
            if len(valid) - len(removed) <= 1:
                break  # never delete the only valid checkpoint
            shutil.rmtree(cfg.snapshots / sid)
            removed.append(sid)
            total -= m["total_size"]
        if include_invalid:
            valid_ids = {sid for sid, _ in valid}
            for sid in self.snapshot_ids():
                if sid not in valid_ids and sid != current and valid:
                    shutil.rmtree(cfg.snapshots / sid)
                    removed.append(sid)
        fsync_dir(cfg.snapshots)
        return removed

    def cleanup_stale_tmp(self, max_age_s: int = 3600) -> list[str]:
        removed = []
        root = self.cfg.snapshots
        if not root.exists():
            return removed
        for p in root.iterdir():
            if p.name.startswith(".tmp-") and \
                    time.time() - p.stat().st_mtime > max_age_s:
                shutil.rmtree(p, ignore_errors=True)
                removed.append(p.name)
        return removed


def check_wal_records(records: list[dict], start_height: int,
                      start_hash: str) -> dict:
    """Deterministic continuity check for any external WAL/replay log.
    Records: {height, hash, prev_hash}. Rejects duplicates, gaps,
    out-of-order, and broken prev_hash linkage. Core itself has no app WAL;
    this guards operator/replay tooling and the duplicate-replay case."""
    seen = set()
    expect_h, expect_prev = start_height + 1, start_hash
    for r in records:
        h = r.get("height")
        if h in seen:
            raise RecoveryError(f"duplicate WAL replay at height {h}")
        seen.add(h)
        if h != expect_h:
            raise RecoveryError(f"WAL gap/out-of-order: expected {expect_h}, "
                                f"got {h}")
        if r.get("prev_hash") != expect_prev:
            raise RecoveryError(f"WAL continuity break at height {h}")
        expect_h += 1
        expect_prev = r.get("hash")
    return {"applied": len(records), "next_height": expect_h,
            "tip_hash": expect_prev}


class RecoveryManager:
    def __init__(self, cfg: Config, rpc: KatRPC | None = None):
        self.cfg = cfg
        self.rpc = rpc or KatRPC(cfg)
        self.snapshots = SnapshotManager(cfg, self.rpc)

    def pick_snapshot(self) -> tuple[str, dict]:
        """CURRENT first, then newest valid; fallback over corrupted CURRENT."""
        current = self.snapshots.current_id()
        if current:
            try:
                return current, self.snapshots.verify(current)
            except RecoveryError:
                pass
        valid = self.snapshots.valid_snapshots()
        if not valid:
            raise RecoveryError("no valid snapshot available for recovery")
        return valid[-1]

    def restore(self, snap_id: str | None = None, force: bool = False,
                start: bool = True) -> dict:
        cfg = self.cfg
        if snap_id:
            manifest = self.snapshots.verify(snap_id)
        else:
            snap_id, manifest = self.pick_snapshot()
        state_path = cfg.datadir / "recovery-state.json"
        if state_path.exists() and not force:
            prev = json.loads(state_path.read_text())
            if prev.get("snapshot_id") == snap_id and \
                    prev.get("epoch") == manifest["epoch"]:
                raise RecoveryError(
                    f"snapshot {snap_id} already applied (duplicate replay "
                    f"guard); use --force to re-apply")
        was_running = self.rpc.reachable()
        if was_running:
            try:
                self.rpc.call("stop")
            except RecoveryError:
                subprocess.run(cfg.stop_command, check=False)
            deadline = time.time() + 120
            while time.time() < deadline and self.rpc.reachable():
                time.sleep(0.5)
            if self.rpc.reachable():
                raise RecoveryError("katd did not stop; restore aborted, "
                                    "existing datadir untouched")
        cfg.chain_dir.mkdir(parents=True, exist_ok=True)
        backup = cfg.datadir / f"chain-backup-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
        backup.mkdir(parents=True, exist_ok=True)
        for name in INCLUDE_DIRS + INCLUDE_FILES:
            src = cfg.chain_dir / name
            if src.exists():
                shutil.move(str(src), str(backup / name))
        try:
            data = cfg.snapshots / snap_id / "data"
            for art in manifest["artifacts"]:
                src = data / art["path"]
                dst = cfg.chain_dir / art["path"]
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                fsync_file(dst)
            for root, dirs, _ in os.walk(cfg.chain_dir):
                fsync_dir(Path(root))
        except Exception:
            # Roll back to pre-restore datadir; never leave half-restored state.
            for name in INCLUDE_DIRS + INCLUDE_FILES:
                p = cfg.chain_dir / name
                if p.is_dir():
                    shutil.rmtree(p)
                elif p.exists():
                    p.unlink()
                if (backup / name).exists():
                    shutil.move(str(backup / name), str(p))
            raise
        state = {"snapshot_id": snap_id, "epoch": manifest["epoch"],
                 "height": manifest["height"],
                 "block_hash": manifest["block_hash"],
                 "restored_at": utcnow(), "backup_dir": str(backup),
                 "replay_from_height": manifest["height"] + 1}
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2))
        fsync_file(tmp)
        os.replace(tmp, state_path)
        fsync_dir(cfg.datadir)
        result = dict(state)
        if start:
            subprocess.run(cfg.restart_command, check=False)
            result["resync"] = self.wait_and_check(manifest)
        return result

    def wait_and_check(self, manifest: dict, timeout_s: int = 180) -> dict:
        """Wait for RPC, verify continuity at snapshot height, add peers.
        Mining must not resume until this passes and IBD clears (operator /
        wallet miner checks initialblockdownload)."""
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            if self.rpc.reachable():
                break
            time.sleep(2)
        else:
            return {"status": "katd-rpc-not-up", "mining_safe": False}
        for node in self.cfg.addnodes:
            try:
                self.rpc.call("addnode", [node, "add"])
            except RecoveryError:
                pass
        info = self.rpc.chain_info()
        continuity = None
        if info["height"] >= manifest["height"]:
            try:
                continuity = self.rpc.call(
                    "getblockhash", [manifest["height"]]) == manifest["block_hash"]
            except RecoveryError:
                continuity = False
        return {"status": "rpc-up", "height": info["height"],
                "headers": info["headers"],
                "initialblockdownload": info["initialblockdownload"],
                "continuity_at_snapshot_height": continuity,
                "mining_safe": bool(continuity)
                and not info["initialblockdownload"]}

    def startup_check(self) -> dict:
        """Boot-time: clean stale tmp, verify CURRENT (fallback report),
        report local tip vs snapshot. Does not restore automatically unless
        chainstate is missing entirely."""
        self.snapshots.cleanup_stale_tmp()
        report = {"current": self.snapshots.current_id(), "valid": [],
                  "action": "none"}
        for sid, m in self.snapshots.valid_snapshots():
            report["valid"].append({"id": sid, "epoch": m["epoch"],
                                    "height": m["height"]})
        cs = self.cfg.chain_dir / "chainstate"
        if (not cs.is_dir() or not any(cs.iterdir())) and report["valid"]:
            report["action"] = "restore-needed-chainstate-missing"
        if self.cfg.verify_on_startup and report["current"]:
            try:
                self.snapshots.verify(report["current"])
                report["current_valid"] = True
            except RecoveryError as e:
                report["current_valid"] = False
                report["current_error"] = str(e)
                report["fallback"] = report["valid"][-1]["id"] \
                    if report["valid"] else None
        return report


def watch(cfg: Config, once: bool = False, poll_s: int = 60) -> None:
    sm = SnapshotManager(cfg)
    rpc = KatRPC(cfg)
    while True:
        try:
            info = rpc.chain_info()
            valid = sm.valid_snapshots()
            last_h = valid[-1][1]["height"] if valid else -10**9
            last_t = 0.0
            if valid:
                last_t = datetime.strptime(
                    valid[-1][1]["created_at"], "%Y-%m-%dT%H:%M:%SZ"
                ).replace(tzinfo=timezone.utc).timestamp()
            due_blocks = info["height"] - last_h >= cfg.block_interval
            due_time = time.time() - last_t >= cfg.time_interval_s
            if due_blocks or due_time:
                sid = sm.create(mode="rpc-stop")
                removed = sm.prune()
                print(f"{utcnow()} snapshot {sid} height={info['height']} "
                      f"pruned={removed}", flush=True)
        except RecoveryError as e:
            print(f"{utcnow()} watch: {e}", flush=True)
        if once:
            return
        time.sleep(poll_s)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="kat-recovery",
                                 description="KAT node snapshot/recovery")
    ap.add_argument("--config", type=Path)
    ap.add_argument("--datadir", type=Path)
    ap.add_argument("--snapshot-dir", type=Path, dest="snapshot_dir")
    ap.add_argument("--role", choices=list(ROLE_PRESETS))
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create"); c.add_argument(
        "--mode", choices=["rpc-stop", "offline", "paused"],
        default="rpc-stop"); c.add_argument("--no-restart", action="store_true")
    v = sub.add_parser("verify"); v.add_argument("snap_id", nargs="?")
    sub.add_parser("list")
    r = sub.add_parser("restore"); r.add_argument("snap_id", nargs="?")
    r.add_argument("--force", action="store_true")
    r.add_argument("--no-start", action="store_true")
    p = sub.add_parser("prune"); p.add_argument(
        "--include-invalid", action="store_true")
    sub.add_parser("startup-check")
    w = sub.add_parser("daemon-watch"); w.add_argument(
        "--once", action="store_true"); w.add_argument(
        "--poll", type=int, default=60)
    wc = sub.add_parser("wal-check"); wc.add_argument("file", type=Path)
    wc.add_argument("--start-height", type=int, required=True)
    wc.add_argument("--start-hash", required=True)
    args = ap.parse_args(argv)
    cfg = Config.load(args.config, {"datadir": args.datadir,
                                    "snapshot_dir": args.snapshot_dir,
                                    "role": args.role})
    sm, rm = SnapshotManager(cfg), RecoveryManager(cfg)
    try:
        if args.cmd == "create":
            print(sm.create(mode=args.mode, restart=not args.no_restart))
            print("pruned:", sm.prune())
        elif args.cmd == "verify":
            sid = args.snap_id or sm.current_id()
            if not sid:
                raise RecoveryError("no snapshot specified and no CURRENT")
            m = sm.verify(sid)
            print(json.dumps({"id": sid, "epoch": m["epoch"],
                              "height": m["height"],
                              "block_hash": m["block_hash"],
                              "total_size": m["total_size"],
                              "status": "valid"}, indent=2))
        elif args.cmd == "list":
            cur = sm.current_id()
            for sid in sm.snapshot_ids():
                try:
                    m = sm.verify(sid, deep=False)
                    print(f"{sid} epoch={m['epoch']} h={m['height']} "
                          f"size={m['total_size']} "
                          f"{'CURRENT' if sid == cur else ''}")
                except RecoveryError as e:
                    print(f"{sid} INVALID: {e}")
        elif args.cmd == "restore":
            print(json.dumps(rm.restore(args.snap_id, force=args.force,
                                        start=not args.no_start), indent=2))
        elif args.cmd == "prune":
            print("pruned:", sm.prune(include_invalid=args.include_invalid))
        elif args.cmd == "startup-check":
            print(json.dumps(rm.startup_check(), indent=2))
        elif args.cmd == "daemon-watch":
            watch(cfg, once=args.once, poll_s=args.poll)
        elif args.cmd == "wal-check":
            records = [json.loads(l) for l in
                       args.file.read_text().splitlines() if l.strip()]
            print(json.dumps(check_wal_records(
                records, args.start_height, args.start_hash), indent=2))
    except RecoveryError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
