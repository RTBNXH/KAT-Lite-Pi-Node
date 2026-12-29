# KAT Node Recovery & Snapshots

Crash-safe snapshot checkpoints + automatic recovery for KAT testnet nodes
(reconstructed katd, Bitcoin Core fork, LevelDB). Stdlib Python 3, no pip
dependencies. Consensus stays in katd — this tool never validates blocks
itself and never trusts peer snapshots.

## Install (on your Pi)

your Pi (`<PI_IP>`):

```bash
ssh <PI_USER>@<PI_IP>
cd ~/KAT-Lite-Pi-Node/recovery && bash install.sh
```

Installer: creates `config.json`, `~/.kat/snapshots/`, systemd units
`kat-recovery-watch` (snapshot every 1000 blocks / 6 h, retain 3),
`kat-recovery-verify` (startup check before katd), daily verify timer.
katd autostart is unchanged.

> **Warning:** do not enable `kat-recovery-watch` during initial sync or
> while katd is validating headers after a restart — snapshot creation
> stops/restarts katd and will interrupt validation. Enable it only after
> the node is fully synced (IBD false), and expect brief planned downtime
> when a snapshot is taken.

## Use

```bash
python3 kat_recovery.py --config config.json create          # rpc-stop snapshot
python3 kat_recovery.py --config config.json list
python3 kat_recovery.py --config config.json verify          # CURRENT
python3 kat_recovery.py --config config.json startup-check
python3 kat_recovery.py --config config.json restore         # newest valid / CURRENT fallback
python3 kat_recovery.py --config config.json prune
python3 kat_recovery.py --config config.json daemon-watch --once
```

`create` briefly stops and restarts katd (RPC stop flushes chainstate) for a
consistent LevelDB copy — planned seconds of downtime, not a crash.
`--mode paused` (SIGSTOP copy) and `--mode offline` exist; rpc-stop is the
safe default. Offline mode refuses to guess height/hash when chainstate
exists without RPC.

## Recovery behaviour

- Snapshot: temp dir → SHA-256 manifest → fsync → verify → atomic rename →
  atomic `CURRENT` pointer. An interrupted snapshot never becomes CURRENT.
- Restore: verify → stop katd → move live chain dirs to
  `~/.kat/chain-backup-<timestamp>` (never deleted) → copy snapshot →
  fsync → record `recovery-state.json` (duplicate-replay guard) → start
  katd → re-add seed peers → continuity check
  `getblockhash(snapshot_height) == manifest hash`. Copy failure rolls
  back to the pre-restore datadir.
- Corrupt CURRENT → automatic fallback to newest valid epoch.
- Retention: keep 3 valid (role presets: pi 1000blk/6h/3, desktop
  500/3h/5, cloud 250/1h/7); never deletes CURRENT or the only valid
  checkpoint; optional byte caps + free-space guard.
- Replay after restore is katd peer resync from height+1 (Core has no app
  WAL). External replay logs can be checked with `wal-check`
  (gap/duplicate/linkage rejection).
- Mining must wait for `mining_safe` (continuity + IBD clear).

## Honest limits

- Testnet only, probabilistic PoW, **no finality** — snapshots accelerate
  recovery, they do not finalize anything.
- Header sync requires katd fix3 or later (`node/katd/`): earlier builds
  rejected every block as "target out of range" (powLimit 256x too small).
  With fix3, Pi nodes sync to the live tip and mine.
- Reconstructed katd consensus identity vs live katd is unproven.
- Prefer USB SSD over microSD for the datadir; fsync honesty matters.
- Wallets/keys are never included in snapshots.

See AUDIT.md (architecture), REPORT.md (implementation + tests),
BENCHMARK.md.

## Phase 2: automated recovery

```bash
python3 kat_recovery_phase2.py --config config.json recover   # state machine
python3 kat_recovery_phase2.py --config config.json status    # metrics JSON
python3 kat_recovery_phase2.py --config config.json discover  # candidates+pinned
python3 kat_recovery_phase2.py --config config.json pin <snap_id>
python3 kat_recovery_phase2.py --config config.json peer-acquire <dir>  # quarantine only
```

Deterministic states INITIALIZING → DATABASE_CHECK → SNAPSHOT_DISCOVERY →
SNAPSHOT_VALIDATION → WAL_REPLAY → CHAINSTATE_RECOVERY → PEER_DISCOVERY →
CHAIN_SYNCHRONIZATION → CONSENSUS_VALIDATION → READY (or RECOVERY_FAILED),
each with entry/success/failure criteria in the decision log
(`~/.kat/recovery-metrics.json`). Multi-checkpoint fallback is bounded and
loop-free; pinned checkpoints survive pruning. Peer reconnect uses bounded
exponential backoff + jitter. Peer snapshots are quarantined and verified
(network/genesis/checksums/state commitment/HMAC signature) and never
activate or move CURRENT by default. **READY only when continuity passes
and IBD is clear** — during initial sync (IBD) recovery correctly
reports not-ready. See SECURITY.md.
