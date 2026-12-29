# KAT node recovery — implementation report (2026-12-28)

> **Superseded note (2026-12-29):** statements below that the seed does
> not answer `getheaders` / height stays 0 are outdated. The seed answers;
> reconstructed katd rejected blocks because testnet `powLimit` was 256x
> too small. Fixed in katd fix3 (`node/katd/`); Pi nodes now sync and mine.

## Delivered

- `kat_recovery.py` — SnapshotManager + RecoveryManager + watch daemon + CLI
  (`create/verify/list/restore/prune/startup-check/daemon-watch/wal-check`),
  stdlib-only Python, RPC cookie auth to katd :19332, systemd integration.
- `systemd/` — watch service (1000 blocks / 6 h, retain 3, idle IO),
  startup-verify oneshot (before katd), daily verify timer.
- `install.sh`, `config.example.json` (role presets pi/desktop/cloud,
  intervals, retention, byte caps, addnodes, verify-on-startup,
  peer-snapshot off).
- `AUDIT.md`, `README.md`, `BENCHMARK.md`, `tests/test_recovery.py`.
- Delivered as the `recovery/` directory in this repo.

## Design decisions (audit-driven)

- **No RocksDB, no duplicate consensus, no parallel engine.** katd is a
  Core v29 fork: LevelDB chainstate/indexes + flat block/undo files.
  Consistent snapshot = RPC stop (flush) → copy → restart by default;
  offline and SIGSTOP-paused modes are explicit opt-ins with warnings.
- **Manifest**: schema, network, genesis, epoch, height, block hash,
  UTXO commitment via `gettxoutsetinfo` (muhash → hash_serialized_3 →
  none fallback), parent checkpoint, timestamp, DB format/compatibility,
  per-artifact size+SHA-256, total size, WAL boundary (Core has no app WAL;
  replay = katd resync from height+1 with continuity check), validation
  status, `finality: none-probabilistic-pow`.
- **Crash-safe publication**: `.tmp-*` dir → verify → fsync files+dirs →
  atomic rename → atomic `CURRENT` replace. Incomplete snapshots never
  become CURRENT; stale tmp cleaned at startup.
- **Restore safety**: verify first, stop katd (abort untouched if it won't
  stop), pre-restore datadir moved to timestamped backup (never deleted),
  copy-failure rollback, duplicate-replay guard via `recovery-state.json`,
  peer re-add (public seed addnode), continuity check at snapshot height,
  `mining_safe` only when continuity passes and IBD is clear.
- **Retention**: newest 3 valid by default; never deletes CURRENT or the
  only valid checkpoint; byte-cap pruning keeps ≥1 valid; free-space and
  per-snapshot size guards refuse disk-full snapshots before copying.
- **WAL/replay**: `check_wal_records` deterministic continuity — duplicate,
  gap, out-of-order, and broken prev-hash records all rejected.
- Wallets/keys/cookies/logs are excluded from snapshots.

## Tests (12/12 pass, offline)

Create+manifest fields, corrupt artifact detection, invalid manifest,
missing file, CURRENT-corruption fallback to previous epoch, restore +
backup + duplicate guard + force, retention (5→3, CURRENT kept),
disk-full guards (size cap + free-space), interrupted publication
(tmp never CURRENT + stale cleanup), WAL continuity/duplicates/gaps,
parent/epoch chaining, offline height-guess refusal.
CLI smoke: `--help`, `startup-check` on empty datadir.

Not tested live: actual Pi install/restore, power-loss mid-copy on
microSD, katd resync after restore (seed getheaders currently unanswered,
local height 0), multi-GB datadir timing on Pi. x86 katd binary in build
tree does not run in this VM (missing libevent), so no live-daemon
benchmark is claimed — see BENCHMARK.md.

## Security findings / unresolved risks

1. Seed peer does not answer `getheaders` to Pis → height 0, no resync,
   miner correctly refuses. Recovery infra is ready; header sync is the
   blocker for real recovery value.
2. Reconstructed katd consensus identity vs live katd unproven; snapshots
   inherit the restoring binary's validation.
3. Single-operator seed; peer snapshots disabled by default and not
   implemented (integrity ≠ validity).
4. microSD fsync/power-loss corruption risk; USB SSD recommended.
5. AssumeUTXO data empty in chainparams → no trustless UTXO fast-sync;
   full datadir snapshots are the honest mechanism today.
6. No finality mechanism exists; do not market checkpoints as finalized.

## Operator next steps

Install on both Pis, run first `create`, VNC-check KAT Lite Node tab,
then fix seed header sync; re-run create at real height and test one
restore on a spare node before trusting it on your main node.

## Phase 2 (2026-12-28)

- `kat_recovery_phase2.py`: deterministic recovery state machine
  (INITIALIZING..READY/RECOVERY_FAILED, entry/success/failure per state,
  persisted decision log + metrics), multi-checkpoint discovery/validation/
  bounded fallback/pinned/loop-prevention, incremental continuity, bounded
  exponential backoff+jitter peer re-add/resync monitor, peer-snapshot
  quarantine verification (network/manifest/checksums/height/hash/state
  commitment/HMAC signature; reject untrusted; CURRENT never auto-moved),
  metrics/status JSON (durable/validated height, state, epoch, verify, WAL
  progress, peers, sync, duration, storage, failures, last success, RSS,
  per-phase timings). READY only on continuity + IBD clear.
- systemd `kat-recovery.service` oneshot; installer enables it.
- Tests: 29/29 pass (12 Phase 1 + 17 Phase 2 failure injection: repeated
  crash during recovery, corrupt CURRENT, multiple corrupt checkpoints,
  invalid/unsigned/bad-signature peer snapshot, network interruption,
  WAL failure, reorg continuity mismatch, disk exhaustion, DB lock,
  peer disagreement, extended downtime, pinned prune, backoff bounds,
  IBD not-ready).
- Benchmark (synthetic VM, 60MiB datadir): create 0.233s, verify 0.081s,
  recover-to-READY 0.086s, peak RSS ~25MB. Pi numbers unmeasured.
- Honest limits: seed getheaders unanswered/headers 0 blocks real resync
  and READY on the Pis today; no finality; consensus identity unproven;
  not yet installed on Pis. See SECURITY.md.
