# KAT persistence & recovery audit (2026-12-28)

> **Superseded note (2026-12-29):** statements below that the seed does
> not answer `getheaders` / height stays 0 are outdated. The seed answers;
> reconstructed katd rejected blocks because testnet `powLimit` was 256x
> too small. Fixed in katd fix3 (`node/katd/`); Pi nodes now sync and mine.

Scope: reconstructed katd (Bitcoin Core v29.0 fork, patch in
`node/katd/katd-reconstructed.patch`), Pi nodes
A Raspberry Pi node, datadir `~/.kat/testnet3`.
Live katd source is **not public**; this audit covers the reconstructed tree
+ observed Pi behaviour. Anything about the live binary beyond that is
UNKNOWN. No consensus rules were changed by this work.

## How data is persisted (existing, reused — not duplicated)

| Data | Mechanism | Location |
|---|---|---|
| Blocks | Flat files `blk*.dat`, append-only, `FlushBlockFile` fsync policy | `testnet3/blocks/` |
| Undo data | Flat files `rev*.dat` (reorg disconnect) | `testnet3/blocks/` |
| Block index | LevelDB (`CBlockTreeDB`) | `testnet3/blocks/index/` |
| UTXO / chainstate | LevelDB (`CCoinsViewDB`), best-block hash under `DB_BEST_BLOCK` key (`txdb.cpp`) | `testnet3/chainstate/` |
| Tx index / filters | LevelDB indexes (txindex=1 in kat.conf) | `testnet3/indexes/` |
| Mempool, peers, banlist, anchors, fees | `mempool.dat`, `peers.dat`, `banlist.json`, `anchors.dat`, `fee_estimates.dat` (periodic + shutdown dump) | `testnet3/` |
| Wallet | **OFF** in Pi build (`ENABLE_WALLET=OFF`); external KAT Lite wallet holds keys | — |

There is **no RocksDB** in KAT — the order's RocksDB checkpoint suggestion
does not apply. LevelDB has no online checkpoint API in Core's wrapper, so a
consistent snapshot requires quiescing the daemon (RPC `stop`, which runs
`FlushStateToDisk(ALWAYS)`) or an offline/paused copy. That is what
`kat_recovery.py` implements; it does not copy a live LevelDB blindly in
its default mode.

## Atomicity / crash behaviour (Core-inherited)

- Block acceptance: `ConnectBlock` applies UTXO changes to a cache;
  `FlushStateToDisk` writes coins + `DB_BEST_BLOCK` in one LevelDB
  `WriteBatch` (`CDBWrapper::WriteBatch`, optional sync). A crash therefore
  leaves chainstate at either the old or new best block, never a torn
  half-block UTXO set — *provided* the filesystem honours fsync (microSD
  wear/lying caches are the weak point; SSD strongly preferred).
- Block/undo files are written before the chainstate flush that references
  them; on restart Core replays/revalidates from the persisted best block
  and re-downloads anything missing. Interrupted sync resumes from headers/
  block index state automatically.
- Reorgs: `DisconnectBlock` applies undo data, then `ConnectBlock` on the
  new branch. Snapshots taken at height H remain valid artifacts even if a
  later reorg replaces H; restore + resync re-derives the canonical branch
  through katd validation. A snapshot is **not** a finality anchor.
- AssumeUTXO: `m_assumeutxo_data` is **empty**, checkpoints empty,
  `defaultAssumeValid` none. `dumptxoutset`/`loadtxoutset` RPCs exist in
  the tree but loadtxoutset will reject snapshots whose height/hash are not
  in chainparams — i.e. there is no usable UTXO-snapshot fast-sync today.
  Our snapshots are full datadir checkpoints instead (slower, trustless).
- Mining/consensus recovery: RandomX seed is genesis hash at every observed
  height (validated past h4096 in prior work); no extra persisted mining
  state. Miner must not resume until IBD clears and continuity at the
  snapshot height is verified — enforced in `RecoveryManager.wait_and_check`
  (`mining_safe` flag) and the KAT Lite miner's sync refusal.
- Finality: **none**. Probabilistic PoW only. Checkpoints in this system
  are recovery accelerators, never "finalized" state.

## Dangerous assumptions found

1. **Live sync is currently broken at the seed**: both Pis peer-connect
   (seed height ~4290) and send `getheaders`, but no headers reply has been
   observed; local height stays 0. Recovery tooling cannot fix a peer that
   does not serve headers — snapshots of a height-0 node are still useful
   for testing the pipeline, but real recovery value arrives once sync works.
2. **Consensus identity unproven**: reconstructed katd ≠ proven live katd
   (premine tranche rule, era mechanism, uncommitted diff). A snapshot
   restored into a different binary is only as valid as that binary's
   validation.
3. **Single seed/operator**: `testnet-seed.8ie8ieengine.xyz` /
   the single public seed is effectively the only header source; peer count ≠
   corroboration. `allow_peer_snapshot` defaults false and peer snapshots
   are not implemented — checksums prove integrity, not validity.
4. **microSD durability**: fsync on cheap cards + power loss can corrupt
   LevelDB despite Core's batching. Mitigations shipped: rolling snapshots
   (retain 3, never delete only valid), pre-restore backup, fallback to
   previous epoch. Hardware mitigation (USB SSD) remains operator action.
5. **No app WAL**: deterministic replay = katd resync. Any external replay
   log must pass `wal-check` continuity/duplicate rules before use.

## What was missing → implemented in this package

SnapshotManager + RecoveryManager (Python, stdlib), crash-safe publication
(temp → verify → fsync → atomic rename → atomic CURRENT), manifest with
schema/network/epoch/height/hash/muhash commitment/parent/timestamps/db
format/sizes/SHA-256/WAL boundary/validation/finality, retention + storage
limits, startup verification with fallback, restore with backup + rollback
on copy failure + duplicate-replay guard + continuity check + peer re-add,
watch daemon (1000 blocks / 6 h, role presets pi/desktop/cloud), systemd
units, installer, tests, benchmark. See REPORT.md.
