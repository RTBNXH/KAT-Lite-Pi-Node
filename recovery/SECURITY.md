# KAT Recovery — Security & Reliability Assessment (Phase 2)

> **Superseded note (2026-12-29):** statements below that the seed does
> not answer `getheaders` / height stays 0 are outdated. The seed answers;
> reconstructed katd rejected blocks because testnet `powLimit` was 256x
> too small. Fixed in katd fix3 (`node/katd/`); Pi nodes now sync and mine.

## Trust model
- **Consensus = katd only.** Recovery tooling never validates blocks, never
  introduces a parallel engine, and never lets a snapshot (local or peer)
  override katd validation on restore/resync.
- **Checksums/signatures = integrity/provenance, not validity.** A signed,
  checksum-valid peer snapshot can still be consensus-invalid; katd decides.
- **No finality.** Probabilistic PoW only. Checkpoints accelerate recovery;
  they are never "finalized" and must not be marketed as such.
- **READY gate:** continuity `getblockhash(snapshot_height)==manifest hash`
  AND IBD clear AND no peer tip disagreement. Anything else is
  RECOVERY_FAILED / not-ready, mining unsafe.

## Peer snapshot acquisition
- Default `allow_peer_snapshot=false`; downloads land in
  `snapshots/quarantine/` and stay there.
- Verification in quarantine: network, genesis, height/hash shape, state
  commitment present, per-artifact size+SHA-256, total size, artifact path
  traversal guard, HMAC-SHA256 signature against operator-trusted keys
  (required by default; untrusted key_id or bad signature rejected).
- Activation (explicit `--allow`) moves verified snapshot into `snapshots/`
  but **never moves CURRENT** automatically and never auto-restores it.

## Failure behaviour
- Corrupt CURRENT / multiple corrupt checkpoints: bounded fallback to
  earlier valid epoch, decision log records every rejection; last
  known-good is never overwritten before a replacement validates.
- Pinned checkpoints (`snapshots/PINNED`) survive pruning.
- DB lock held by unknown process: fail safe, datadir untouched.
- Network interruption: bounded exponential backoff + jitter, capped
  attempts, no connection storms, no repeated DB reconstruction.
- Repeated crashes during recovery: state/metrics persisted atomically;
  checkpoint untouched; next run resumes the state machine cleanly.
- Disk exhaustion: Phase 1 size/free-space guards refuse before copying;
  retention never deletes CURRENT, pinned, or the only valid checkpoint.

## Unresolved risks (honest)
1. **Seed does not answer `getheaders`** to the Pis — local headers/blocks
   stay 0, IBD never clears, so recovery correctly refuses READY and the
   miner correctly refuses. Header sync is the blocker for real resync
   value; Phase 2 makes that failure diagnosable, not magically fixed.
2. Reconstructed katd consensus identity vs live katd unproven.
3. Single-operator seed; peer disagreement detection is only as good as
   the tips fed to it (no independent second explorer/operator yet).
4. microSD fsync/power-loss corruption risk; USB SSD recommended.
5. HMAC peer-snapshot keys are operator-managed; no PKI/certificate
   system exists in KAT today. Treat key distribution as a manual,
   out-of-band operator decision.
6. Not yet installed/run on the actual Pis; Pi benchmarks are synthetic
   VM numbers until measured on your Pi hardware.
