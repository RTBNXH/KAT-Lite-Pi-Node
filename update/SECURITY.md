# Security — Phase 2.5 Update System

- **Opt-in only**: `accept-install` without `--yes` prints the review and
  refuses (exit 2). Timer/wallet hooks can only check/notify.
- **Signatures**: Ed25519 (pure-Python RFC 8032 verify; developer sign tool
  included) over canonical manifest JSON, or HMAC-SHA256 operator key.
  `require_signature=true` default: no trusted key configured = refuse.
  HTTPS alone is never trusted; manifest/package URLs must be https
  (file:// allowed only for local/manual testing).
- **Integrity**: SHA-256 package hash checked after download and before install.
- **Compatibility**: platform, network identity, min_version, downgrade block,
  migration opt-in (`--allow-migration`).
- **Safe install**: staged in `~/kat-node-versions/kat-<ver>`, known-good
  preserved, atomic symlink activation, `~/.kat` (wallet/config/chain)
  untouched and refused if inside install root, archive path-traversal and
  link entries rejected, disk-space guard, resumable `.part` downloads.
- **Rollback**: health check (RPC blocks/headers/peers) after restart;
  failure restores previous version automatically. Previous version is
  never deleted by the updater.
- **No telemetry/accounts**; state is a local JSON file (declined/skipped/
  remind-after suppress repeat nagging).
- Risks: pure-Python Ed25519 is not constant-time (verify-side public data;
  sign only on offline dev machine); key compromise = release compromise
  (keep seed offline, rotate via config); seed/header-sync and consensus
  identity limits from Phase 1/2 still apply — updater does not fix sync.
