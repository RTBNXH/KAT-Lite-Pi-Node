# Phase 2.5 Implementation Report

Delivered as the `update/` directory in this repo. No consensus/network changes, no
hardcoded GitHub repo (`official_repo_url` empty placeholder).

Implemented: ReleaseChecker, NotificationManager (decline/skip/remind/disable
suppression), ReleaseManifest (all directive fields), SignatureVerifier
(Ed25519 + HMAC-SHA256 + SHA-256), UpdateDownloader (https-only, resume,
retries, disk guard), CompatibilityChecker (platform/network/min-version/
downgrade/migrations), UpdateInstaller (stage/backup/atomic switch/preserve
`~/.kat`), HealthMonitor (RPC/peers/sync), RollbackManager (auto + manual),
CLI check/notify/status/accept-install/decline/remind-later/skip-version/
disable-check/manual-link/rollback, systemd check-only daily timer,
install script (Pi/desktop/cloud), KAT Lite wallet hook + integration doc,
developer keygen/sign tool, operator + developer docs.

Tests: 21/21 pass — Ed25519 roundtrip/tamper, invalid signature, unsigned
refusal, modified package, malicious http endpoint, network outage,
unsupported platform, network mismatch, downgrade, DB migration opt-in,
decline/skip/remind suppression, manual link only when configured, disabled
check, install preserves datadir + keeps previous, failed restart rollback,
manual rollback, disk-full, interrupted/truncated download, unsafe archive
path, permissions failure, CLI refuses without --yes then installs with it.

Honest limits: no manifest endpoint/signing key is configured yet — system is
inert (check fails soft, manual-link reports unconfigured) until the operator configures manifest hosting + a release signing key
(the official repo is this repository).
Not yet
installed on a Pi node. Wallet banner hook provided,
not yet merged into kat_lite_wallet.py GUI. Consensus-identity limits unchanged
(header sync itself is fixed by katd fix3, `node/katd/`); health check will report sync state
honestly and rollback if RPC/peers fail.
