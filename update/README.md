# KAT Phase 2.5 — Node Update & Release Management

**Notify. Verify. Ask permission. Stage. Install. Validate. Roll back.**
Opt-in only: no silent installs, no forced upgrades, no telemetry, no account.
Declining keeps the node running normally and stops nagging for that version.

## Components (`kat_update.py`, stdlib Python)
ReleaseChecker · NotificationManager · ReleaseManifest · SignatureVerifier
(Ed25519 pure-Python RFC 8032, or HMAC-SHA256 operator key; SHA-256 package
integrity) · UpdateDownloader (https-only, resume `.part`, disk guard) ·
CompatibilityChecker (platform/network/min-version/downgrade/migrations) ·
UpdateInstaller (stage separate → preserve known-good → graceful stop →
atomic symlink switch → restart; `~/.kat` wallet/config/chain never touched) ·
HealthMonitor (RPC blocks/headers/peers) · RollbackManager (auto on failure).

## Operator quick start (Pi, desktop, cloud)
```bash
cd ~/KAT-Lite-Pi-Node/update && bash install.sh
# edit config.json: manifest_url, trusted_ed25519_pubkey_hex,
# official_repo_url is preset to this repo; set manifest_url + key to enable checks
python3 kat_update.py --config config.json check          # notify only
python3 kat_update.py --config config.json status
python3 kat_update.py --config config.json accept-install        # review, refuses
python3 kat_update.py --config config.json accept-install --yes  # explicit consent
python3 kat_update.py --config config.json decline --version 1.1.0
python3 kat_update.py --config config.json remind-later --hours 24
python3 kat_update.py --config config.json skip-version --version 1.1.0
python3 kat_update.py --config config.json disable-check
python3 kat_update.py --config config.json manual-link
python3 kat_update.py --config config.json rollback
```
Manual path: download package+manifest from the official GitHub release, then
`accept-install --yes --manifest manifest.json --package kat-<ver>.tar.gz`
(signature/hash/compatibility still verified).

Systemd timer runs `check` daily — notification only, never installs.
KAT Lite wallet: see `WALLET_INTEGRATION.md` / `wallet_hook.py`.

See `OPERATOR.md`, `DEVELOPER_RELEASE.md`, `SECURITY.md`, `REPORT.md`.
