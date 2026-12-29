# Developer Release Procedure — KAT

1. **Keygen once** (offline machine):
   `python3 tools/sign_release.py keygen --out release-key.json`
   Keep `seed_hex` secret/offline. Publish `public_key_hex` for operators to
   put in `trusted_ed25519_pubkey_hex`. (Alternative: HMAC operator key file.)
2. **Build per-platform packages** `kat-<version>-<platform>.tar.gz`
   containing `katd` (+ `kat-cli`) at archive root. Platforms:
   `linux-aarch64` (Pi), `linux-x86_64` (desktop/cloud).
3. **Write manifest** with all fields: version, channel, network
   (`kat-testnet`), platforms, release_date, package_url (https),
   package_sha256, signature, min_version, classification
   (security|bugfix|consensus|optional), migrations [], release_notes,
   operator_action_required.
4. **Sign**: `python3 tools/sign_release.py sign --key release-key.json
   --manifest manifest.json --package kat-<version>-<platform>.tar.gz`
5. **Publish** package + manifest over HTTPS and as GitHub release assets
   (tag `v<version>`); set operators' `manifest_url` to the manifest and
   `official_repo_url` to the repo once supplied.
6. **Consensus releases**: classification `consensus`, document activation
   height/rules and required operator action in release_notes; never rely on
   the updater to activate protocol changes.
7. **Test** on a Pi node first: check → review → accept-install --yes →
   health OK; then rollback drill. Keep previous version available.
