# Operator Guide — KAT Node Updates

You are in control. The node **never** installs an update by itself.

When an update is available you see: installed vs available version, release
date, classification (**security / bugfix / consensus / optional**), release
notes, migrations, and whether operator action is required.

Choices:
- **Install Update** — only after you explicitly accept (`--yes` / wallet
  confirm). Package is signature- and hash-verified, staged separately,
  previous version kept, node restarted and health-checked (RPC/peers/sync).
  Failure = automatic rollback to the previous known-good version.
  Wallet keys, config, chain data, and mining settings in `~/.kat` are
  preserved untouched.
- **View GitHub Release** — manual download/review/install from the official
  repo (link appears only once `official_repo_url` is configured).
- **Remind Me Later** — dismiss for 24h (configurable); nothing installs later.
- **Skip This Version** — no more notices for that version; newer ones still check.
- **Decline** — same suppression, recorded as declined.
- **Disable checking** — `disable-check`; node runs normally.

Consensus-critical updates are flagged loudly. Installing software does not
by itself activate consensus changes — follow the release's activation
requirements. Database migrations require `--allow-migration`; take a
Phase 1/2 snapshot first (`kat-node-recovery`).

If the release endpoint is down, checking fails soft and the node keeps
running. Unsigned/tampered/wrong-network/wrong-platform/downgrade packages
are rejected with a clear error.
