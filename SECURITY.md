# Security policy

KAT Lite Pi Node is **testnet-only, unaudited** software. Testnet
coins have no value; do not use these tools with real funds, and do
not reuse seed phrases or passwords from any other wallet.

## Reporting a vulnerability

Please report security issues privately to the repository owner
(GitHub: use the repository's private vulnerability reporting if
enabled, otherwise contact the owner directly) instead of opening a
public issue. Include steps to reproduce and affected component
(`wallet/`, `node/katd/`, `recovery/`, `update/`, `sync-bootstrap/`).

**Never include** seed phrases, private keys, wallet passwords, RPC
cookies, vault files, or personal information in a report, issue or
pull request. Redact them; a report never needs them.

## Operator safety basics

- Verify SHA-256 hashes of release binaries before installing
  (`node/katd/SHA256SUMS`), or build katd from the included patch.
- Keep katd RPC bound to `127.0.0.1`; never expose it to a LAN or
  the internet.
- Back up your wallet seed on paper, offline. The encrypted vault
  (`~/.kat-lite-wallet/vault.json`) plus password is not a backup.
- Updates are opt-in and signature/hash-verified; never install an
  unsigned or hash-mismatched package.
- Recovery snapshots never contain wallets/keys and do not provide
  finality; katd consensus validation is the only source of truth.
