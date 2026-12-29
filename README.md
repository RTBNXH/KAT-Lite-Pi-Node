<p align="center">
  <img src="assets/kat-emblem.svg" alt="KAT panther emblem" width="220">
</p>

<h1 align="center">KAT Lite Pi Node</h1>

> **Status — 2026-12-29:** KAT testnet is live; check current height/peers at https://gateway.8ie8ieengine.xyz/api/status and explore at https://8ie8ieengine.xyz. Testnet KAT has no value. KAT mainnet is NOT live and remains NO-GO until independent review. CPU-only RandomX; AuxPoW inert; 12.375 KAT/block; 150-second target. Build functional technology that lasts.


<p align="center">
  Run a KAT testnet node, lite wallet and RandomX miner on a Raspberry Pi.
</p>

> **TESTNET ONLY.** KAT mainnet is not live and testnet KAT has no
> market value. Never send real funds to `tkat1…` addresses, never
> reuse a seed phrase or password from anywhere else here, and never
> type a seed phrase into a website, chat or issue. This software is
> unaudited and provided as-is for testnet experimentation.

## What's in here

| Directory | What it is |
|---|---|
| [`wallet/`](wallet/) | KAT Lite desktop wallet (Python/Tkinter, Bytecoin-style): Overview / Send / Transactions / Contacts / Node / Miner, panther emblem logo + desktop/app icon, encrypted local vault, real RandomX miner (~5 H/s on a Pi). |
| [`node/katd/`](node/katd/) | Reconstructed ARM64 `katd`/`kat-cli` for Pi: full patch vs Bitcoin Core v29, fix3 (powLimit sync fix), config example, release-binary hashes + installer. Binaries ship via GitHub Releases, not git. |
| [`recovery/`](recovery/) | Crash-safe snapshot checkpoints + automated recovery state machine for the node datadir. Snapshots accelerate recovery; they do not finalize anything (probabilistic PoW). |
| [`update/`](update/) | Opt-in node update/release management: notify → verify signature/hash → ask permission → stage → install → health-check → roll back on failure. No silent or forced updates, no telemetry. |
| [`sync-bootstrap/`](sync-bootstrap/) | Diagnostic/fallback sync tool (seed probe + gateway-verified block relay). Normal sync works with katd fix3; you should not need this. |
| [`assets/`](assets/) | KAT panther emblem logo (512px + 256px). Wallet icon sizes live in `wallet/assets/`. |

Proven on real Pi hardware: node syncs to the live testnet tip
(`initialblockdownload: false`), wallet GUI runs with the emblem
logo/desktop shortcut, and the miner has mined blocks accepted by
the live chain. Consensus parameters are reconstructed from public
chain evidence; identity versus the operator's live daemon source
remains unproven — see [`node/katd/README.md`](node/katd/README.md).

## Install on a Raspberry Pi

You need: a Pi running 64-bit Raspberry Pi OS (aarch64) with a
desktop (for the wallet GUI; the node itself is headless), network
access, and a few GB of free storage (USB SSD preferred over
microSD for the datadir).

```bash
git clone https://github.com/RTBNXH/KAT-Lite-Pi-Node.git
cd KAT-Lite-Pi-Node
```

### 1. Node (katd)

Download `katd` + `kat-cli` (ARM64, fix3 or later) from this repo's
**GitHub Releases** into `node/katd/`, verify hashes, install:

```bash
cd node/katd
sha256sum -c SHA256SUMS        # must report OK for katd and kat-cli
mkdir -p ~/.kat && cp kat.conf.example ~/.kat/kat.conf
bash install.sh                # backs up old binaries, keeps ~/.kat
~/kat-cli -datadir=$HOME/.kat -chain=test getblockchaininfo
```

First sync validates every header with RandomX and takes several
minutes on a Pi. After any restart, "Loading block index…"
validation also takes minutes — **do not restart katd again while
it is loading**. RPC binds to `127.0.0.1` only; never expose it to
your LAN or the internet. For autostart, run katd under a systemd
unit (`Restart=always`) as your normal user.

### 2. Wallet + miner

```bash
cd ../../wallet
bash install-pi.sh   # python3-tk, nodejs, librandomx; desktop shortcut + autostart
python3 kat_lite_wallet.py
```

Create a wallet in **Overview** — the seed is shown **once**; write
it on paper and store it offline. Losing seed + password loses the
wallet. The vault is encrypted locally (`~/.kat-lite-wallet/`,
mode 600) and never leaves your Pi. Balance/send/transactions read
the public gateway indexer; Node/Miner talk to your local katd RPC.
Mining pays the coinbase (12.375 testnet KAT + fees, matures after
100 blocks) to your wallet address; the miner refuses to run until
the node is synced instead of fake-mining.

### 3. Recovery snapshots (optional, after first sync)

```bash
cd ../recovery && bash install.sh
python3 kat_recovery.py --config config.json create
python3 kat_recovery.py --config config.json list
```

> Do **not** enable the recovery watch daemon during initial sync or
> header validation — snapshot creation stops/restarts katd and will
> interrupt it. Enable it only once fully synced, and expect brief
> planned downtime per snapshot. Wallets/keys are never included in
> snapshots.

### 4. Opt-in updates (optional)

```bash
cd ../update && bash install.sh
python3 kat_update.py --config config.json check   # notify only
```

Updates are never installed silently: you review, verify
(signature + SHA-256 + compatibility) and explicitly accept, or
decline and keep running. See [`update/OPERATOR.md`](update/OPERATOR.md).

## Security

- Testnet only, unaudited, single public seed/gateway operator —
  treat balances shown via the gateway as indexer claims, and your
  local node's view as the stronger signal.
- Your seed phrase and wallet password exist only on your Pi
  (encrypted vault) and your paper backup. Nobody legitimate will
  ever ask for them.
- Verify release binary hashes (`node/katd/SHA256SUMS`) before
  installing; prefer building from `katd-reconstructed.patch` if
  you don't trust prebuilt binaries.
- Keep RPC on loopback, keep your Pi OS updated, and don't port-
  forward anything except optionally P2P 19333 if you want inbound
  peers.
- Found a vulnerability? See [`SECURITY.md`](SECURITY.md) — please
  don't open a public issue with exploit details or any secrets.

## Tests (offline, no broadcast)

```bash
python3 wallet/tests/test_miner.py
python3 wallet/tests/test_rpc.py
python3 recovery/tests/test_recovery.py
python3 recovery/tests/test_phase2.py
python3 update/tests/test_update.py
python3 sync-bootstrap/tests/test_bootstrap.py
```

## License

No license has been chosen yet — all rights reserved by the
repository owner until a `LICENSE` file is added. The katd patch
applies to Bitcoin Core (MIT-licensed upstream); RandomX is
BSD-3-Clause. If you want to reuse this code, ask first.
