# KAT Lite v2 — Pi Desktop Wallet (TESTNET ONLY)

Bytecoin-style lite wallet for the Raspberry Pi KAT nodes: top bar with the
panther emblem logo (`assets/kat-emblem*.png`, also window/app/desktop icon),
wallet address + copy, total balance; left sidebar **Overview / Assets / Send /
Transactions / Contacts / Node / Miner**; bottom status bar with sync state,
top block height and time. Mainnet is not live and KAT has no market — never
send real funds to these addresses.

**No lag:** all RPC, gateway, helper and mining work runs in worker threads;
the UI thread only drains a queue via `after()` and repaints labels. Node
polls every 5s, balance every 30s, results cached, duplicate polls deduped.

## Files
- `kat_lite_wallet.py` — GUI (Python 3 + Tkinter, no pip deps)
- `miner.py` — real external miner: `getblocktemplate` → coinbase to your
  address → RandomX via ctypes `librandomx` → `submitblock`
- `helper.mjs` — Node helper: wallet generate/create/import/unlock, balance,
  activity, classified-UTXO fetch, sign-only (GUI broadcasts via local
  katd). Secrets pass on stdin only, never argv/logs.
- `wallet_core.py` — pure safety helpers: atomic 0600 vault IO + backup,
  corrupt-vault hard error, Decimal amount parsing, new-password policy,
  3-position seed confirmation, local-RPC/classification UTXO cross-check.
- `lib/kat.mjs`, `lib/gateway.mjs`, `lib/bip39-english.txt` — clean-room
  BIP39/32/86/340/341 signing, AES-GCM vault, protected-UTXO exclusion
  (Katordinal/KatRune/domain/Rare KAT/push-envelope/unclassified,
  classification evidence required — flag-stripped fails closed).
- `assets/kat-emblem*.png` — panther emblem: top-bar logo, window icon,
  hicolor app icon, desktop shortcut + autostart `Icon=`.
- `install-pi.sh` — installs `python3-tk`, `nodejs`, `librandomx-dev`;
  desktop menu entry, `~/Desktop/KAT-Lite-Wallet.desktop` shortcut,
  autostart on desktop login.
- `tests/test_miner.py` — offline miner tests (mock template, easy target).
- Transactions show block time in local timezone (local katd
  `getblockhash`→`getblock.time`, gateway `/tx` blockTime labeled
  fallback), signed amount KAT + Katoshi, coinbase maturity
  (immature <100 conf), faucet/send/receive kinds (KAT-2026-064).
  Top bar stacks/wraps and the window fits the Pi screen so the full
  balance/address stay visible at small resolutions (KAT-2026-065).

Local data in `~/.kat-lite-wallet/`: `vault.json` (AES-GCM, mode 600 from
creation, atomic write + fsync; previous vault kept as `vault.json.bak`),
`contacts.json`, `sent-log.json`. A corrupt vault is a hard error and is
never overwritten by create/import.

## Install on a Pi
Replace `<PI_USER>` / `<PI_IP>` with your Pi login and address. From your PC:

```powershell
scp -r wallet <PI_USER>@<PI_IP>:~/kat-pi-wallet
```

On the Pi (SSH prompt):

```bash
cd ~/kat-pi-wallet && bash install-pi.sh
python3 ~/kat-pi-wallet/kat_lite_wallet.py   # needs desktop/VNC display
```

From SSH, launch onto the Pi desktop:
`DISPLAY=:0 nohup python3 ~/kat-pi-wallet/kat_lite_wallet.py >/tmp/katlite.log 2>&1 &`
then view via VNC/TV. Wallet GUI autostarts on desktop login after install;
katd autostarts via systemd.

## Use
- **Overview** — create/import/unlock wallet. Create: seed shown ONCE,
  "I've saved these" hides it, confirm exactly 3 random word positions,
  then password (min 12 chars for a new wallet) — nothing is saved before
  confirmation passes. Import entry is masked. Balance/UTXOs come from
  the **local katd UTXO set** (`scantxoutset`); the gateway is only a
  labeled fallback when katd is unreachable.
- **Assets** — inventory cards for **KAT, KATRUNES, Katordinals, KATLAS
  plots, Characters, Domains (.kat/.kom/.rom/.8ie)**, derived only from
  the local katd UTXO set ∩ gateway classification for the same
  outpoints. Missing local/classification data, unclassified UTXOs, or
  unrecognized asset shapes show **UNKNOWN** (counts become lower
  bounds), never a fake zero. KatRune amounts show raw units with
  divisibility UNKNOWN when classification carries no divisibility.
  Protected/UNKNOWN UTXOs are listed as warnings. (Display renames only:
  KATRUNES/KatRune and **Rare KATs** (unit: Katoshi; fee rate
  Katoshi/vB — never sat/vB or KAT/vB on KAT surfaces; Bitcoin views
  keep sat). Gateway JSON fields `runes`/`runeBalances`/`runeId` and
  `rareSat`/`rareSats`/`rare_sat` aliases and protocol encoding are
  unchanged.)
- **Send** — pick an **asset** first (KAT / KATRUNES / Katordinals /
  KATLAS plots / Characters / Domains), then a contact or paste
  `tkat1p…`, amount in KAT (1 KAT = 100,000,000 Katoshi, Decimal-parsed
  to integer Katoshi), fee rate (default 1 Katoshi/vB, ~10 for fast),
  confirm, password to sign. Only plain KAT has a verified signing path
  in this wallet: selecting any other asset — or supplying a PSBT —
  blocks **fail-closed** before the witness probe/password/signing,
  because no verified KatRune/Katordinal/KATLAS/character/domain
  transfer or PSBT builder exists here yet; protected UTXOs stay
  untouched. Spendable UTXOs = local katd UTXO set ∩
  gateway-classified UTXOs with explicit classification evidence and no
  protection flag (Katordinal/KatRune/domain/Rare KAT/push-envelope/
  unclassified excluded locally, fail-closed). Signs locally and
  broadcasts via **local katd `sendrawtransaction`** — no gateway
  broadcast fallback. Before confirm/signing, Send fresh-probes all three
  gateways and blocks with a named reason unless the primary agrees and
  both RAK witnesses verify (fail-closed witness gate retained; see
  `gateways.py`).
- **Transactions** — gateway address activity merged with the local sent log.
- **Contacts** — local JSON address book; add/delete, double-click to send.
- **Node** — local katd RPC (`127.0.0.1:19332`, cookie
  `~/.kat/testnet3/.cookie`): blocks/headers/peers/difficulty, systemd
  enabled/active, Start/Stop/Restart (`pkexec systemctl … katd`).
  Node panel also shows a gateway list (gateway1 AWS primary unsigned,
  gateway2/3 RAK Pi witnesses, degraded parity) with
  height/peers/indexer lag/source, witness VERIFIED/UNVERIFIED state, a
  disagreement warning, and the value-transfer AUTHORIZED/BLOCKED line
  that gates Send; it never changes which gateway balance/send uses. Amounts display in KAT/Katoshi
  (1 KAT = 100,000,000 Katoshi; fee rate Katoshi/vB).
- **Miner** — threads 1–4, measured hashrate/hashes/blocks, log console.
  Coinbase (12.375 KAT subsidy + fees) pays your wallet address; matures
  after 100 blocks.

## Miner: proven on Pi
In the reconstructed katd source (`node/katd/katd-reconstructed.patch`):
`getblocktemplate`, `submitblock`, `generatetoaddress` and `getmininginfo`
all exist and are **not** wallet RPCs — the wallet-OFF build does not block
them. Header sync was fixed in katd fix3 (testnet `powLimit` was 256x too
small — one extra zero — so every block failed "target out of range" before
RandomX ran). A Pi node then synced to the live tip (IBD false).

**Mining proven on a Raspberry Pi:** three consecutive blocks mined by this wallet (~5 H/s) were accepted by katd (coinbase 12.375 KAT each, matures after 100 blocks). Genesis RandomX seed is therefore proven past
h4096 — no more seed-epoch UNKNOWN warning.

v2 miner matches consensus exactly: PoW =
`RandomX(genesis-seed, 80-byte header)` light mode, valid iff
`int.from_bytes(hash,'little') <= target(bits)`. If the node is not synced
(headers 0 / IBD) or `librandomx` is missing, the miner refuses honestly
instead of fake-mining.

RPC note: katd returns HTTP 500 with a JSON-RPC error body while loading
(e.g. code -28 "Loading block index…" — header validation after a restart
can take several minutes on Pi). The wallet parses that body and shows the
real state instead of bare "HTTP Error 500", and re-reads the RPC cookie on
every call (katd rewrites it each restart; stale cookie = 401, retried once
with the fresh cookie). Do not restart katd again while it is loading.

## Honest limits
- Balance and broadcast use local katd RPC. Send still depends on the
  gateway for UTXO classification evidence and the witness gate: with
  gateway1 down, balance works locally but sends block fail-closed
  (honest label, no false success) — full redundancy is NOT claimed.
  Transactions/activity still use the gateway indexer.
- **Pi hashrate is low** (~5 H/s observed) — block odds vary with network
  difficulty. Hashrate shown is measured, never faked.
- Consensus identity of reconstructed katd (premine, era bits) is still
  reconstructed/unproven against live source, though Pi sync + mining
  are proven against the live chain.
- Single address per wallet (BIP86 account 0 index 0), no
  Katordinal/KatRune/KATLAS/character/domain sending yet (selector
  present, transfers block fail-closed; protected UTXOs excluded,
  never spent), no PSBT signing, no fee estimation beyond typed
  Katoshi/vB. Asset inventory is display-only and UNKNOWN-labeled
  when classification is incomplete. **Hardware verification (HV)
  pending:** the Assets/Send selector build has not yet been run on
  a physical Pi — offline tests only.
- Losing seed + password = losing the wallet. Testnet coins only.

## Offline tests (no network, no broadcast)
```bash
cd ~/kat-pi-wallet
python3 -m py_compile kat_lite_wallet.py miner.py
bash -n install-pi.sh && node --check helper.mjs
python3 tests/test_gateways.py  # mock gateway list, no network
python3 tests/test_miner.py   # mock template; real RandomX if librandomx present
python3 tests/test_rpc.py     # HTTP500 body parsing, cookie refresh, loading text
python3 tests/test_wallet_core.py  # vault IO/corrupt/Decimal/confirm/cross-check
python3 tests/test_assets.py       # KATRUNES inventory cards/UNKNOWN/selector fail-closed
node tests/test_coin_selection.mjs # rare/push/unclassified fail-closed
node tests/test_activity.mjs       # gateway deltaSat/label/coinbase mapping (064)
echo '{"cmd":"create","password":"test-fixture-password"}' | node helper.mjs  # throwaway test wallet only
```
