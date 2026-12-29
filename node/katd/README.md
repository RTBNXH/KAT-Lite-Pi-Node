# katd for Raspberry Pi (ARM64) — reconstructed + fix3

Reconstructed KAT testnet daemon (`katd` / `kat-cli`, Bitcoin Core v29
fork, RandomX PoW, Taproot, P2P 19333, RPC 19332 loopback) for
64-bit Raspberry Pi OS (aarch64). Testnet only — mainnet is not live
and testnet KAT has no market value.

**Binaries are not committed to this repo.** Download `katd` and
`kat-cli` from this repository's GitHub Releases (or build from the
patch below), place them next to `install.sh`, and verify hashes
before installing:

```bash
sha256sum -c SHA256SUMS   # katd / kat-cli entries must match the release
bash install.sh           # backs up ~/katd, ~/kat-cli; datadir ~/.kat preserved
```

Expected SHA-256 for the fix3 ARM64 release binaries:

```
84993a1ee08b2ebf1aacda7ee4f0eddd938eb3628674f74160f006c0a2c148f1  katd
deb1c65efccc26960c68cd7e23811954de4fb413c0124cefdbf26591242f9067  kat-cli
```

Only install binaries whose hashes match a release you trust. If you
build your own, your hashes will differ — that is expected; verify by
building from the patch instead.

## What fix3 fixes

1. **powLimit (root cause of height-0 sync):** testnet `powLimit` hex
   had one extra leading zero (`0000ffff…` instead of `00ffff00…`, the
   exact expansion of compact `0x2000ffff`), making it 256x too small.
   Every live block failed `high-hash, proof of work target out of
   range` before RandomX ever ran, so headers/blocks stayed at 0.
2. **Height-0 peer hijack:** initial `getheaders` is only sent to a
   peer ahead of our best header; an empty headers reply releases the
   initial-sync slot instead of pinning it until timeout.
3. **Mining template PoW check:** `getblocktemplate` /
   `generatetoaddress` no longer RandomX-check the unmined template
   (`fCheckPOW` is honoured); peer header/block acceptance still does
   full RandomX validation.
4. **RandomX known-answer self-test:** on first use, flag combinations
   are probed against the live block-1 vector; the first passing set
   wins and is logged (`KAT RandomX: known-answer test passed …`).
   Fail-closed if none pass.

`katd-reconstructed.patch` is the full patch against Bitcoin Core
v29 (14 files) including all of the above. Consensus parameters
(genesis, magic `KATt`, subsidy 12.375, halving 840k, premine
tranches, DigiShield, era bits, genesis RandomX seed) are
reconstructed from public chain evidence — sync and Pi mining are
proven against the live testnet, but consensus identity versus the
operator's live source remains unproven. Probabilistic PoW, no
finality.

## Configure + run

Copy `kat.conf.example` to `~/.kat/kat.conf` (RPC stays on loopback —
never expose RPC to your LAN/internet), then run under systemd or:

```bash
~/katd -datadir=$HOME/.kat -chain=test -daemon -v2transport=0 \
  -addnode=testnet-seed.8ie8ieengine.xyz:19333
~/kat-cli -datadir=$HOME/.kat -chain=test getblockchaininfo
```

First sync validates every header with RandomX and can take several
minutes on a Pi; after any restart, "Loading block index…" validation
also takes minutes — do not restart katd again while it loads.
Verify: `grep -a "KAT PoW\|KAT RandomX" ~/.kat/testnet3/debug.log`
shows target-range + known-answer passed, and block count climbs to
the live tip with `initialblockdownload: false`.

Rollback: `sudo systemctl stop katd`, restore `~/katd.bak-<timestamp>`
to `~/katd`, `sudo systemctl restart katd`. Datadir is never deleted
by the installer.
