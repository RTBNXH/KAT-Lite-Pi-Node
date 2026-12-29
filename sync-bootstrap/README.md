# KAT sync bootstrap (diagnostic / fallback)

Normal sync works with katd fix3 or later (`../node/katd/`) — you should
not need this tool. It remains as a diagnostic and fallback:

- `probe` — P2P handshake against the public seed with several version
  message variants; reports whether `headers` / raw block 1 come back.
- `sync` — verifies the gateway header chain (SHA256d header hash, prev
  continuity, subsidy/premine amount), fetches raw blocks from the seed
  via P2P `getdata` (`MSG_WITNESS_BLOCK`), and submits them in height
  order to your local katd via `submitblock` RPC. katd itself validates
  RandomX/premine/scripts — nothing is trusted blindly. No transactions
  are created.

Historical note: this was built when Pi nodes stayed at height 0. The
root cause turned out to be local, not the seed: reconstructed katd's
testnet `powLimit` was 256x too small, so every block failed
"proof of work target out of range" before RandomX ran. Fix3 corrects
it; see `../node/katd/README.md`.

## Run on your Pi

```bash
cd ~/KAT-Lite-Pi-Node/sync-bootstrap
python3 kat_bootstrap.py probe --variant all
python3 kat_bootstrap.py sync   # resumable, cache ~/.kat-bootstrap-cache.json
~/kat-cli -datadir=$HOME/.kat -chain=test getblockcount
```

Gateway pacing defaults to 0.55s/block (~109/min, under the ~120/min
read limit); a first full fetch takes a while, cached reruns are fast.
Respect gateway rate limits — do not lower the pace to evade them.
