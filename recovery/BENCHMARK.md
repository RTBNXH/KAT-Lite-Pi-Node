# Snapshot benchmark (2026-12-28)

Synthetic datadir (random blocks + chainstate files), fake RPC tip h4290,
create = copy + SHA-256 + fsync + manifest + verify-temp + atomic publish;
verify = full SHA-256 re-check. Build VM x86_64, 4 CPU, Python 3.12.

| Datadir | Create | Verify |
|---|---|---|
| 1 MiB blocks + 1 MiB chainstate (2 MiB) | 0.01 s | 0.00 s |
| 10 MiB + 2 MiB (12 MiB) | 0.04 s | 0.02 s |
| 50 MiB + 10 MiB (60 MiB) | 0.19 s | 0.08 s |

Caveats: VM overlay fsync is cheap; Raspberry Pi microSD will be far slower
and is the real bottleneck (expect minutes at multi-GB datadir, seconds at
current testnet size ~4.3k blocks). Real katd datadir benchmark on Pi:

```bash
time python3 kat_recovery.py --config config.json create
time python3 kat_recovery.py --config config.json verify
du -sh ~/.kat/testnet3 ~/.kat/snapshots
```

x86 katd in the build tree could not run in this VM (missing
libevent_extra shared library), so no live-daemon benchmark was claimed.
Snapshot downtime in rpc-stop mode = stop + copy + restart; at current
testnet size that is dominated by katd shutdown/startup, not copying.
Storage overhead: retain 3 × datadir chain data (blocks+chainstate+indexes).

## Phase 2 recovery timing (synthetic VM, 60MiB datadir)
- snapshot create 0.233s, verify 0.081s
- recover state machine to READY 0.086s (discovery 0.0003s,
  validation 0.0793s, DB check 0.0001s), peak RSS ~25MB
- Pi microSD/SSD numbers must be measured on your hardware after install.
