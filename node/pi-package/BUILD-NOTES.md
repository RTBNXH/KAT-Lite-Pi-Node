# KAT Lite Pi Node — build notes (2027-01-02)

## What this package is

`katd` / `kat-cli` / `kat-miner` for Raspberry Pi (aarch64), built from
the operator's true KAT source tree (`build/core` — the KAT fork of
Bitcoin Core v29 with the RandomX PoW integration), **not** from the
reconstructed patch elsewhere in this repo. Same source as the shipped
x86-64 seed daemon (whose BuildID matches the local x86-64 build of
this tree).

## Build route

- Depends (tree's own system): `make HOST=aarch64-linux-gnu NO_QT=1
  NO_ZMQ=1 NO_UPNP=1 NO_NATPMP=1 NO_USDT=1` → boost, libevent, bdb,
  sqlite, randomx (vendored RandomX v1.2.3).
- Core: CMake, `--toolchain depends/aarch64-linux-gnu/toolchain.cmake`,
  Release, daemon+CLI only, wallet on (SQLite), BDB/ZMQ/tests/bench/
  GUI off, `-static-libgcc -static-libstdc++` (binaries depend only on
  libc/libm). Targets: `bitcoind`, `bitcoin-cli`, shipped renamed to
  `katd`, `kat-cli` (same convention as the desktop/seed packages).
- Miner: `kat-miner.cpp` (from the desktop package, v52) compiled
  against the aarch64 depends RandomX static lib.
- Compiler: Arm GNU Toolchain 13.3.Rel1 (GCC 13.3.1) with the triplet
  presented as `aarch64-linux-gnu`. (The build VM's apt was locked by a
  system replay for hours; the standalone toolchain was used instead.
  Same GCC version as the distribution cross compiler.)

## Source change made for this build

`depends/packages/randomx.mk`: pin `-DARCH_ID=$(host_arch)`.
RandomX selects its JIT sources from `ARCH_ID`, which it derives from
`CMAKE_SYSTEM_PROCESSOR`; the depends package build leaves that empty,
so it fell back to the build machine's arch and an aarch64 build tried
to assemble the x86 JIT (`jit_compiler_x86_static.S`: "unknown
pseudo-op .intel_syntax"). On native builds the pin equals what
auto-detection already yields — behaviour there is unchanged, and
RandomX hash output is identical across its arch implementations.

## Verification performed (build VM, 2027-01-02)

- `file`: all three binaries are `ELF 64-bit … ARM aarch64`.
- Dynamic deps: only `libm.so.6`, `libc.so.6`, `ld-linux-aarch64.so.1`.
  Highest required glibc symbol version: **GLIBC_2.38** → needs a
  current Raspberry Pi OS (trixie-based, glibc 2.41). Bookworm
  (glibc 2.36) will refuse the binaries; this is stated in
  README-FIRST.txt.
- QEMU (qemu-aarch64-static): `katd --version` and `kat-cli --version`
  run; `kat-miner --help` runs.
- **Full node smoke test under QEMU**, started exactly as the systemd
  unit starts it (`-datadir … -conf=…/kat.conf -daemon=0`):
  config accepted (chain=test, all three addnodes registered),
  RPC live on 19332, `getblockchaininfo` returned
  `"chain": "test"` with best block
  `00000000099973128de7aa365e79c0ef1493fd8f1e7ece02b0d7e3ed18f4d878`
  (the KAT genesis), and `stop` shut it down cleanly
  ("Shutdown: done"). Peer count was 0 in the sandbox (no real
  network egress) — real peer connections are proven only on the Pi.
- Two config traps were caught by this testing and fixed in the
  shipped `kat.conf`: (1) network-specific settings must sit under
  the `[test]` section or the node refuses to start; (2) the
  daemon's built-in default config name is `bitcoin.conf`, which is
  why the service always passes `-conf` explicitly.

## Not yet proven

- Running on real Pi hardware (first boot, sync against the live
  seeds, systemd autostart after a power cut) — that is DeWayn's
  first install.
- Mining on the Pi (kat-miner is included and starts standalone;
  it was not run against a live node here).

## Logs

Full build logs are kept with the build record:
depends (6 runs — apt lock contention, a VM restart, the RandomX
ARCH_ID failure and the stale-stamp failure are all in the early
logs), CMake configure, and the core build (the -j2 run was
abandoned at 42% after its compilers stalled in swap thrash on the
shared VM; the build was completed at -j1 with compiler temp files
on disk).
