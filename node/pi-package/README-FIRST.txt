KAT LITE PI NODE — READ THIS FIRST
==================================
Testnet only. Testnet KAT has no value. KAT mainnet is NOT live.

WHAT YOU NEED
-------------
A Raspberry Pi running the CURRENT 64-bit Raspberry Pi OS (the
release based on Debian trixie — if you're flashing a fresh card with
the latest image from raspberrypi.com, you're set). The programs need
glibc 2.38 or newer; the older Bookworm-based OS (glibc 2.36) will
refuse to run them with a "GLIBC_2.38 not found" error. Check with:
    ldd --version     (first line must say 2.38 or higher)

WHAT THIS IS
------------
A full KAT testnet node for a Raspberry Pi (64-bit Raspberry Pi OS).
It connects to the network, validates every block itself with RandomX,
relays blocks to other nodes, and comes back BY ITSELF after a power
cut. It holds NO wallet and NO keys — there is nothing on the Pi worth
stealing. Your coins never live here.

WHAT'S IN THE FOLDER
--------------------
  bin/katd              the node program (ARM64, built from the KAT source)
  bin/kat-cli           the node's remote control (status checks)
  bin/kat-miner         optional CPU miner (does NOT start by itself)
  kat.conf              the node settings (testnet, the 3 public seeds)
  kat-pi-node.service   the autostart service definition
  install.sh            the installer — one command, below
  status.sh             run any time to see height / peers / sync state
  miner/src/            the miner source code (transparency)
  SHA256SUMS            fingerprints of the shipped files — check them

INSTALL (ON THE PI)
-------------------
1. Copy this whole folder to the Pi (USB stick or scp), then open a
   terminal in the folder.
2. Run:
       bash install.sh
   It checks the file hashes, installs the programs into
   ~/kat-pi-node, writes the config to ~/kat-node (never overwriting
   yours if one is already there), and sets up + starts the
   autostart service. It asks for sudo once, for the service.

That's it. The node starts syncing on its own, at every boot, forever,
until you stop it.

CHECK IT'S SYNCING
------------------
    ~/kat-pi-node/status.sh     (or: bash status.sh from this folder)
You want to see the height climbing toward the network tip (check the
tip at https://gateway.8ie8ieengine.xyz/api/status) and peers above 0.
First sync validates every header with RandomX and takes a while on a
Pi — tens of minutes is normal, and "Loading block index…" after any
restart also takes minutes. Do NOT restart it while it is loading;
let it finish.

STOP IT / START IT
------------------
    sudo systemctl stop kat-pi-node     # stop
    sudo systemctl start kat-pi-node    # start
    journalctl -u kat-pi-node -f        # watch its log live (Ctrl+C exits)

Always start it through the service (or pass -conf and -chain=test
by hand). The bare program on its own looks for a file named
bitcoin.conf and defaults to mainnet settings — the service exists
so the Pi always starts on testnet with the right config.

STORAGE (16 GB / 32 GB CARDS)
-----------------------------
Fine as-is. The whole testnet chain is well under 1 GB today. If a
card ever gets tight, open ~/kat-node/kat.conf and uncomment the
prune line (full instructions are written right above it), then
restart the node. An external USB drive also works: move ~/kat-node
there and the service keeps using it (the paths live in the service
file if you ever need to change them — ask A.I.M. first).

MINING (OPTIONAL, OFF BY DEFAULT)
---------------------------------
The miner never starts on its own. Mining on a Pi is slow and makes
heat — that's why it's your choice, manual, and low-threaded. To try
it, with the node fully synced, run:

    ~/kat-pi-node/bin/kat-miner --address YOUR-tkat1-ADDRESS \
        --threads 2 --cookie ~/kat-node/testnet3/.cookie

--threads 2 is the Pi-friendly setting. Light mode (default) uses
256 MB of RAM; do NOT use --full on a Pi (it wants ~2.1 GB for the
dataset alone). Blocks it finds pay 12.375 testnet KAT to the address
you gave it, spendable after 100 more blocks. Ctrl+C stops the miner;
the node keeps running.

SAFETY NOTES
------------
- RPC (the control port, 19332) is locked to the Pi itself in
  kat.conf. Never open it to your network or the internet.
- Nothing in this package contains keys, seeds, or wallet material.
- If a hash check fails during install, stop and re-copy the folder —
  a file got damaged on the way over.
