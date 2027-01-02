#!/bin/bash
# KAT Lite Pi Node — status check. Safe to run any time.
# Shows: service state, block height, peer count, best block hash,
# and whether the node is still doing its first sync.
BIN_DIR="$HOME/kat-pi-node/bin"
DATA_DIR="$HOME/kat-node"
CLI="$BIN_DIR/kat-cli"

state="$(systemctl is-active kat-pi-node 2>/dev/null || echo unknown)"
echo "Service (kat-pi-node): $state"

if [ "$state" != "active" ]; then
  echo "The node service is not running."
  echo "Start it with:  sudo systemctl start kat-pi-node"
  echo "See errors with: journalctl -u kat-pi-node -n 30 --no-pager"
  exit 0
fi

if ! out="$("$CLI" -datadir="$DATA_DIR" -chain=test getblockchaininfo 2>/dev/null)"; then
  echo "Service is running but the node isn't answering yet."
  echo "Right after a start it spends minutes on 'Loading block index…'"
  echo "validation — that is normal on a Pi. Wait a few minutes and run"
  echo "this again. Do NOT restart it while it is loading."
  exit 0
fi

echo "$out" | grep -E '"blocks"|"headers"|"bestblockhash"|"initialblockdownload"' \
  | sed -e 's/^ */  /' -e 's/"blocks"/Height        /' \
        -e 's/"headers"/Headers       /' \
        -e 's/"bestblockhash"/Best block    /' \
        -e 's/"initialblockdownload"/Still syncing /' \
        -e 's/: true/: YES — first sync still running/' \
        -e 's/: false/: no — fully synced/'

peers="$("$CLI" -datadir="$DATA_DIR" -chain=test getconnectioncount 2>/dev/null || echo '?')"
echo "  Peers         : $peers"
