#!/bin/bash
# KAT Lite Pi Node — installer. Run this ON your Raspberry Pi:
#     bash install.sh
# It installs the node into ~/kat-pi-node, puts the chain data in
# ~/kat-node, and sets the node to start by itself on every boot
# (including after a power cut) via systemd.
set -e
cd "$(dirname "$0")"

echo "== KAT Lite Pi Node install (TESTNET — testnet KAT has no value) =="

# --- 0. This package only runs on a 64-bit Pi (aarch64) ----------------
ARCH="$(uname -m)"
if [ "$ARCH" != "aarch64" ]; then
  echo "STOP: this package is built for aarch64 (64-bit Raspberry Pi OS)."
  echo "This machine reports: $ARCH"
  echo "If this is a Pi, you are probably running the 32-bit OS — the node"
  echo "needs the 64-bit one. Nothing was installed."
  exit 1
fi

# --- 1. Verify the files are exactly what was shipped ------------------
if [ -f SHA256SUMS ]; then
  echo "== Checking file hashes =="
  sha256sum -c SHA256SUMS
fi

# --- 2. Install the programs -------------------------------------------
BIN_DIR="$HOME/kat-pi-node/bin"
DATA_DIR="$HOME/kat-node"
mkdir -p "$BIN_DIR" "$DATA_DIR"
install -m 755 bin/katd "$BIN_DIR/katd"
[ -f bin/kat-cli ]  && install -m 755 bin/kat-cli  "$BIN_DIR/kat-cli"
[ -f bin/kat-miner ] && install -m 755 bin/kat-miner "$BIN_DIR/kat-miner"
install -m 755 status.sh "$HOME/kat-pi-node/status.sh"
echo "Programs installed in $BIN_DIR"

# --- 3. Config (never overwrite an existing one) ------------------------
if [ -f "$DATA_DIR/kat.conf" ]; then
  echo "Keeping your existing $DATA_DIR/kat.conf (not overwritten)."
else
  cp kat.conf "$DATA_DIR/kat.conf"
  echo "Wrote $DATA_DIR/kat.conf"
fi

# --- 4. Autostart service ----------------------------------------------
echo "== Setting up the autostart service (asks for sudo) =="
sed -e "s|@USER@|$USER|g" -e "s|@HOME@|$HOME|g" kat-pi-node.service \
  | sudo tee /etc/systemd/system/kat-pi-node.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable kat-pi-node >/dev/null 2>&1 || true
sudo systemctl restart kat-pi-node
sleep 5
echo "Service state: $(systemctl is-active kat-pi-node) / enabled: $(systemctl is-enabled kat-pi-node)"

# --- 5. First look -------------------------------------------------------
echo
echo "== Node status =="
"$HOME/kat-pi-node/status.sh" || true
echo
echo "Done. The node is syncing to the KAT testnet."
echo "Check it any time with:  ~/kat-pi-node/status.sh"
echo "or simply:               systemctl status kat-pi-node"
echo "First sync can take a while on a Pi — height climbing = it's working."
