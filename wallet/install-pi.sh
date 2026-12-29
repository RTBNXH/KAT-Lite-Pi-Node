#!/usr/bin/env bash
# KAT Lite v2 Pi wallet installer — run ON the Pi.
# Run on your Raspberry Pi (any user).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"

echo "Installing python3-tk + nodejs + librandomx (sudo)…"
sudo apt-get update
# librandomx-dev provides librandomx.so for the miner (ctypes). If the
# package name is unavailable on your release, try librandomx1 / build
# RandomX from source and set KAT_LIBRANDOMX=/path/to/librandomx.so.
sudo apt-get install -y python3-tk nodejs librandomx-dev \
  || sudo apt-get install -y python3-tk nodejs librandomx1 \
  || { echo "WARNING: librandomx not installed — wallet works, miner will report it missing."; \
       sudo apt-get install -y python3-tk nodejs; }

chmod +x "$DIR/kat_lite_wallet.py" "$DIR/helper.mjs" "$DIR/miner.py" || true

# Panther emblem app icon (hicolor theme + absolute-path fallback in .desktop).
ICON_NAME="kat-lite-wallet"
for size in 32 48 64 128; do
  src="$DIR/assets/kat-emblem-$size.png"
  [ -f "$src" ] || continue
  dest="$HOME/.local/share/icons/hicolor/${size}x${size}/apps"
  mkdir -p "$dest"
  cp "$src" "$dest/$ICON_NAME.png"
done
mkdir -p "$HOME/.local/share/icons/hicolor/256x256/apps"
cp "$DIR/assets/kat-emblem.png" \
   "$HOME/.local/share/icons/hicolor/256x256/apps/$ICON_NAME.png"
command -v gtk-update-icon-cache >/dev/null 2>&1 \
  && gtk-update-icon-cache -q "$HOME/.local/share/icons/hicolor" || true

mkdir -p "$HOME/.local/share/applications" "$HOME/.config/autostart" "$HOME/Desktop"
cat > "$HOME/.local/share/applications/kat-lite-wallet.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=KAT Lite Wallet (Testnet)
Comment=KAT testnet wallet, node and RandomX miner — lite Pi wallet
Exec=python3 $DIR/kat_lite_wallet.py
Icon=$DIR/assets/kat-emblem.png
Terminal=false
Categories=Network;Finance;
StartupWMClass=Kat_lite_wallet.py
EOF
chmod +x "$HOME/.local/share/applications/kat-lite-wallet.desktop"
# Desktop shortcut + launch wallet GUI on desktop login
# (katd itself autostarts via systemd).
cp "$HOME/.local/share/applications/kat-lite-wallet.desktop" \
   "$HOME/Desktop/KAT-Lite-Wallet.desktop"
chmod +x "$HOME/Desktop/KAT-Lite-Wallet.desktop"
cp "$HOME/.local/share/applications/kat-lite-wallet.desktop" \
   "$HOME/.config/autostart/kat-lite.desktop"

echo "Done. Launch: python3 $DIR/kat_lite_wallet.py"
echo "Desktop shortcut: ~/Desktop/KAT-Lite-Wallet.desktop (panther emblem icon)"
echo "Or find 'KAT Lite Wallet (Testnet)' in the desktop menu (autostarts on login)."
node --version
python3 -c 'import tkinter; print("tkinter OK")'
python3 - <<'PY'
import sys
sys.path.insert(0, ".")
try:
    import miner
    miner.RandomX().close()
    print("librandomx OK — miner ready (needs synced node)")
except Exception as e:
    print("librandomx NOT ready:", e)
PY
