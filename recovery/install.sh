#!/bin/bash
# KAT node recovery installer — run on your Pi / node host.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
echo "== KAT recovery install in $DIR =="
python3 --version
[ -f "$DIR/config.json" ] || cp "$DIR/config.example.json" "$DIR/config.json"
chmod +x "$DIR/kat_recovery.py" "$DIR/kat_recovery_phase2.py"
mkdir -p "$HOME/.kat/snapshots"
if command -v systemctl >/dev/null && [ "$(id -u)" -ne 0 ]; then
  echo "Installing systemd units (sudo)…"
  sudo cp "$DIR/systemd/kat-recovery-watch.service" \
          "$DIR/systemd/kat-recovery-verify.service" \
          "$DIR/systemd/kat-recovery-verify-daily.service" \
          "$DIR/systemd/kat-recovery.timer" \
          "$DIR/systemd/kat-recovery.service" /etc/systemd/system/
  # point units at actual install dir if not ~/kat-node-recovery
  sudo sed -i -e "s|__KAT_INSTALL_DIR__|$DIR|g" -e "s|__KAT_USER__|$(id -un)|g" \
    /etc/systemd/system/kat-recovery-*.service
  sudo systemctl daemon-reload
  sudo systemctl enable kat-recovery-verify.service kat-recovery-watch.service kat-recovery.timer kat-recovery.service
  sudo systemctl start kat-recovery-watch.service kat-recovery.timer || true
  systemctl is-enabled kat-recovery-watch.service katd || true
  systemctl is-active kat-recovery-watch.service katd || true
fi
echo "Startup check:"
python3 "$DIR/kat_recovery.py" --config "$DIR/config.json" startup-check || true
echo "Done. First snapshot: python3 $DIR/kat_recovery.py --config $DIR/config.json create"
echo "NOTE: create briefly stops/restarts katd (rpc-stop) for a consistent copy."
