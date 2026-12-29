#!/bin/bash
# KAT Phase 2.5 update system installer — Pi / desktop / cloud.
# Installs CHECK-ONLY timer. Nothing auto-installs; operator opt-in only.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
echo "== KAT update system install in $DIR =="
python3 --version
[ -f "$DIR/config.json" ] || cp "$DIR/config.example.json" "$DIR/config.json"
chmod +x "$DIR/kat_update.py" "$DIR/wallet_hook.py" "$DIR/tools/sign_release.py"
mkdir -p "$HOME/.kat/update-staging" "$HOME/kat-node-versions"
if command -v systemctl >/dev/null && [ "$(id -u)" -ne 0 ]; then
  echo "Installing systemd check-only timer (sudo)…"
  sudo cp "$DIR/systemd/kat-update-check.service" \
          "$DIR/systemd/kat-update-check.timer" /etc/systemd/system/
  sudo sed -i -e "s|__KAT_INSTALL_DIR__|$DIR|g" -e "s|__KAT_USER__|$(id -un)|g" \
    /etc/systemd/system/kat-update-check.service
  sudo systemctl daemon-reload
  sudo systemctl enable --now kat-update-check.timer
  systemctl is-enabled kat-update-check.timer || true
fi
echo "Status:"
python3 "$DIR/kat_update.py" --config "$DIR/config.json" status || true
echo "Done. Set manifest_url + trusted_ed25519_pubkey_hex (+ official_repo_url"
echo "when supplied) in $DIR/config.json. Check: kat_update.py check"
echo "Install is opt-in only: kat_update.py accept-install --yes"
