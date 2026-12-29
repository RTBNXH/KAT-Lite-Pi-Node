#!/bin/bash
# KAT katd ARM64 installer — run on your Pi with katd + kat-cli (from
# GitHub Releases) and SHA256SUMS in this directory. See README.md.
set -e
cd "$(dirname "$0")"
echo "== Verifying hashes =="
sha256sum -c SHA256SUMS
echo "== Stopping katd =="
sudo systemctl stop katd || true
sleep 2
echo "== Backing up old binaries =="
ts=$(date +%Y%m%d-%H%M%S)
[ -f ~/katd ] && cp -a ~/katd ~/katd.bak-$ts && echo "backup ~/katd.bak-$ts"
[ -f ~/kat-cli ] && cp -a ~/kat-cli ~/kat-cli.bak-$ts && echo "backup ~/kat-cli.bak-$ts"
echo "== Installing fix (datadir ~/.kat preserved) =="
install -m 755 katd ~/katd
install -m 755 kat-cli ~/kat-cli
echo "== Restarting katd (autostart unchanged) =="
sudo systemctl daemon-reload
sudo systemctl enable katd >/dev/null 2>&1 || true
sudo systemctl restart katd
sleep 8
systemctl is-enabled katd; systemctl is-active katd
echo "== Peers / blocks =="
~/kat-cli -datadir=$HOME/.kat -chain=test getconnectioncount || true
~/kat-cli -datadir=$HOME/.kat -chain=test getblockcount || true
sleep 10
~/kat-cli -datadir=$HOME/.kat -chain=test getblockcount || true
echo "== Header sync log =="
grep -a "KAT headers\|KAT RandomX" ~/.kat/testnet3/debug.log | tail -20 || echo "no KAT headers lines yet — wait 1 min, rerun grep"
echo "If still at height 0 after several minutes, see sync-bootstrap/ in the repo."; echo "Done. Watch sync: ~/kat-cli -datadir=\$HOME/.kat -chain=test getblockcount"
