#!/usr/bin/env python3
"""KAT Lite wallet notification hook (Phase 2.5).

The wallet polls this in a thread (never UI thread) and shows a banner
only when an opt-in update is pending. Buttons map to kat_update.py CLI:
Install -> accept-install --yes (after confirm dialog), View GitHub
Release -> manual_release_url, Remind Later -> remind-later,
Skip -> skip-version. Nothing installs without the operator click.
"""
import json, os, subprocess, sys
from pathlib import Path

NOTIFICATION = Path(os.path.expanduser("~/.kat/update-notification.json"))
UPDATE_CLI = Path(__file__).with_name("kat_update.py")

def pending_update(notification_file=NOTIFICATION):
    try:
        note = json.loads(Path(notification_file).read_text())
    except Exception:
        return None
    if not note.get("available"):
        return None
    s = note.get("summary", {})
    return {
        "version": s.get("available_version"),
        "current": s.get("current_version"),
        "classification": s.get("classification"),
        "consensus_critical": s.get("consensus_critical", False),
        "release_notes": s.get("release_notes", ""),
        "manual_release_url": note.get("manual_release_url"),
        "banner": (f"KAT update {s.get('available_version')} available "
                   f"({s.get('classification')}) — review before installing."),
    }

def wallet_action(action, version=None, config="config.json"):
    """Run an operator-chosen action. 'install' requires prior confirm dialog."""
    cmds = {
        "install": ["accept-install", "--yes"],
        "remind-later": ["remind-later"],
        "skip": ["skip-version", "--version", str(version)],
        "decline": ["decline", "--version", str(version)],
        "check": ["check"],
    }
    if action not in cmds:
        raise ValueError(f"unknown wallet update action {action!r}")
    r = subprocess.run([sys.executable, str(UPDATE_CLI), "--config", config,
                        *cmds[action]], capture_output=True, text=True, timeout=900)
    return {"returncode": r.returncode, "stdout": r.stdout, "stderr": r.stderr}
