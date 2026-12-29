# KAT Lite Wallet Integration (Phase 2.5)

`wallet_hook.py` is the bridge; the wallet never installs silently.

In `kat_lite_wallet.py` (threaded, no UI blocking):
```python
from wallet_hook import pending_update, wallet_action
# in existing node poll thread (5s) or a 1h timer:
note = pending_update()          # reads ~/.kat/update-notification.json
if note: show_banner(note["banner"], buttons=[
    ("Install", lambda: confirm_dialog(note) and
        run_async(lambda: wallet_action("install"))),
    ("View GitHub Release", lambda: open_url(note["manual_release_url"])),
    ("Remind Later", lambda: run_async(lambda: wallet_action("remind-later"))),
    ("Skip", lambda: run_async(lambda: wallet_action("skip", note["version"]))),
])
```
Consensus-critical notes (`note["consensus_critical"]`) must show a warning
in the confirm dialog. The systemd check timer writes the notification file;
the wallet only displays and forwards explicit operator choices.
