#!/usr/bin/env python3
"""KAT Lite v2 — Pi desktop wallet + node + miner (TESTNET ONLY).

Bytecoin-style layout: top bar (logo, wallet address + copy, total balance),
left sidebar (Overview / Send KAT / Transactions / Contacts / Node / Miner),
main panel, bottom status bar (sync, block height, time).

No-lag rules: every RPC / gateway / helper / mining call runs in a worker
thread; the UI thread only drains a queue via after() and repaints labels.
Results are cached; polls are spaced (node 5s, balance 30s, clock 1s).

Wallet keys: AES-GCM vault (~/.kat-lite-wallet/vault.json) via helper.mjs.
Secrets pass on stdin only — never argv, never logged.
"""
import base64
import json
import os
import queue
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import tkinter as tk
from decimal import Decimal
from tkinter import ttk, messagebox, simpledialog

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gateways as gateways_mod
import miner as miner_mod
import wallet_core

APP_DIR = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.join(APP_DIR, "helper.mjs")
VAULT_DIR = os.path.expanduser("~/.kat-lite-wallet")
VAULT_FILE = os.path.join(VAULT_DIR, "vault.json")
CONTACTS_FILE = os.path.join(VAULT_DIR, "contacts.json")
SENT_LOG_FILE = os.path.join(VAULT_DIR, "sent-log.json")
COOKIE_FILE = os.path.expanduser("~/.kat/testnet3/.cookie")
RPC_URL = "http://127.0.0.1:19332/"
ASSETS_DIR = os.path.join(APP_DIR, "assets")
LOGO_FILE = os.path.join(ASSETS_DIR, "kat-emblem-104.png")   # top bar (52pt @2x)
ICON_FILE = os.path.join(ASSETS_DIR, "kat-emblem.png")       # 256px window/app icon

# Bytecoin-ish palette
BG = "#f2f2f4"; TOP = "#ffffff"; SIDE = "#eceef1"; PANEL = "#ffffff"
ACCENT = "#2f7fd0"; ACCENT_DK = "#2568ad"; TEXT = "#22252a"; MUTED = "#7a7f87"
LINE = "#d9dce1"; RED = "#b00020"; GREEN = "#1e7d32"
FONT = "DejaVu Sans"


def call_helper(req, timeout=120):
    try:
        p = subprocess.run(["node", HELPER], input=json.dumps(req),
                           capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return {"ok": False, "error": "node not found — run install-pi.sh"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "helper timed out"}
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return {"ok": False, "error": (p.stderr or p.stdout or "helper failed")[:300]}


class RpcError(RuntimeError):
    """katd JSON-RPC error with its real code/message (never bare HTTP 500)."""
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code
        self.message = message


def _rpc_once(method, params, timeout):
    # Cookie is re-read on EVERY call: katd rewrites it on each restart,
    # so a cached cookie goes stale (401) after any node restart.
    with open(COOKIE_FILE) as f:
        cookie = f.read().strip()
    auth = base64.b64encode(cookie.encode()).decode()
    body = json.dumps({"jsonrpc": "1.0", "id": "kat-lite",
                       "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=body, headers={
        "Content-Type": "text/plain", "Authorization": "Basic " + auth,
        "User-Agent": gateways_mod.USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        # katd returns HTTP 500 with a JSON-RPC error body (e.g. code -28
        # "Loading block index…") — surface that, not "HTTP Error 500".
        raw = e.read() if hasattr(e, "read") else b""
        try:
            err = (json.loads(raw, parse_float=Decimal) or {}).get("error") or {}
        except Exception:
            err = {}
        if isinstance(err, dict) and err.get("message"):
            raise RpcError(str(err["message"]), err.get("code")) from None
        if e.code == 401:
            raise RpcError("RPC cookie rejected (401) — katd restarted, "
                           "retrying with fresh cookie", 401) from None
        raise RpcError(f"katd RPC HTTP {e.code}: "
                       f"{raw.decode('utf-8', 'replace').strip()[:200] or e.reason}",
                       e.code) from None
    d = json.loads(raw, parse_float=Decimal)  # money never via float
    if d.get("error"):
        err = d["error"]
        if isinstance(err, dict):
            raise RpcError(str(err.get("message", err)), err.get("code"))
        raise RpcError(str(err))
    return d.get("result")


def rpc(method, params=None, timeout=10):
    try:
        return _rpc_once(method, params, timeout)
    except RpcError as e:
        if e.code == 401:
            # Stale cookie from before a katd restart: re-read and retry once.
            return _rpc_once(method, params, timeout)
        raise


def rpc_error_text(e):
    s = str(e)
    code = getattr(e, "code", None)
    low = s.lower()
    if code == -28 or "loading block index" in low or "loading" in low and "index" in low:
        return ("katd loading block index… (validating headers after restart, "
                "can take several minutes on Pi — wait, do not restart again)")
    if code == -28 or "warming up" in low or "verifying blocks" in low \
            or "loading wallet" in low or "rescanning" in low:
        return "katd starting up: " + s[:160]
    if "No such file" in s or "cookie" in low:
        return "katd not running (no RPC cookie). Start it in Node tab."
    if "Connection refused" in s or "111" in s:
        return "katd RPC refused on 127.0.0.1:19332 — stopped or starting."
    if "Method not found" in s or code == -32601:
        return "RPC method not available in this katd build."
    if "initial sync" in low or "initial block download" in low:
        return "katd in initial sync (headers not synced yet) — " + s[:160]
    if code is not None:
        return f"katd RPC error {code}: {s[:240]}"
    return s[:300]


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data, mode=0o600, backup=False):
    # KAT-2026-029: tmp created 0600 before any bytes written, fsync,
    # atomic replace, dir fsync (wallet_core.save_json_atomic).
    wallet_core.save_json_atomic(path, data, mode=mode, backup=backup)


def format_kat(sat):
    sat = int(sat)
    sign = "-" if sat < 0 else ""
    sat = abs(sat)
    return f"{sign}{sat // 100_000_000}.{sat % 100_000_000:08d}"


def local_utxos(address, rpc_fn=None):
    """Local katd UTXO set for address via scantxoutset (KAT-2026-007).
    Returns (utxos, total_sat, height); raises on any RPC/parse error."""
    result = (rpc_fn or rpc)("scantxoutset", ["start", [f"addr({address})"]], 30)
    return wallet_core.parse_scantxoutset(result)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("KAT Lite Wallet 2.0 — TESTNET")
        self._logo_img = None
        self._icon_img = None
        try:
            self._icon_img = tk.PhotoImage(file=ICON_FILE)
            self.iconphoto(True, self._icon_img)
        except Exception:
            pass  # emblem missing: window still opens, top bar falls back to K
        # KAT-2026-065: fit the actual Pi screen; fixed 980x640 /
        # min 860x560 clipped balance+address on smaller displays.
        _w, _h, _mw, _mh = wallet_core.window_size(
            self.winfo_screenwidth(), self.winfo_screenheight())
        self.geometry(f"{_w}x{_h}")
        self.minsize(_mw, _mh)
        self._block_time_cache = {}
        self._topbar_stacked = None
        self.configure(bg=BG)
        self.events = queue.Queue()
        self.address = None
        self.balance_cache = None        # dict from helper balance
        self.node_cache = None           # dict of node poll
        self.miner = None
        self.mining = False
        self.contacts = load_json(CONTACTS_FILE, [])
        self.sent_log = load_json(SENT_LOG_FILE, [])
        self._busy = set()

        self._style()
        self._build_topbar()
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        self.main = tk.Frame(body, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        self.main.pack(side="left", fill="both", expand=True, padx=(0, 10), pady=10)
        self._build_statusbar()
        self.panels = {}
        for name, builder in [("overview", self._panel_overview),
                              ("assets", self._panel_assets),
                              ("send", self._panel_send),
                              ("transactions", self._panel_transactions),
                              ("contacts", self._panel_contacts),
                              ("node", self._panel_node),
                              ("miner", self._panel_miner)]:
            frame = tk.Frame(self.main, bg=PANEL)
            frame.grid(row=0, column=0, sticky="nsew")
            self.panels[name] = frame
            builder(frame)
        self.main.grid_rowconfigure(0, weight=1)
        self.main.grid_columnconfigure(0, weight=1)
        self.show("overview")
        self._refresh_contacts()
        self._refresh_transactions(local_only=True)

        self.after(100, self._drain_events)
        self.after(300, self._poll_node)
        self.after(600, self._poll_gateways)
        self.after(30000, self._poll_balance)
        self.after(1000, self._tick_clock)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------- styling / chrome ----------
    def _style(self):
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except Exception:
            pass
        st.configure("TButton", font=(FONT, 10), padding=(12, 6),
                     background="#e8eaed", foreground=TEXT, borderwidth=0)
        st.map("TButton", background=[("active", "#dbe3ec")])
        st.configure("Accent.TButton", background=ACCENT, foreground="white",
                     font=(FONT, 10, "bold"), padding=(16, 7))
        st.map("Accent.TButton", background=[("active", ACCENT_DK)])
        st.configure("Treeview", font=(FONT, 10), rowheight=26,
                     background="white", fieldbackground="white", foreground=TEXT)
        st.configure("Treeview.Heading", font=(FONT, 10, "bold"),
                     background="#f0f1f4", foreground=MUTED)
        st.configure("TEntry", font=(FONT, 10), padding=5)
        st.configure("TCombobox", font=(FONT, 10), padding=4)

    def _build_topbar(self):
        # KAT-2026-065: grid with a weighted address column, wrapping
        # labels, and a balance that stacks under the address on
        # narrow windows — pack() clipped both ends of the balance.
        top = tk.Frame(self, bg=TOP, highlightbackground=LINE, highlightthickness=1)
        top.pack(fill="x")
        self._topbar = top
        top.grid_columnconfigure(1, weight=1)
        try:
            self._logo_img = tk.PhotoImage(file=LOGO_FILE).subsample(2, 2)
            tk.Label(top, image=self._logo_img, bg=TOP,
                     borderwidth=0).grid(row=0, column=0, rowspan=2,
                                         padx=(14, 6), pady=8, sticky="nw")
        except Exception:
            logo = tk.Canvas(top, width=52, height=52, bg=TOP, highlightthickness=0)
            logo.create_oval(4, 4, 48, 48, fill="#16181c", outline="")
            logo.create_text(26, 27, text="K", fill="white", font=(FONT, 24, "bold"))
            logo.grid(row=0, column=0, rowspan=2, padx=(14, 6), pady=8, sticky="nw")
        left = tk.Frame(top, bg=TOP)
        left.grid(row=0, column=1, pady=8, sticky="ew")
        tk.Label(left, text="Your wallet:  (TESTNET — mainnet not live, no market)",
                 bg=TOP, fg=MUTED, font=(FONT, 9)).pack(anchor="w")
        self.top_addr = tk.StringVar(value="(no wallet unlocked — Overview tab)")
        self._addr_label = tk.Label(left, textvariable=self.top_addr, bg=TOP,
                                    fg=TEXT, font=(FONT, 11, "bold"),
                                    justify="left", anchor="w")
        self._addr_label.pack(anchor="w", fill="x")
        copy = tk.Label(left, text="Copy address", bg=TOP, fg=ACCENT,
                        font=(FONT, 9), cursor="hand2")
        copy.pack(anchor="w")
        copy.bind("<Button-1>", lambda e: self.copy_address())
        right = tk.Frame(top, bg=TOP)
        self._balance_frame = right
        right.grid(row=0, column=2, padx=18, pady=8, sticky="e")
        self._balance_caption = tk.Label(right, text="Total balance", bg=TOP,
                                         fg=MUTED, font=(FONT, 9))
        self._balance_caption.pack(anchor="e")
        self.top_balance = tk.StringVar(value="— KAT")
        self._balance_label = tk.Label(right, textvariable=self.top_balance,
                                       bg=TOP, fg=TEXT, font=(FONT, 18, "bold"),
                                       justify="right", anchor="e")
        self._balance_label.pack(anchor="e")
        top.bind("<Configure>", self._on_topbar_configure)

    def _on_topbar_configure(self, event):
        lay = wallet_core.topbar_layout(event.width)
        self._addr_label.configure(wraplength=lay["address_wrap"])
        self._balance_label.configure(
            wraplength=lay["balance_wrap"],
            font=(FONT, lay["balance_font"], "bold"))
        if lay["stacked"] != self._topbar_stacked:
            self._topbar_stacked = lay["stacked"]
            if lay["stacked"]:
                self._balance_frame.grid(row=1, column=1, padx=0, pady=(0, 8),
                                         sticky="w")
                self._balance_caption.pack_configure(anchor="w")
                self._balance_label.pack_configure(anchor="w")
                self._balance_label.configure(justify="left", anchor="w")
            else:
                self._balance_frame.grid(row=0, column=2, padx=18, pady=8,
                                         sticky="e")
                self._balance_caption.pack_configure(anchor="e")
                self._balance_label.pack_configure(anchor="e")
                self._balance_label.configure(justify="right", anchor="e")
        if hasattr(self, "sidebar"):
            self.sidebar.configure(width=lay["sidebar_width"])
        for var_label in ("ov_balance_label", "ov_recent_label"):
            if hasattr(self, var_label):
                getattr(self, var_label).configure(
                    wraplength=max(280, event.width - 260))

    def _build_sidebar(self, parent):
        side = tk.Frame(parent, bg=SIDE, width=170)
        self.sidebar = side
        side.pack(side="left", fill="y", padx=(10, 0), pady=10)
        side.pack_propagate(False)
        self.nav_btns = {}
        for key, icon, label in [("overview", "⌂", "OVERVIEW"),
                                 ("assets", "◆", "ASSETS"),
                                 ("send", "➤", "SEND"),
                                 ("transactions", "☰", "TRANSACTIONS"),
                                 ("contacts", "◉", "CONTACTS"),
                                 ("node", "⬢", "NODE"),
                                 ("miner", "⚒", "MINER")]:
            b = tk.Label(side, text=f"{icon}\n{label}", bg=SIDE, fg="#3c4046",
                         font=(FONT, 10, "bold"), pady=14, cursor="hand2")
            b.pack(fill="x")
            b.bind("<Button-1>", lambda e, k=key: self.show(k))
            self.nav_btns[key] = b
        tk.Label(side, text="TESTNET ONLY\nNever send real funds",
                 bg=SIDE, fg=RED, font=(FONT, 8, "bold"), pady=12).pack(side="bottom")

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=TOP, highlightbackground=LINE, highlightthickness=1)
        bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value="Wallet: no wallet  ·  Node: checking…")
        tk.Label(bar, textvariable=self.status_var, bg=TOP, fg=MUTED,
                 font=(FONT, 9)).pack(side="left", padx=10, pady=4)
        self.clock_var = tk.StringVar(value="")
        tk.Label(bar, textvariable=self.clock_var, bg=TOP, fg=MUTED,
                 font=(FONT, 9)).pack(side="right", padx=10, pady=4)

    def show(self, key):
        self.panels[key].tkraise()
        for k, b in self.nav_btns.items():
            b.configure(bg=ACCENT if k == key else SIDE,
                        fg="white" if k == key else "#3c4046")
        if key == "assets":
            self._refresh_assets()
        if key == "transactions":
            self._refresh_transactions()
        if key == "miner":
            self._miner_refresh_labels()

    def _on_close(self):
        if self.miner:
            self.miner.stop()
        self.destroy()

    # ---------- event queue / workers (no UI blocking) ----------
    def _drain_events(self):
        try:
            while True:
                fn = self.events.get_nowait()
                try:
                    fn()
                except Exception:
                    pass
        except queue.Empty:
            pass
        self.after(100, self._drain_events)

    def _post(self, fn):
        self.events.put(fn)

    def _run_async(self, key, work, done):
        """work() in thread; done(result) on UI thread. Dedupes by key."""
        if key in self._busy:
            return False
        self._busy.add(key)
        def runner():
            try:
                result = work()
            except Exception as e:
                result = {"ok": False, "error": str(e)}
            def finish():
                self._busy.discard(key)
                done(result)
            self._post(finish)
        threading.Thread(target=runner, daemon=True).start()
        return True

    def _tick_clock(self):
        self.clock_var.set(time.strftime("Time: %d %b %Y, %H:%M:%S"))
        self.after(1000, self._tick_clock)

    # ---------- polling: node 5s, balance 30s ----------
    def _poll_node(self):
        def work():
            out = {"ok": True}
            try:
                info = rpc("getblockchaininfo", [], 3)
                out.update(blocks=info.get("blocks"), headers=info.get("headers"),
                           ibd=info.get("initialblockdownload"),
                           best=info.get("bestblockhash"))
            except Exception as e:
                out.update(ok=False, error=rpc_error_text(e))
            if out["ok"]:
                try:
                    out["peers"] = rpc("getconnectioncount", [], 3)
                    out["peerinfo"] = rpc("getpeerinfo", [], 3) or []
                except Exception:
                    out["peers"] = None; out["peerinfo"] = []
                try:
                    mi = rpc("getmininginfo", [], 3)
                    out["difficulty"] = mi.get("difficulty")
                    out["networkhashps"] = mi.get("networkhashps")
                except Exception:
                    pass
            try:
                out["enabled"] = subprocess.run(["systemctl", "is-enabled", "katd"],
                    capture_output=True, text=True, timeout=4).stdout.strip()
                out["active"] = subprocess.run(["systemctl", "is-active", "katd"],
                    capture_output=True, text=True, timeout=4).stdout.strip()
            except Exception:
                pass
            return out
        self._run_async("node-poll", work, self._on_node_poll)
        self.after(5000, self._poll_node)

    def _on_node_poll(self, out):
        self.node_cache = out
        if out.get("ok"):
            sync = ("synced" if not out.get("ibd") and out.get("headers")
                    else "NOT synced (headers %s)" % out.get("headers"))
            self.status_var.set(
                f"Wallet {sync}  ·  Top block height: {out.get('blocks')}  ·  "
                f"Peers: {out.get('peers')}  ·  katd {out.get('active', '?')}")
            lines = [f"Chain: test   Blocks: {out.get('blocks')}   Headers: {out.get('headers')}",
                     f"Best hash: {out.get('best')}",
                     f"Initial block download: {out.get('ibd')}   Peers: {out.get('peers')}",
                     f"Difficulty: {out.get('difficulty')}   Network hashrate: {out.get('networkhashps')}",
                     f"systemd katd: enabled={out.get('enabled')} active={out.get('active')}"]
            if not out.get("headers"):
                lines.append("\n⚠ Headers 0 — node not synced yet (peer count ≠ synced). "
                             "Miner stays blocked until headers/blocks sync. "
                             "Needs katd fix3 (powLimit) or newer.")
            for p in out.get("peerinfo") or []:
                lines.append(f"  peer {p.get('addr')} height={p.get('startingheight')} "
                             f"synced_headers={p.get('synced_headers')} services={p.get('services')}")
            txt = "\n".join(lines)
        else:
            self.status_var.set(f"Node: {out.get('error')}")
            txt = "Node: " + str(out.get("error"))
        if hasattr(self, "node_text"):
            self.node_text.configure(state="normal")
            self.node_text.delete("1.0", "end"); self.node_text.insert("end", txt)
            self.node_text.configure(state="disabled")
        if hasattr(self, "ov_node"):
            self.ov_node.set(txt.split("\n")[0] if out.get("ok") else txt)
        self._miner_refresh_labels()

    def _balance_work(self, addr):
        # KAT-2026-007: balance from the LOCAL katd UTXO set first
        # (scantxoutset) — gateway1 down must not hide the balance.
        # Gateway is only a labeled fallback when katd is unreachable.
        try:
            utxos, total_sat, height = local_utxos(addr)
            return {"ok": True, "source": "local katd", "balanceSat": total_sat,
                    "utxos": len(utxos), "height": height}
        except Exception as e:
            r = call_helper({"cmd": "balance", "address": addr}, 30)
            if r.get("ok"):
                r = dict(r, source="gateway (katd unreachable: %s)"
                         % rpc_error_text(e)[:80])
            return r

    def _poll_balance(self):
        if self.address:
            addr = self.address
            self._run_async("balance", lambda: self._balance_work(addr),
                            self._on_balance)
        self.after(30000, self._poll_balance)

    def _poll_gateways(self):
        # Cross-check of gateway1/2/3 (30s, worker thread) for display;
        # send() additionally re-probes fresh and blocks unless
        # value_transfer_authorized (Phase A gate, see gateways.py).
        # Never changes which gateway balance/send uses.
        self._run_async("gateways", lambda: gateways_mod.probe_all(),
                        self._on_gateways)
        self.after(30000, self._poll_gateways)

    def _on_gateways(self, state):
        if not hasattr(self, "gateways_var"):
            return
        self.gateways_var.set(gateways_mod.format_list(state))
        warn = (state.get("state") in ("disagree", "down", "primary-down",
                                       "single-source")
                or not state.get("value_transfer_authorized"))
        self.gateways_label.configure(fg=RED if warn else MUTED)

    def _on_balance(self, r):
        if r.get("ok"):
            self.balance_cache = r
            if "balanceSat" in r:  # local katd (integer Katoshi, no float)
                self.top_balance.set(f"{format_kat(r['balanceSat'])} KAT")
                self.ov_balance.set(
                    f"Balance {format_kat(r['balanceSat'])} KAT "
                    f"({r['balanceSat']:,} Katoshi) · UTXOs {r['utxos']} · "
                    f"height {r.get('height')} · source: {r.get('source')} "
                    f"(spendable is decided at send time by local + "
                    f"classification cross-check)")
            else:  # labeled gateway fallback
                self.top_balance.set(f"{r['balanceKat']} KAT")
                _sat = r.get("balanceSat")
                _katoshi = f" ({_sat:,} Katoshi)" if isinstance(_sat, int) else " (Katoshi UNKNOWN)"
                self.ov_balance.set(
                    f"Balance {r['balanceKat']} KAT{_katoshi} · spendable {r['spendableKat']} KAT · "
                    f"UTXOs {r['utxos']} · gateway height {r.get('indexerHeight')} · "
                    f"source: {r.get('source', 'gateway')}")
        else:
            self.ov_balance.set("Balance check failed: " + r.get("error", "?"))

    # ---------- Overview ----------
    def _panel_overview(self, f):
        tk.Label(f, text="Overview", bg=PANEL, fg=TEXT,
                 font=(FONT, 16, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
        self.ov_balance = tk.StringVar(value="Unlock a wallet to see balance (local katd).")
        self.ov_balance_label = tk.Label(
            f, textvariable=self.ov_balance, bg=PANEL, fg=TEXT,
            font=(FONT, 11), wraplength=720, justify="left")
        self.ov_balance_label.pack(anchor="w", padx=18, pady=4)
        self.ov_node = tk.StringVar(value="Node: checking…")
        tk.Label(f, textvariable=self.ov_node, bg=PANEL, fg=MUTED,
                 font=(FONT, 10), wraplength=720, justify="left").pack(anchor="w", padx=18, pady=2)
        row = tk.Frame(f, bg=PANEL); row.pack(anchor="w", padx=18, pady=12)
        for label, cmd in [("Create wallet", self.create_wallet),
                           ("Import seed", self.import_wallet),
                           ("Unlock vault", self.unlock_wallet),
                           ("Copy receive address", self.copy_address),
                           ("Refresh balance", lambda: self._poll_balance_now())]:
            ttk.Button(row, text=label, command=cmd).pack(side="left", padx=(0, 8))
        tk.Label(f, text="Receive: share your tkat1p address (top bar) — testnet only.\n"
                         "Vault: ~/.kat-lite-wallet/vault.json (AES-GCM). Seed shown ONCE "
                         "on create — paper backup, never share.",
                 bg=PANEL, fg=MUTED, font=(FONT, 9), justify="left").pack(anchor="w", padx=18, pady=6)
        tk.Label(f, text="Recent activity", bg=PANEL, fg=TEXT,
                 font=(FONT, 12, "bold")).pack(anchor="w", padx=18, pady=(10, 4))
        self.ov_recent = tk.StringVar(value="(none yet)")
        self.ov_recent_label = tk.Label(
            f, textvariable=self.ov_recent, bg=PANEL, fg=MUTED,
            font=(FONT, 9), justify="left", wraplength=720)
        self.ov_recent_label.pack(anchor="w", padx=18)

    def _poll_balance_now(self):
        if not self.address:
            messagebox.showwarning("Balance", "Unlock a wallet first."); return
        self.ov_balance.set("Checking local katd…")
        addr = self.address
        self._run_async("balance", lambda: self._balance_work(addr),
                        self._on_balance)

    # ---------- wallet create/import/unlock ----------
    def _ask_password(self, title, confirm=False, new=False):
        # KAT-2026-029: new vaults require >= 12 chars; unlocking an
        # existing vault is not policy-checked (old passwords still work).
        prompt = ("New wallet password (min %d chars):"
                  % wallet_core.MIN_NEW_PASSWORD_LEN) if new else "Wallet password:"
        pw = simpledialog.askstring(title, prompt, show="*")
        if not pw:
            return None
        if new and not wallet_core.new_password_ok(pw):
            messagebox.showerror(title, "Password too short (min %d chars "
                                 "for a new wallet)."
                                 % wallet_core.MIN_NEW_PASSWORD_LEN)
            return None
        if confirm and pw != simpledialog.askstring(title, "Repeat password:", show="*"):
            messagebox.showerror(title, "Passwords do not match."); return None
        return pw

    def _vault_precheck(self):
        """True if create/import may proceed. Corrupt vault = hard stop
        (never overwritten); existing vault needs explicit overwrite OK."""
        try:
            existing = wallet_core.load_vault_file(VAULT_FILE)
        except wallet_core.VaultCorruptError as e:
            messagebox.showerror("Vault corrupt — hard stop", str(e))
            return False
        if existing is not None and not messagebox.askyesno(
                "Vault exists", "A vault already exists. Overwrite it? The old "
                "vault is kept as vault.json.bak, and the old wallet is lost "
                "unless you have its seed backed up."):
            return False
        return True

    def _save_vault(self, vault, address):
        try:
            wallet_core.load_vault_file(VAULT_FILE)  # corrupt => refuse
        except wallet_core.VaultCorruptError as e:
            messagebox.showerror("Vault corrupt — hard stop", str(e))
            return False
        save_json(VAULT_FILE, vault, backup=True)
        self._set_address(address)
        return True

    def _load_vault(self):
        try:
            vault = wallet_core.load_vault_file(VAULT_FILE)
        except wallet_core.VaultCorruptError as e:
            messagebox.showerror("Vault corrupt — hard stop", str(e))
            return None
        if vault is None:
            messagebox.showwarning("Vault", "No vault yet — Create or Import first.")
            return None
        return vault

    def _set_address(self, address):
        self.address = address
        self.top_addr.set(address)
        self._poll_balance_now()
        self._refresh_assets()
        self._refresh_transactions()
        self._miner_refresh_labels()

    def copy_address(self):
        if self.address:
            self.clipboard_clear(); self.clipboard_append(self.address)
            self.status_var.set("Address copied.")
        else:
            messagebox.showwarning("Copy", "Unlock a wallet first.")

    def create_wallet(self):
        # Spec onboarding (KAT-2026-029): words shown ONCE -> "I've saved
        # these" -> words disappear -> confirm exactly 3 random positions
        # -> password + confirm -> vault saved, straight in. Nothing is
        # saved before the confirmation passes.
        if not self._vault_precheck():
            return
        def done(r):
            if not r.get("ok"):
                messagebox.showerror("Create", r.get("error", "failed")); return
            words = r["mnemonic"].split()
            win = tk.Toplevel(self); win.title("WRITE DOWN YOUR SEED — shown once")
            win.grab_set(); win.configure(bg=PANEL)
            tk.Label(win, text="⚠ TESTNET seed — shown ONCE. Write on paper.\n"
                               "Anyone with these words controls the wallet.",
                     bg=PANEL, fg=RED, font=(FONT, 10, "bold")).pack(padx=14, pady=10)
            t = tk.Text(win, height=3, width=64, wrap="word", font=(FONT, 11))
            t.insert("end", r["mnemonic"]); t.config(state="disabled"); t.pack(padx=14)
            def saved():
                win.destroy()  # words disappear before confirmation
                positions = wallet_core.confirmation_positions(len(words))
                answers = {}
                for pos in positions:
                    typed = simpledialog.askstring(
                        "Confirm seed",
                        f"Type word #{pos + 1} of {len(words)}:", show="*")
                    if typed is None:
                        messagebox.showwarning(
                            "Create cancelled",
                            "Confirmation cancelled — no wallet was saved.")
                        return
                    answers[pos] = typed
                if not wallet_core.check_confirmation(words, positions, answers):
                    messagebox.showerror(
                        "Confirm seed",
                        "Words do not match — no wallet was saved. "
                        "Create again and write the words down carefully.")
                    return
                pw = self._ask_password("Create wallet", confirm=True, new=True)
                if not pw:
                    return
                def vault_done(vr):
                    if not vr.get("ok"):
                        messagebox.showerror("Create", vr.get("error", "failed")); return
                    self._save_vault(vr["vault"], vr["address"])
                self._run_async("wallet", lambda: call_helper(
                    {"cmd": "import", "mnemonic": r["mnemonic"], "password": pw}),
                    vault_done)
            ttk.Button(win, text="I've saved these",
                       command=saved).pack(pady=10)
        self._run_async("wallet", lambda: call_helper({"cmd": "generate"}), done)

    def import_wallet(self):
        if not self._vault_precheck():
            return
        # Masked import (KAT-2026-029): seed entry is not echoed.
        seed = simpledialog.askstring(
            "Import seed", "12/24-word seed phrase (testnet, hidden as you type):",
            show="*")
        if not seed:
            return
        pw = self._ask_password("Import wallet", confirm=True, new=True)
        if not pw:
            return
        def done(r):
            if not r.get("ok"):
                messagebox.showerror("Import", r.get("error", "failed")); return
            if self._save_vault(r["vault"], r["address"]):
                messagebox.showinfo("Import", "Wallet imported: " + r["address"])
        self._run_async("wallet",
            lambda: call_helper({"cmd": "import", "mnemonic": seed, "password": pw}), done)

    def unlock_wallet(self):
        vault = self._load_vault()
        if not vault:
            return
        pw = self._ask_password("Unlock vault")
        if not pw:
            return
        def done(r):
            if not r.get("ok"):
                messagebox.showerror("Unlock", r.get("error", "failed")); return
            self._set_address(r["address"])
        self._run_async("wallet",
            lambda: call_helper({"cmd": "unlock", "password": pw, "vault": vault}), done)

    # ---------- Assets (KATRUNES display; testnet only) ----------
    def _panel_assets(self, f):
        tk.Label(f, text="Assets (testnet)", bg=PANEL, fg=TEXT,
                 font=(FONT, 16, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
        tk.Label(f, text="KAT · KATRUNES · Katordinals · KATLAS plots · "
                         "Characters · Domains (.kat/.kom/.rom/.8ie). "
                         "From your local katd UTXO set cross-checked with "
                         "gateway classification; missing data shows "
                         "UNKNOWN, never zero. 1 KAT = 100,000,000 Katoshi.",
                 bg=PANEL, fg=MUTED, font=(FONT, 9), wraplength=860,
                 justify="left").pack(anchor="w", padx=18)
        grid = tk.Frame(f, bg=PANEL)
        grid.pack(fill="both", expand=True, padx=18, pady=10)
        grid.grid_columnconfigure(0, weight=1)
        grid.grid_columnconfigure(1, weight=1)
        self.asset_card_vars = {}
        for i, (key, label) in enumerate(wallet_core.ASSET_CATEGORIES):
            card = tk.Frame(grid, bg="#fafbfc", highlightbackground=LINE,
                            highlightthickness=1)
            card.grid(row=i // 2, column=i % 2, sticky="nsew",
                      padx=4, pady=4)
            tk.Label(card, text=label, bg="#fafbfc", fg=MUTED,
                     font=(FONT, 9, "bold")).pack(anchor="w", padx=10, pady=(8, 0))
            value = tk.StringVar(value="UNKNOWN")
            tk.Label(card, textvariable=value, bg="#fafbfc", fg=TEXT,
                     font=(FONT, 15, "bold")).pack(anchor="w", padx=10)
            detail = tk.StringVar(value="Unlock a wallet to load inventory.")
            tk.Label(card, textvariable=detail, bg="#fafbfc", fg=MUTED,
                     font=(FONT, 8), wraplength=380,
                     justify="left").pack(anchor="w", padx=10, pady=(0, 8))
            self.asset_card_vars[key] = (value, detail)
        self.assets_warning = tk.StringVar(value="")
        tk.Label(f, textvariable=self.assets_warning, bg=PANEL, fg=RED,
                 font=(FONT, 9, "bold"), wraplength=860,
                 justify="left").pack(anchor="w", padx=18)
        ttk.Button(f, text="Refresh assets",
                   command=self._refresh_assets).pack(anchor="w", padx=18, pady=8)

    def _assets_work(self, addr):
        """Worker: local katd UTXOs ∩ gateway classification. Either
        side failing yields UNKNOWN cards (fail-closed, no fake zero)."""
        local = classified = None
        height = None
        errors = []
        try:
            local, _total, height = local_utxos(addr)
        except Exception as e:
            errors.append("local katd: " + rpc_error_text(e))
        r = call_helper({"cmd": "utxos", "address": addr}, 30)
        if r.get("ok"):
            classified = r.get("utxos")
        else:
            errors.append("gateway classification: " + str(r.get("error", "?")))
        return wallet_core.build_asset_inventory(
            local, classified, chain_height=height,
            source_error="; ".join(errors) or None)

    def _refresh_assets(self):
        if not hasattr(self, "asset_card_vars"):
            return
        if not self.address:
            inv = wallet_core.build_asset_inventory(None, None)
            self._on_assets(inv)
            return
        addr = self.address
        self._run_async("assets", lambda: self._assets_work(addr),
                        self._on_assets)

    def _on_assets(self, inv):
        if not isinstance(inv, dict) or "cards" not in inv:
            inv = wallet_core.build_asset_inventory(
                None, None, source_error=str(inv))
        for card in inv["cards"]:
            value, detail = self.asset_card_vars[card["key"]]
            value.set(card["display"])
            detail.set(card["detail"])
        lines = list(inv.get("warnings") or [])
        lines += (inv.get("protected") or [])[:8]
        self.assets_warning.set("\n".join(lines))

    # ---------- Send ----------
    def _panel_send(self, f):
        tk.Label(f, text="Send (testnet)", bg=PANEL, fg=TEXT,
                 font=(FONT, 16, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
        tk.Label(f, text="Pick an asset first. Only plain KAT can be sent "
                         "from this wallet today: KATRUNES/Katordinals/"
                         "KATLAS/character/domain transfers have no verified "
                         "PSBT/signing builder here and block fail-closed "
                         "(protected UTXOs stay untouched). KAT is signed "
                         "locally and broadcast via your local katd "
                         "(gateway witness gate retained); protected "
                         "KatRune/Katordinal/Rare KAT/unclassified UTXOs are "
                         "excluded by local cross-check.",
                 bg=PANEL, fg=MUTED, font=(FONT, 9)).pack(anchor="w", padx=18)
        grid = tk.Frame(f, bg=PANEL); grid.pack(anchor="w", padx=18, pady=14)
        tk.Label(grid, text="Asset:", bg=PANEL, fg=TEXT, font=(FONT, 10)).grid(row=0, column=0, sticky="e", pady=4)
        self.send_asset = ttk.Combobox(
            grid, width=40, state="readonly",
            values=[label for _k, label in wallet_core.ASSET_CATEGORIES])
        self.send_asset.set(wallet_core.ASSET_LABELS["kat"])
        self.send_asset.grid(row=0, column=1, sticky="w", pady=4)
        self.send_asset.bind("<<ComboboxSelected>>", self._asset_picked)
        tk.Label(grid, text="Contact:", bg=PANEL, fg=TEXT, font=(FONT, 10)).grid(row=1, column=0, sticky="e", pady=4)
        self.send_contact = ttk.Combobox(grid, width=40, state="readonly")
        self.send_contact.grid(row=1, column=1, sticky="w", pady=4)
        self.send_contact.bind("<<ComboboxSelected>>", self._contact_picked)
        tk.Label(grid, text="To (tkat1p…):", bg=PANEL, fg=TEXT, font=(FONT, 10)).grid(row=2, column=0, sticky="e", pady=4)
        self.send_to = ttk.Entry(grid, width=64); self.send_to.grid(row=2, column=1, pady=4)
        tk.Label(grid, text="Amount (KAT; 1 KAT = 100,000,000 Katoshi):", bg=PANEL, fg=TEXT, font=(FONT, 10)).grid(row=3, column=0, sticky="e", pady=4)
        self.send_amt = ttk.Entry(grid, width=22); self.send_amt.grid(row=3, column=1, sticky="w", pady=4)
        tk.Label(grid, text="Fee rate (Katoshi/vB):", bg=PANEL, fg=TEXT, font=(FONT, 10)).grid(row=4, column=0, sticky="e", pady=4)
        self.send_fee = ttk.Entry(grid, width=22); self.send_fee.insert(0, "1")
        self.send_fee.grid(row=4, column=1, sticky="w", pady=4)
        self.send_button = ttk.Button(f, text="Send KAT", style="Accent.TButton",
                                      command=self.send)
        self.send_button.pack(anchor="w", padx=18, pady=8)
        self.send_result = tk.StringVar(value="")
        tk.Label(f, textvariable=self.send_result, bg=PANEL, fg=TEXT,
                 font=(FONT, 10), wraplength=720, justify="left").pack(anchor="w", padx=18)

    def _contact_picked(self, _e=None):
        label = self.send_contact.get()
        for c in self.contacts:
            if f"{c['label']} — {c['address']}" == label:
                self.send_to.delete(0, "end"); self.send_to.insert(0, c["address"])

    def _selected_asset_key(self):
        label = self.send_asset.get() if hasattr(self, "send_asset") else "KAT"
        for key, text in wallet_core.ASSET_CATEGORIES:
            if text == label:
                return key
        return None  # UNKNOWN selection blocks fail-closed

    def _asset_picked(self, _e=None):
        decision = wallet_core.asset_send_decision(self._selected_asset_key())
        if decision["allowed"]:
            self.send_button.configure(text="Send KAT")
            self.send_result.set("")
        else:
            label = wallet_core.ASSET_LABELS.get(
                self._selected_asset_key(), "UNKNOWN")
            self.send_button.configure(text="Send " + label + " (blocked)")
            self.send_result.set("⚠ " + decision["reason"])

    def send(self):
        # Asset/PSBT gate first: non-KAT selections block before any
        # witness probe, password prompt, signing, or broadcast.
        decision = wallet_core.asset_send_decision(self._selected_asset_key())
        if not decision["allowed"]:
            self.send_result.set("❌ Send blocked: " + decision["reason"])
            messagebox.showerror("Send blocked (fail-closed)",
                                 decision["reason"])
            return
        vault = self._load_vault()
        if not vault:
            return
        dest = self.send_to.get().strip()
        try:
            # Decimal-only amount parsing (KAT-2026-029): no float money.
            amount_sat = wallet_core.parse_amount_sat(self.send_amt.get())
            fee_rate = wallet_core.parse_fee_rate(self.send_fee.get() or "1")
        except ValueError as e:
            messagebox.showerror("Send", str(e)); return
        try:
            miner_mod.decode_taproot(dest)
        except Exception as e:
            messagebox.showerror("Send", f"Bad destination: {e}"); return
        if amount_sat < 330:
            messagebox.showerror("Send", "Minimum 0.00000330 KAT (330 Katoshi)."); return
        # Phase A value-transfer gate (KAT-2026-011/022): fresh probe
        # (never the 30s poll cache); block unless the primary agrees
        # and every RAK witness is VERIFIED + bound to its status.
        # Fetch failure / malformed / stale / disagreement / UNVERIFIED
        # all fail closed with the named reason. Worker thread: the UI
        # does not freeze on gateway timeouts.
        self.send_result.set("Checking gateways before send…")
        started = self._run_async(
            "send-gate", lambda: gateways_mod.probe_all(),
            lambda state: self._send_after_gate(state, vault, dest,
                                                amount_sat, fee_rate))
        if not started:
            self.send_result.set("Gateway check already running — wait, then retry Send.")

    def _send_after_gate(self, state, vault, dest, amount_sat, fee_rate):
        if not isinstance(state, dict) or not state.get("value_transfer_authorized"):
            reason = (state.get("value_transfer_block_reason")
                      if isinstance(state, dict) else None) \
                or (state.get("error") if isinstance(state, dict) else None) \
                or "gateway state unverified"
            self.send_result.set("❌ Send blocked: " + str(reason))
            messagebox.showerror(
                "Send blocked",
                "Value transfer blocked (fail-closed):\n" + str(reason)
                + "\n\nNo transaction was signed or broadcast.")
            return
        if not messagebox.askyesno("Confirm send (TESTNET)",
                f"Send {format_kat(amount_sat)} KAT ({amount_sat:,} Katoshi)\nto {dest}\nfee rate {fee_rate} Katoshi/vB?\n\n"
                "Signed locally, broadcast via your local katd. "
                "This is a real testnet transaction."):
            return
        pw = self._ask_password("Sign send")
        if not pw:
            return
        self.send_result.set("Signing + broadcasting via local katd…")
        def done(r):
            if r.get("ok"):
                self.send_result.set(f"✅ Sent via local katd. txid: {r['txid']}\nfee {r['feeSat']} Katoshi · "
                                     f"change {r['changeSat']} Katoshi · vsize {r['vsize']}")
                self.sent_log.insert(0, {"txid": r["txid"], "to": dest,
                    "amountSat": amount_sat, "feeSat": r["feeSat"],
                    "time": int(time.time()), "direction": "sent (local log)"})
                self.sent_log = self.sent_log[:200]
                save_json(SENT_LOG_FILE, self.sent_log)
                self._refresh_transactions(local_only=True)
                self._poll_balance_now()
            else:
                self.send_result.set("❌ Send failed: " + r.get("error", "?"))
        self._run_async("send", lambda: self._send_local(
            vault, pw, dest, amount_sat, fee_rate), done)

    def _send_local(self, vault, pw, dest, amount_sat, fee_rate):
        """KAT-2026-007/015 send path (worker thread; witness gate has
        already passed in send()): local katd UTXO set ∩ gateway-
        classified UTXOs (rare/push/unclassified/flag-stripped excluded
        locally, fail-closed) -> helper signs -> local katd
        sendrawtransaction. No gateway broadcast fallback: if katd
        cannot broadcast, the signed tx is reported NOT broadcast."""
        unlock = call_helper({"cmd": "unlock", "password": pw, "vault": vault})
        if not unlock.get("ok"):
            return unlock
        address = unlock["address"]
        try:
            local, _total, height = local_utxos(address)
        except Exception as e:
            return {"ok": False, "error": "local katd UTXO scan failed (%s) — "
                    "nothing signed or broadcast. Start katd (Node tab) and retry."
                    % rpc_error_text(e)}
        classified = call_helper({"cmd": "utxos", "address": address}, 30)
        if not classified.get("ok"):
            return {"ok": False, "error": "gateway classification unavailable (%s) — "
                    "fail-closed, nothing signed or broadcast."
                    % classified.get("error", "?")}
        spendable, excluded = wallet_core.spendable_local_utxos(
            local, classified.get("utxos"), chain_height=height)
        signed = call_helper(
            {"cmd": "sign", "asset": "kat", "password": pw, "vault": vault,
             "destination": dest, "amountSat": amount_sat,
             "feeRateSatPerVb": str(fee_rate), "utxos": spendable})
        if not signed.get("ok"):
            signed = dict(signed)
            signed["error"] = (signed.get("error", "?")
                + f" [local UTXOs {len(local)}, spendable after "
                  f"classification cross-check {len(spendable)}, "
                  f"excluded {excluded}]")
            return signed
        try:
            txid = rpc("sendrawtransaction", [signed["txHex"]], 30)
        except Exception as e:
            return {"ok": False, "error": "signed (txid %s) but local katd "
                    "broadcast failed: %s — NOT broadcast via gateway. "
                    "Check katd sync/peers and retry."
                    % (signed.get("txid"), rpc_error_text(e))}
        return {"ok": True, "txid": txid or signed["txid"],
                "feeSat": signed["feeSat"], "changeSat": signed["changeSat"],
                "vsize": signed["vsize"]}

    # ---------- Transactions ----------
    def _panel_transactions(self, f):
        tk.Label(f, text="Transactions", bg=PANEL, fg=TEXT,
                 font=(FONT, 16, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
        tk.Label(f, text="Block time in your local timezone (local katd; "
                         "gateway-labeled fallback). Amounts signed, KAT + Katoshi.",
                 bg=PANEL, fg=MUTED, font=(FONT, 9)).pack(anchor="w", padx=18)
        cols = ("time", "type", "amount", "height", "txid")
        wrap = tk.Frame(f, bg=PANEL)
        wrap.pack(fill="both", expand=True, padx=18, pady=8)
        self.tx_tree = ttk.Treeview(wrap, columns=cols, show="headings", height=14)
        for c, w, t in [("time", 205, "Time (local)"), ("type", 215, "Type"),
                        ("amount", 335, "Amount (KAT · Katoshi)"),
                        ("height", 95, "Height"), ("txid", 300, "TxID")]:
            self.tx_tree.heading(c, text=t)
            self.tx_tree.column(c, width=w, minwidth=70, stretch=False)
        xscroll = ttk.Scrollbar(wrap, orient="horizontal",
                                command=self.tx_tree.xview)
        self.tx_tree.configure(xscrollcommand=xscroll.set)
        self.tx_tree.pack(fill="both", expand=True)
        xscroll.pack(fill="x")
        ttk.Button(f, text="Refresh", command=self._refresh_transactions
                   ).pack(anchor="w", padx=18, pady=6)

    def _local_block_time(self, height):
        """Block timestamp from local katd (getblockhash -> getblock).
        Cached by height; raises on RPC failure so the caller falls
        back to labeled gateway time. No txindex needed: height is
        known from gateway activity / scantxoutset."""
        if height in self._block_time_cache:
            return self._block_time_cache[height]
        block_hash = rpc("getblockhash", [height], 5)
        block = rpc("getblock", [block_hash, 1], 5)
        t = block.get("time") if isinstance(block, dict) else None
        if not isinstance(t, int):
            raise RpcError("getblock returned no time")
        self._block_time_cache[height] = t
        return t

    def _tx_history_work(self, addr, gateway=True):
        """Worker: gateway activity (deltaSat/label/coinbase) merged
        with local scantxoutset rows; times from local katd first,
        gateway /tx blockTime labeled fallback (KAT-2026-064)."""
        items, tip = [], None
        if gateway:
            r = call_helper({"cmd": "activity", "address": addr}, 30)
            if r.get("ok"):
                items = wallet_core.normalize_activity(r.get("activity"))
                tip = r.get("indexerHeight")
        local_height = None
        try:
            utxos, _total, local_height = local_utxos(addr)
            items = wallet_core.merge_local_utxo_rows(items, utxos)
        except Exception:
            pass  # gateway rows still render; local merge is additive
        wallet_core.enrich_times(items, block_time_fn=self._local_block_time)
        missing = [i["txid"] for i in items if not i.get("time")]
        if missing and gateway:
            r = call_helper({"cmd": "tx_times", "txids": missing}, 60)
            times = r.get("times") if r.get("ok") else {}
            wallet_core.enrich_times(
                items, tx_time_fn=lambda txid: (times or {}).get(txid))
        node_blocks = (self.node_cache or {}).get("blocks")
        tip = max([h for h in (tip, local_height, node_blocks)
                   if isinstance(h, int)] or [None])
        return wallet_core.build_tx_rows(items, self.sent_log, tip)

    def _refresh_transactions(self, local_only=False):
        def render(rows):
            if hasattr(self, "tx_tree"):
                self.tx_tree.delete(*self.tx_tree.get_children())
                for r in rows[:100]:
                    self.tx_tree.insert("", "end", values=r)
            if hasattr(self, "ov_recent"):
                self.ov_recent.set("\n".join(
                    f"{r[0]}  ·  {r[1]}  ·  {r[2]}  ·  {r[4][:16]}…"
                    for r in rows[:5]) or "(none yet)")
        if not self.address:
            render(wallet_core.build_tx_rows([], self.sent_log))
            return
        addr = self.address
        self._run_async("activity",
                        lambda: self._tx_history_work(addr, gateway=not local_only),
                        lambda rows: render(rows if isinstance(rows, list) else []))

    # ---------- Contacts ----------
    def _panel_contacts(self, f):
        tk.Label(f, text="Contacts", bg=PANEL, fg=TEXT,
                 font=(FONT, 16, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
        self.contact_tree = ttk.Treeview(f, columns=("label", "address"),
                                         show="headings", height=12)
        self.contact_tree.heading("label", text="Label")
        self.contact_tree.heading("address", text="Address")
        self.contact_tree.column("label", width=220)
        self.contact_tree.column("address", width=520)
        self.contact_tree.pack(fill="both", expand=True, padx=18, pady=8)
        self.contact_tree.bind("<Double-1>", self._contact_double_click)
        row = tk.Frame(f, bg=PANEL); row.pack(anchor="w", padx=18, pady=6)
        ttk.Button(row, text="Add contact", style="Accent.TButton",
                   command=self._add_contact).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="Delete selected",
                   command=self._delete_contact).pack(side="left")
        tk.Label(f, text="Double-click a contact to send to them. Stored locally "
                         "in ~/.kat-lite-wallet/contacts.json",
                 bg=PANEL, fg=MUTED, font=(FONT, 9)).pack(anchor="w", padx=18, pady=4)

    def _refresh_contacts(self):
        if hasattr(self, "contact_tree"):
            self.contact_tree.delete(*self.contact_tree.get_children())
            for c in self.contacts:
                self.contact_tree.insert("", "end", values=(c["label"], c["address"]))
        if hasattr(self, "send_contact"):
            self.send_contact["values"] = [f"{c['label']} — {c['address']}"
                                           for c in self.contacts]

    def _add_contact(self):
        label = simpledialog.askstring("Add contact", "Label:")
        if not label:
            return
        address = simpledialog.askstring("Add contact", "tkat1p address:")
        if not address:
            return
        address = address.strip()
        try:
            miner_mod.decode_taproot(address)
        except Exception as e:
            messagebox.showerror("Add contact", f"Bad address: {e}"); return
        self.contacts.append({"label": label.strip(), "address": address})
        save_json(CONTACTS_FILE, self.contacts)
        self._refresh_contacts()

    def _delete_contact(self):
        sel = self.contact_tree.selection()
        if not sel:
            return
        label, address = self.contact_tree.item(sel[0], "values")
        self.contacts = [c for c in self.contacts
                         if not (c["label"] == label and c["address"] == address)]
        save_json(CONTACTS_FILE, self.contacts)
        self._refresh_contacts()

    def _contact_double_click(self, _e=None):
        sel = self.contact_tree.selection()
        if not sel:
            return
        _label, address = self.contact_tree.item(sel[0], "values")
        self.send_to.delete(0, "end"); self.send_to.insert(0, address)
        self.show("send")

    # ---------- Node ----------
    def _panel_node(self, f):
        tk.Label(f, text="Node (local katd)", bg=PANEL, fg=TEXT,
                 font=(FONT, 16, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
        self.node_text = tk.Text(f, height=15, wrap="word", font=(FONT, 10),
                                 bg="#fafbfc", fg=TEXT, relief="flat")
        self.node_text.pack(fill="both", expand=True, padx=18, pady=8)
        self.gateways_var = tk.StringVar(
            value="Gateways (testnet only): checking gateway1/2/3…")
        self.gateways_label = tk.Label(
            f, textvariable=self.gateways_var, bg=PANEL, fg=MUTED,
            font=(FONT, 9), justify="left", anchor="w", wraplength=900)
        self.gateways_label.pack(anchor="w", padx=18, pady=(0, 6))
        row = tk.Frame(f, bg=PANEL); row.pack(anchor="w", padx=18, pady=6)
        for label, action in [("Start katd", "start"), ("Stop katd", "stop"),
                              ("Restart katd", "restart")]:
            ttk.Button(row, text=label,
                       command=lambda a=action: self._systemctl(a)).pack(side="left", padx=(0, 8))
        tk.Label(f, text="Auto-starts on boot via systemd (katd.service). "
                         "RPC 127.0.0.1:19332, cookie ~/.kat/testnet3/.cookie",
                 bg=PANEL, fg=MUTED, font=(FONT, 9)).pack(anchor="w", padx=18, pady=4)

    def _systemctl(self, action):
        def work():
            for cmd in (["pkexec", "systemctl", action, "katd"],
                        ["systemctl", action, "katd"]):
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                    if p.returncode == 0:
                        return {"ok": True}
                except Exception:
                    continue
            return {"ok": False, "error": f"Could not {action} katd. Terminal: "
                                          f"sudo systemctl {action} katd"}
        def done(r):
            if r.get("ok"):
                messagebox.showinfo("katd", f"katd {action} OK")
            else:
                messagebox.showerror("katd", r.get("error", "failed"))
        self._run_async("systemctl", work, done)

    # ---------- Miner ----------
    def _panel_miner(self, f):
        tk.Label(f, text="Miner (RandomX, testnet)", bg=PANEL, fg=TEXT,
                 font=(FONT, 16, "bold")).pack(anchor="w", padx=18, pady=(14, 4))
        self.miner_info = tk.StringVar(value="")
        tk.Label(f, textvariable=self.miner_info, bg=PANEL, fg=TEXT,
                 font=(FONT, 10), justify="left", wraplength=720).pack(anchor="w", padx=18, pady=2)
        row = tk.Frame(f, bg=PANEL); row.pack(anchor="w", padx=18, pady=10)
        tk.Label(row, text="Threads:", bg=PANEL, fg=TEXT, font=(FONT, 10)).pack(side="left")
        self.miner_threads = tk.Spinbox(row, from_=1, to=4, width=4, font=(FONT, 10))
        self.miner_threads.pack(side="left", padx=(4, 14))
        self.mine_btn = ttk.Button(row, text="Start mining", style="Accent.TButton",
                                   command=self.toggle_mining)
        self.mine_btn.pack(side="left")
        self.miner_stats = tk.StringVar(value="Hashrate: —  ·  Hashes: 0  ·  Blocks found: 0")
        tk.Label(f, textvariable=self.miner_stats, bg=PANEL, fg=TEXT,
                 font=(FONT, 11, "bold")).pack(anchor="w", padx=18, pady=4)
        self.mine_log = tk.Text(f, height=13, wrap="word", font=(FONT, 9),
                                bg="#16181c", fg="#d6e4f0", relief="flat")
        self.mine_log.pack(fill="both", expand=True, padx=18, pady=8)
        tk.Label(f, text="Real miner: getblocktemplate → coinbase to your address → "
                         "RandomX (librandomx) → submitblock. Needs a SYNCED node; "
                         "proven on Pi: mined blocks accepted, genesis RandomX seed. "
                         "Hashrate is measured, never faked.",
                 bg=PANEL, fg=MUTED, font=(FONT, 9), wraplength=720,
                 justify="left").pack(anchor="w", padx=18, pady=4)

    def _miner_refresh_labels(self):
        if not hasattr(self, "miner_info"):
            return
        node = self.node_cache or {}
        addr = self.address or "(unlock wallet first)"
        if node.get("ok"):
            state = (f"Node blocks {node.get('blocks')} · headers {node.get('headers')} · "
                     f"peers {node.get('peers')} · difficulty {node.get('difficulty')}")
            if not node.get("headers"):
                state += "\n⚠ NOT SYNCED (headers 0) — miner will refuse until sync fixed."
        else:
            state = "Node: " + str(node.get("error", "checking…"))
        self.miner_info.set(f"Mining to: {addr}\n{state}")

    def _mine_log(self, msg):
        def append():
            self.mine_log.insert("end", msg + "\n")
            lines = int(self.mine_log.index("end-1c").split(".")[0])
            if lines > 220:
                self.mine_log.delete("1.0", f"{lines - 200}.0")
            self.mine_log.see("end")
        self._post(append)

    def toggle_mining(self):
        if self.mining:
            self.mining = False
            if self.miner:
                self.miner.stop()
            self.mine_btn.config(text="Start mining")
            self._mine_log("Stop requested.")
            return
        if not self.address:
            messagebox.showwarning("Miner", "Create/import/unlock a wallet first "
                                            "(Overview) so rewards have an address.")
            return
        try:
            threads = int(self.miner_threads.get())
        except ValueError:
            threads = 1
        self.mining = True
        self.mine_btn.config(text="Stop mining")
        self.miner = miner_mod.Miner(
            rpc=lambda m, p=None, t=10: rpc(m, p, t),
            address=self.address, threads=threads,
            log=self._mine_log, stats=self._on_miner_stats)
        def run():
            try:
                self.miner.run()
            except miner_mod.MinerError as e:
                self._mine_log("❌ " + str(e))
            except Exception as e:
                self._mine_log("❌ Miner error: " + rpc_error_text(e))
            finally:
                self.mining = False
                self._post(lambda: self.mine_btn.config(text="Start mining"))
        threading.Thread(target=run, daemon=True).start()

    def _on_miner_stats(self, s):
        def update():
            hr = s["hashrate"]
            hr_txt = f"{hr:.1f} H/s" if hr < 1000 else f"{hr/1000:.2f} kH/s"
            self.miner_stats.set(
                f"Hashrate: {hr_txt} (avg {s['avg_hashrate']:.1f} H/s)  ·  "
                f"Hashes: {s['hashes']:,}  ·  Elapsed: {int(s['elapsed'])}s  ·  "
                f"Template height: {s.get('height')} bits {s.get('bits')}  ·  "
                f"Blocks found: {s['blocks_found']}")
        self._post(update)


if __name__ == "__main__":
    App().mainloop()
