#!/usr/bin/env python3
"""Pure, GUI-free wallet safety helpers (KAT-2026-007/015/029, testnet).

Kept separate from kat_lite_wallet.py so every rule here is unit-testable
without Tk, a node, or a network:

- Vault file IO: tmp file created 0600 *before* any bytes are written,
  fsync(file) + atomic replace + fsync(dir); previous vault kept as
  ``<vault>.bak`` (0600). A corrupt/unparseable vault is a hard error
  (VaultCorruptError) — never silently treated as "no vault", which
  would let create/import overwrite the only copy.
- Amounts: Decimal-only parsing to integer Katoshi (no float anywhere
  near money). Plain decimal notation only, at most 8 decimal places.
- Password policy for NEW vaults: >= 12 chars (unlocking an existing
  vault is not policy-checked, so older vaults still open).
- Onboarding confirmation: exactly 3 distinct random word positions.
- Local-RPC UTXO cross-check (KAT-2026-007/015): a UTXO is spendable
  only if the local katd UTXO set (scantxoutset) contains it AND the
  gateway classification for the same outpoint carries explicit
  classification evidence and no protection flag (Rare KAT, push-
  envelope, Katordinal, KatRune, domain, unclassified, ...). Anything
  missing on either side fails closed.
"""
import json
import os
import re
import secrets
import time as _time
from decimal import Decimal, InvalidOperation

SAT_PER_KAT = 100_000_000
MIN_NEW_PASSWORD_LEN = 12
CONFIRM_POSITIONS = 3

_AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$")


class VaultCorruptError(RuntimeError):
    """Vault file exists but cannot be parsed/validated. Hard error:
    callers must not overwrite it or pretend no vault exists."""


# ---------- atomic 0600 JSON file IO ----------
def _fsync_dir(dirpath):
    try:
        fd = os.open(dirpath, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def save_json_atomic(path, data, mode=0o600, backup=False):
    """Write JSON to path atomically.

    The tmp file is created with `mode` from the first byte (os.open
    with mode + fchmod before write — no permissive window), fsynced,
    then os.replace()d over path, then the directory is fsynced. A
    crash/power loss leaves either the old file or the new file, never
    a torn one. With backup=True an existing path is first copied to
    path + ".bak" (same atomic/0600 discipline) before replacement.
    """
    dirpath = os.path.dirname(os.path.abspath(path))
    os.makedirs(dirpath, exist_ok=True)
    if backup and os.path.exists(path):
        with open(path, "rb") as f:
            prior = f.read()
        _write_bytes_atomic(path + ".bak", prior, mode)
    payload = json.dumps(data, indent=1).encode()
    _write_bytes_atomic(path, payload, mode)


def _write_bytes_atomic(path, payload, mode=0o600):
    dirpath = os.path.dirname(os.path.abspath(path))
    tmp = "%s.tmp-%d-%s" % (path, os.getpid(), secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)  # before any secret bytes are written
        with os.fdopen(fd, "wb") as f:
            fd = None
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _fsync_dir(dirpath)
    except BaseException:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_vault_file(path):
    """Return the vault dict, None if no vault file exists.

    Raises VaultCorruptError if the file exists but is not a JSON
    object — corrupt is a hard error, never "no vault" (KAT-2026-029).
    """
    if not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise VaultCorruptError("vault unreadable: %s" % e) from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise VaultCorruptError(
            "vault file is corrupt (not valid JSON). It was NOT "
            "overwritten. Restore from vault.json.bak or re-import "
            "your seed after moving the corrupt file aside yourself."
        ) from None
    if not isinstance(data, dict) or not data:
        raise VaultCorruptError(
            "vault file is corrupt (not a vault object). It was NOT "
            "overwritten. Restore from vault.json.bak or re-import "
            "your seed after moving the corrupt file aside yourself.")
    return data


# ---------- amounts / password / confirmation ----------
def parse_amount_sat(text):
    """Parse a KAT amount string to integer Katoshi via Decimal.

    Rejects floats-as-text with exponent notation, >8 decimal places,
    signs, thousands separators, and empty input. Raises ValueError.
    """
    if not isinstance(text, str):
        raise ValueError("amount must be text")
    s = text.strip()
    if not _AMOUNT_RE.match(s):
        raise ValueError("amount must be a plain decimal with at most "
                         "8 decimal places (e.g. 1.25)")
    try:
        sat = Decimal(s) * SAT_PER_KAT
    except InvalidOperation:
        raise ValueError("bad amount") from None
    if sat != sat.to_integral_value():
        raise ValueError("amount has more than 8 decimal places")
    return int(sat)


def parse_fee_rate(text):
    """Fee rate in Katoshi/vB as Decimal (plain decimal, > 0)."""
    if not isinstance(text, str) or not re.match(
            r"^(0|[1-9][0-9]*)(\.[0-9]{1,4})?$", text.strip()):
        raise ValueError("fee rate must be a plain decimal number")
    rate = Decimal(text.strip())
    if rate <= 0 or rate > 1000:
        raise ValueError("fee rate out of range (0 < rate <= 1000)")
    return rate


def new_password_ok(pw):
    """Policy for NEW vaults only (create/import). Existing vaults are
    unlocked without a policy check so older passwords still work."""
    return isinstance(pw, str) and len(pw) >= MIN_NEW_PASSWORD_LEN


def confirmation_positions(word_count, rng=None):
    """Exactly 3 distinct 0-based positions, sorted, chosen at random."""
    if word_count < CONFIRM_POSITIONS:
        raise ValueError("not enough words to confirm")
    pick = (rng or secrets.SystemRandom()).sample
    return sorted(pick(range(word_count), CONFIRM_POSITIONS))


def check_confirmation(words, positions, answers):
    """answers: {position: typed_word}. All 3 must match exactly
    (case/whitespace-insensitive)."""
    if len(positions) != CONFIRM_POSITIONS:
        return False
    for pos in positions:
        typed = str(answers.get(pos, "")).strip().lower()
        if not typed or typed != words[pos].strip().lower():
            return False
    return True


# ---------- local RPC UTXOs + classification cross-check ----------
def kat_decimal_to_sat(value):
    """katd RPC amount (Decimal via parse_float, or int/str) -> sat int.
    Floats are refused: money never passes through binary float."""
    if isinstance(value, float):
        raise ValueError("float amount refused")
    d = value if isinstance(value, Decimal) else Decimal(str(value))
    sat = d * SAT_PER_KAT
    if sat != sat.to_integral_value():
        raise ValueError("RPC amount not an integer number of Katoshi")
    return int(sat)


def parse_scantxoutset(result):
    """Normalize a scantxoutset result to local UTXO dicts.

    Returns (utxos, total_sat, height). Raises ValueError on any
    malformed entry — a partial/garbled local view must not be
    treated as a balance.
    """
    if not isinstance(result, dict) or result.get("success") is not True:
        raise ValueError("scantxoutset did not succeed")
    unspents = result.get("unspents")
    if not isinstance(unspents, list):
        raise ValueError("scantxoutset: unspents missing")
    utxos, total = [], 0
    for u in unspents:
        if not isinstance(u, dict):
            raise ValueError("scantxoutset: bad unspent entry")
        txid, vout = u.get("txid"), u.get("vout")
        if not (isinstance(txid, str) and re.fullmatch(r"[0-9a-f]{64}", txid)
                and isinstance(vout, int) and not isinstance(vout, bool)
                and vout >= 0):
            raise ValueError("scantxoutset: bad outpoint")
        value_sat = kat_decimal_to_sat(u.get("amount"))
        if value_sat <= 0:
            raise ValueError("scantxoutset: non-positive amount")
        height = u.get("height")
        utxos.append({
            "txid": txid, "vout": vout, "valueSat": value_sat,
            "height": height if isinstance(height, int) else None,
            "coinbase": u.get("coinbase") is True,
        })
        total += value_sat
    declared = result.get("total_amount")
    if declared is not None and kat_decimal_to_sat(declared) != total:
        raise ValueError("scantxoutset: total_amount != sum(unspents)")
    height = result.get("height")
    return utxos, total, height if isinstance(height, int) else None


_PROTECT_FLAGS = ("protected", "inscribed", "locked", "domain", "isDomain",
                  "katDomain", "unclassified", "protectionUnknown",
                  "pushEnvelope", "push_envelope", "hasPushEnvelope",
                  "rareSatOnly", "isRareSat")
_PROTECT_LISTS = ("inscriptions", "inscriptionIds", "runeBalances", "runes",
                  "balances", "rareSat", "rareSats", "rare_sat", "domains",
                  "pushEnvelopes", "envelopes")


def _non_empty(v):
    if isinstance(v, (list, dict, str)):
        return len(v) > 0
    return v is True


def classification_protected(u):
    """True if gateway classification marks this UTXO protected, or if
    classification evidence is missing (fail-closed, KAT-2026-015):
    Rare KAT / push-envelope / Katordinal / KatRune / domain / explicitly
    unclassified / flag-stripped responses are never spendable."""
    if not isinstance(u, dict):
        return True
    evidence = (u.get("hasClassified") is True
                or (isinstance(u.get("protected"), bool)
                    and isinstance(u.get("spendable"), bool)))
    if not evidence:
        return True
    if u.get("hasClassified") is False or u.get("classified") is False:
        return True
    if u.get("classification") == "unclassified":
        return True
    if u.get("spendable") is False or u.get("spendableAsPlainKat") is False:
        return True
    if any(u.get(k) is True for k in _PROTECT_FLAGS):
        return True
    if any(_non_empty(u.get(k)) for k in _PROTECT_LISTS):
        return True
    return False


def spendable_local_utxos(local_utxos, classified_utxos, chain_height=None):
    """Intersect local katd UTXOs with gateway-classified UTXOs.

    Spendable requires: present in BOTH, identical valueSat, explicit
    classification evidence with no protection flag, and not an
    immature coinbase (<100 confirmations when height is known;
    unknown height + coinbase fails closed). Returns (spendable,
    excluded_count) where spendable entries carry the gateway record
    (so the signer's own coin selection re-checks the same flags).
    """
    by_outpoint = {}
    for u in classified_utxos or []:
        if isinstance(u, dict) and isinstance(u.get("txid"), str):
            by_outpoint[(u["txid"], u.get("vout"))] = u
    spendable, excluded = [], 0
    seen = set()
    for local in local_utxos or []:
        key = (local.get("txid"), local.get("vout"))
        if key in seen:
            excluded += 1
            continue
        seen.add(key)
        gw = by_outpoint.get(key)
        if gw is None or gw.get("valueSat") != local.get("valueSat"):
            excluded += 1  # not classified / value mismatch: fail closed
            continue
        if classification_protected(gw):
            excluded += 1
            continue
        if local.get("coinbase"):
            h, lh = chain_height, local.get("height")
            if not (isinstance(h, int) and isinstance(lh, int)
                    and h - lh + 1 >= 100):
                excluded += 1
                continue
        merged = dict(gw)
        merged["valueSat"] = local["valueSat"]
        merged["coinbase"] = bool(local.get("coinbase"))
        if isinstance(local.get("height"), int) and isinstance(chain_height, int):
            merged["confirmations"] = max(0, chain_height - local["height"] + 1)
        spendable.append(merged)
    return spendable, excluded


# ---------- transaction history (KAT-2026-064) ----------
# Live gateway /address activity shape (verified 2026-12-29):
#   {txid, height, confirmations, type, label, receivedSat, sentSat,
#    deltaSat, coinbase}  — NO time field, amount is deltaSat.
# The old helper mapped amountSat/time names that do not exist, so the
# Pi wallet showed "—" for every Time and Amount. Block time comes
# from local katd first (getblockhash -> getblock.time, cached by
# height in the GUI); the gateway /tx blockTime is a labeled fallback.
# scantxoutset has no timestamps and only sees unspent outputs, so it
# can add coinbase/receive rows (height+amount+coinbase flag) but can
# never supply history times or spent sends on its own.

COINBASE_MATURITY_CONF = 100


def _int_or_none(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def normalize_activity(raw_items):
    """Gateway activity items -> canonical history dicts.

    Accepts both the live shape (deltaSat/receivedSat/sentSat/label/
    coinbase) and the helper's older names (amountSat/direction/time)
    so a gateway rename degrades to labels, never blank dashes.
    Malformed entries are skipped, never guessed."""
    items = []
    for a in raw_items or []:
        if not isinstance(a, dict):
            continue
        txid = a.get("txid") or a.get("hash") or a.get("id") or ""
        if not isinstance(txid, str) or not txid:
            continue
        amount = None
        for key in ("deltaSat", "amountSat", "netSat", "valueSat"):
            amount = _int_or_none(a.get(key))
            if amount is not None:
                break
        if amount is None and _int_or_none(a.get("receivedSat")) is not None \
                and _int_or_none(a.get("sentSat")) is not None:
            amount = a["receivedSat"] - a["sentSat"]
        label = a.get("label") if isinstance(a.get("label"), str) else ""
        kind_raw = str(a.get("type") or a.get("direction") or "").lower()
        coinbase = a.get("coinbase") is True or kind_raw == "coinbase"
        if coinbase:
            kind = "coinbase"
        elif "faucet" in label.lower() or kind_raw == "faucet":
            kind = "faucet"
        elif amount is not None and amount > 0:
            kind = "received"
        elif amount is not None and amount < 0:
            kind = "sent"
        elif amount == 0:
            kind = "self"
        else:
            kind = kind_raw or "transfer"
        items.append({
            "txid": txid,
            "height": _int_or_none(a.get("height", a.get("blockHeight"))),
            "confirmations": _int_or_none(a.get("confirmations")),
            "time": _int_or_none(a.get("time", a.get("timestamp",
                                                     a.get("blockTime")))),
            "timeSource": a.get("timeSource") if a.get("time") else None,
            "amountSat": amount,
            "receivedSat": _int_or_none(a.get("receivedSat")),
            "sentSat": _int_or_none(a.get("sentSat")),
            "coinbase": coinbase,
            "kind": kind,
            "label": label,
            "source": a.get("source") or "gateway",
        })
    return items


def confirmations_for(item, tip_height):
    conf = _int_or_none(item.get("confirmations"))
    if conf is not None:
        return conf
    h, tip = _int_or_none(item.get("height")), _int_or_none(tip_height)
    if h is not None and tip is not None and tip >= h:
        return tip - h + 1
    return None


def coinbase_status(item, tip_height=None):
    """'mature' / 'immature N/100 conf' / 'maturity unknown'."""
    conf = confirmations_for(item, tip_height)
    if conf is None:
        return "maturity unknown"
    if conf >= COINBASE_MATURITY_CONF:
        return "mature"
    return "immature %d/%d conf" % (conf, COINBASE_MATURITY_CONF)


def format_signed_amount(amount_sat):
    """+12.37500000 KAT (+1,237,500,000 Katoshi); sign always shown.
    Unknown amount is a named label, never a bare dash."""
    sat = _int_or_none(amount_sat)
    if sat is None:
        return "amount unknown"
    sign = "+" if sat >= 0 else "-"
    mag = abs(sat)
    return "%s%d.%08d KAT (%s%s Katoshi)" % (
        sign, mag // SAT_PER_KAT, mag % SAT_PER_KAT,
        sign, format(mag, ","))


def format_block_time(ts, time_source=None):
    """Block timestamp in the Pi's local timezone (with zone abbrev).
    Gateway-sourced times are labeled; unknown is named, not dashed."""
    t = _int_or_none(ts)
    if t is None or t <= 0:
        return "time unknown"
    try:
        text = _time.strftime("%d %b %Y %H:%M %Z", _time.localtime(t))
    except (OverflowError, OSError, ValueError):
        return "time unknown"
    if time_source == "gateway":
        text += " (gateway)"
    return text


def enrich_times(items, block_time_fn=None, tx_time_fn=None):
    """Fill missing item times in place. Local RPC block time by
    height first (block_time_fn), gateway /tx blockTime second
    (tx_time_fn, labeled). Per-item failures leave 'time unknown';
    one bad height never blanks the rest. Returns items."""
    cache = {}
    for item in items:
        if _int_or_none(item.get("time")):
            continue
        h = _int_or_none(item.get("height"))
        if block_time_fn is not None and h is not None:
            if h not in cache:
                try:
                    cache[h] = _int_or_none(block_time_fn(h))
                except Exception:
                    cache[h] = None
            if cache[h]:
                item["time"], item["timeSource"] = cache[h], "local katd"
                continue
        if tx_time_fn is not None:
            try:
                t = _int_or_none(tx_time_fn(item["txid"]))
            except Exception:
                t = None
            if t:
                item["time"], item["timeSource"] = t, "gateway"
    return items


def merge_local_utxo_rows(items, local_utxos):
    """Add rows for local scantxoutset UTXOs the gateway activity
    missed (e.g. fresh coinbase) and mark coinbase on matches.
    Amount is the UTXO value (+); grouped per txid. Local rows are
    labeled source='local katd'. Returns items (new list)."""
    by_txid = {i["txid"]: i for i in items}
    grouped = {}
    for u in local_utxos or []:
        if not isinstance(u, dict) or not isinstance(u.get("txid"), str):
            continue
        if u["txid"] in by_txid:
            if u.get("coinbase"):
                by_txid[u["txid"]]["coinbase"] = True
                by_txid[u["txid"]]["kind"] = "coinbase"
            continue
        g = grouped.setdefault(u["txid"], {
            "txid": u["txid"], "height": _int_or_none(u.get("height")),
            "confirmations": None, "time": None, "timeSource": None,
            "amountSat": 0, "receivedSat": None, "sentSat": None,
            "coinbase": False, "kind": "received", "label": "",
            "source": "local katd"})
        g["amountSat"] += _int_or_none(u.get("valueSat")) or 0
        if u.get("coinbase"):
            g["coinbase"], g["kind"] = True, "coinbase"
        if g["height"] is None:
            g["height"] = _int_or_none(u.get("height"))
    return items + list(grouped.values())


_KIND_TEXT = {"coinbase": "Coinbase (mined)", "faucet": "Faucet",
              "received": "Received", "sent": "Sent",
              "self": "Self-transfer", "transfer": "Transfer"}


def tx_type_text(item, tip_height=None):
    kind = item.get("kind") or "transfer"
    text = _KIND_TEXT.get(kind, kind.capitalize())
    if kind == "coinbase":
        text += " · " + coinbase_status(item, tip_height)
    elif kind == "faucet" and "possible" in (item.get("label") or ""):
        text += " (possible, sender not verified)"
    conf = confirmations_for(item, tip_height)
    if item.get("height") is None and conf in (None, 0):
        text += " · unconfirmed"
    return text


def build_tx_rows(items, sent_log=None, tip_height=None):
    """(time, type, amount, height, txid) rows, newest first.
    Unconfirmed local sent-log entries lead; gateway/local rows sort
    by height desc. No bare dashes where data exists; genuinely
    missing data gets a named label ('time unknown', 'unconfirmed')."""
    seen = {i["txid"] for i in items}
    rows = []
    for s in sent_log or []:
        if not isinstance(s, dict) or s.get("txid") in seen:
            continue
        amt = _int_or_none(s.get("amountSat"))
        rows.append((format_block_time(s.get("time"), "local log"),
                     "Sent · unconfirmed (local log)",
                     format_signed_amount(-amt if amt is not None else None),
                     "unconfirmed", s.get("txid") or ""))
    ordered = sorted(items, key=lambda i: (
        _int_or_none(i.get("height")) is not None,
        _int_or_none(i.get("height")) or 0), reverse=True)
    for item in ordered:
        h = _int_or_none(item.get("height"))
        rows.append((
            format_block_time(item.get("time"), item.get("timeSource")),
            tx_type_text(item, tip_height),
            format_signed_amount(item.get("amountSat")),
            h if h is not None else "unconfirmed",
            item["txid"]))
    return rows


# ---------- responsive layout (KAT-2026-065) ----------
# Pi photo: top balance clipped both sides (".09...KA" for
# 109.00000180 KAT), address+balance clutter, resize/fullscreen cut
# off. Root: fixed 980x640/min 860x560 + pack() top bar with a
# 62-char bold address and 18pt balance and no wrap/shrink — Tk pack
# clips both ends when the window is narrower than requested.
# Pure decisions here; the GUI applies them on <Configure>.
TOPBAR_STACK_WIDTH = 900    # below this, balance stacks under address
SIDEBAR_NARROW_WIDTH = 900


def window_size(screen_w, screen_h):
    """(width, height, min_w, min_h) fitting the actual Pi screen:
    never larger than the screen (fullscreen/taskbar safe), min size
    small enough for 800x480-class displays."""
    sw = screen_w if _int_or_none(screen_w) and screen_w > 0 else 1024
    sh = screen_h if _int_or_none(screen_h) and screen_h > 0 else 600
    width = max(640, min(1180, sw - 24))
    height = max(440, min(760, sh - 64))
    min_w = max(560, min(720, sw - 16))
    min_h = max(400, min(480, sh - 32))
    return width, height, min(min_w, width), min(min_h, height)


def topbar_layout(width):
    """Stack/wrap/font decisions for a top-bar width in px.
    Balance font steps down before anything can clip; the full
    '109.00000180 KAT' (16 chars) fits at every step."""
    w = width if _int_or_none(width) and width > 0 else 1024
    if w < TOPBAR_STACK_WIDTH:
        return {"stacked": True, "balance_font": 15,
                "address_wrap": max(240, w - 120),
                "balance_wrap": max(240, w - 120),
                "sidebar_width": 132}
    return {"stacked": False,
            "balance_font": 16 if w < 1120 else 18,
            "address_wrap": max(300, w - 430),
            "balance_wrap": 340,
            "sidebar_width": 170}


# ---------- asset inventory + send selector (KATRUNES, 2026-12-29) ----------
# Display rename only: user-facing "KATRUNES / KatRune"; gateway JSON
# fields (runes, runeBalances, runeId, ...) and protocol encoding are
# unchanged. Inventory is derived ONLY from the intersection of the
# local katd UTXO set (scantxoutset) and gateway classification for
# the same outpoints. Missing local data, missing classification, a
# value mismatch, or an unrecognized asset shape is UNKNOWN — never
# rendered as zero and never invented. Non-KAT assets have no verified
# transfer/PSBT builder in this wallet, so selecting one blocks
# signing fail-closed; protected UTXOs are never spent as plain KAT.
DOMAIN_SUFFIXES = (".kat", ".kom", ".rom", ".8ie")
ASSET_CATEGORIES = (
    ("kat", "KAT"),
    ("katrunes", "KATRUNES"),
    ("katordinals", "Katordinals"),
    ("katlas", "KATLAS plots"),
    ("characters", "Characters"),
    ("domains", "Domains (.kat/.kom/.rom/.8ie)"),
)
ASSET_LABELS = dict(ASSET_CATEGORIES)


def _clean_label(v, limit=80):
    if isinstance(v, bool) or v is None:
        return None
    s = str(v).strip()
    if not s:
        return None
    s = "".join(c if c.isprintable() else "?" for c in s)
    return s[:limit]


def _entries(v):
    """Normalize a classification asset field to a list of entries.
    Dict -> [{name: key, amount: value}] (runeBalances shape)."""
    if isinstance(v, dict):
        return [{"name": k, "amount": val} for k, val in v.items()]
    if isinstance(v, (list, tuple)):
        return list(v)
    if v is None or v is False:
        return []
    return [v]


def _entry_name(e, keys=("name", "domain", "hostname", "title", "label",
                         "id", "inscriptionId", "runeId", "plotId")):
    if isinstance(e, dict):
        for k in keys:
            name = _clean_label(e.get(k))
            if name:
                return name
        return None
    return _clean_label(e)


def _domain_suffix(name):
    low = (name or "").lower()
    for suffix in DOMAIN_SUFFIXES:
        if low.endswith(suffix) and len(low) > len(suffix):
            return suffix
    return None


def _classify_entry(e, default):
    """Bucket one inscription-like entry by explicit metadata only.
    No metadata -> the default bucket (Katordinals for inscriptions);
    a domain suffix always wins so .kat/.kom/.rom/.8ie names land on
    the Domains card even when carried as inscriptions."""
    name = _entry_name(e)
    if _domain_suffix(name):
        return "domains", name
    if isinstance(e, dict):
        meta = " ".join(str(e.get(k) or "") for k in
                        ("type", "kind", "category", "collection",
                         "assetType", "name", "title")).lower()
        if "katlas" in meta or "plot" in meta or e.get("plotId") is not None:
            return "katlas", name
        if "character" in meta or e.get("characterId") is not None:
            return "characters", name
    return default, name


def _utxo_assets(u):
    """(items, unknown_reasons) for one classified gateway UTXO.
    items: [(category_key, display_text)]. Unrecognized non-empty
    asset fields yield UNKNOWN reasons, not guesses."""
    items, unknown = [], []
    # KATRUNES: runeBalances / runes (JSON field names unchanged).
    for field in ("runeBalances", "runes", "katrunes", "katRuneBalances"):
        for e in _entries(u.get(field)):
            name = _entry_name(e)
            amount = e.get("amount", e.get("balance")) if isinstance(e, dict) else None
            if name is None:
                unknown.append("KatRune entry without a name/id (UNKNOWN)")
                continue
            if isinstance(amount, int) and not isinstance(amount, bool):
                # Divisibility is not in the classification payload:
                # show raw units, never a converted/fake amount.
                items.append(("katrunes",
                              "%s — %s raw units (divisibility UNKNOWN)"
                              % (name, format(amount, ","))))
            elif amount is None:
                items.append(("katrunes", "%s — amount UNKNOWN" % name))
            else:
                items.append(("katrunes",
                              "%s — amount UNKNOWN (unrecognized shape)" % name))
    # Ambiguous generic balances: protected, but not guessed as KatRunes
    # unless an entry explicitly carries a KatRune id/name+amount shape.
    for e in _entries(u.get("balances")):
        if isinstance(e, dict) and (e.get("runeId") is not None
                                    or e.get("rune") is not None):
            name = _clean_label(e.get("rune") or e.get("runeId")
                                or e.get("name"))
            items.append(("katrunes", "%s — amount UNKNOWN" % (name or "UNKNOWN")))
        elif e not in (None, False, "", [], {}):
            unknown.append("unrecognized balances entry (UNKNOWN asset)")
    # Katordinals / KATLAS plots / characters / domains carried as
    # inscriptions, plus explicit per-category fields when present.
    for field, default in (("inscriptions", "katordinals"),
                           ("inscriptionIds", "katordinals"),
                           ("katordinals", "katordinals"),
                           ("katlas", "katlas"), ("katlasPlots", "katlas"),
                           ("plots", "katlas"),
                           ("characters", "characters"),
                           ("character", "characters")):
        for e in _entries(u.get(field)):
            key, name = _classify_entry(e, default)
            items.append((key, name or "UNKNOWN id"))
    if u.get("inscribed") is True and not any(
            k in ("katordinals", "katlas", "characters", "domains")
            for k, _ in items):
        items.append(("katordinals", "UNKNOWN id (inscribed flag only)"))
    # Domains: explicit fields; only the four known suffixes count.
    domain_values = list(_entries(u.get("domains")))
    for field in ("domain", "katDomain", "domainName"):
        if isinstance(u.get(field), str) and u[field].strip():
            domain_values.append(u[field])
    for e in domain_values:
        name = _entry_name(e)
        if name and _domain_suffix(name):
            if ("domains", name) not in items:
                items.append(("domains", name))
        else:
            unknown.append("domain-like entry %r with UNKNOWN suffix"
                           % (name or "UNKNOWN"))
    if (u.get("isDomain") is True or u.get("katDomain") is True) \
            and not any(k == "domains" for k, _ in items):
        items.append(("domains", "UNKNOWN name (domain flag only)"))
    return items, unknown


def _has_classification_evidence(u):
    return isinstance(u, dict) and (
        u.get("hasClassified") is True
        or (isinstance(u.get("protected"), bool)
            and isinstance(u.get("spendable"), bool)))


def build_asset_inventory(local_utxos, classified_utxos,
                          chain_height=None, source_error=None):
    """Asset cards from local ∩ classified UTXOs. Either side None
    (katd/gateway unreachable) -> UNKNOWN cards, no fake zeroes.
    Returns {cards, warnings, protected, unknown_utxos,
    total_kat_sat, spendable_kat_sat, source_error}."""
    cards = {key: {"key": key, "label": label, "items": [],
                   "count": None, "display": "UNKNOWN", "detail": ""}
             for key, label in ASSET_CATEGORIES}
    inv = {"cards": [cards[k] for k, _ in ASSET_CATEGORIES],
           "warnings": [], "protected": [], "unknown_utxos": 0,
           "total_kat_sat": None, "spendable_kat_sat": None,
           "source_error": source_error}
    if local_utxos is None or classified_utxos is None:
        missing = "local katd" if local_utxos is None else "gateway classification"
        for card in inv["cards"]:
            card["detail"] = "%s unavailable — inventory UNKNOWN" % missing
        inv["warnings"].append(
            "⚠ Asset inventory UNKNOWN: %s unavailable. Nothing is "
            "shown as zero; sends stay fail-closed." % missing)
        if source_error:
            inv["warnings"].append(str(source_error)[:240])
        return inv
    by_outpoint = {}
    for u in classified_utxos or []:
        if isinstance(u, dict) and isinstance(u.get("txid"), str):
            by_outpoint[(u["txid"], u.get("vout"))] = u
    total_sat = sum(u.get("valueSat") or 0 for u in local_utxos)
    spendable, _excluded = spendable_local_utxos(
        local_utxos, classified_utxos, chain_height=chain_height)
    spendable_sat = sum(u.get("valueSat") or 0 for u in spendable)
    inv["total_kat_sat"], inv["spendable_kat_sat"] = total_sat, spendable_sat
    unknown = 0
    for local in local_utxos:
        key = (local.get("txid"), local.get("vout"))
        gw = by_outpoint.get(key)
        outpoint = "%s:%s" % (str(key[0])[:12], key[1])
        if gw is None or gw.get("valueSat") != local.get("valueSat") \
                or not _has_classification_evidence(gw) \
                or gw.get("hasClassified") is False \
                or gw.get("classified") is False \
                or gw.get("classification") == "unclassified" \
                or gw.get("unclassified") is True:
            unknown += 1
            inv["protected"].append(
                "%s — UNKNOWN classification (protected, never spent)"
                % outpoint)
            continue
        items, reasons = _utxo_assets(gw)
        for cat, text in items:
            cards[cat]["items"].append("%s · %s" % (text, outpoint))
        for reason in reasons:
            unknown += 1
            inv["protected"].append("%s — %s (protected)" % (outpoint, reason))
        if classification_protected(gw):
            cats = sorted({ASSET_LABELS[c] for c, _ in items})
            if any(_non_empty(gw.get(k)) for k in
                   ("rareSat", "rareSats", "rare_sat")) \
                    or gw.get("rareSatOnly") is True \
                    or gw.get("isRareSat") is True:
                cats.append("Rare KATs")
            inv["protected"].append(
                "%s — protected UTXO (%s; %s Katoshi locked, excluded "
                "from plain KAT sends)"
                % (outpoint, ", ".join(cats) if cats else "Rare KAT/"
                   "push-envelope/locked/UNKNOWN",
                   format(local.get("valueSat") or 0, ",")))
    inv["unknown_utxos"] = unknown
    kat = cards["kat"]
    kat["count"] = len(local_utxos)
    kat["display"] = "%d.%08d KAT" % (total_sat // SAT_PER_KAT,
                                      total_sat % SAT_PER_KAT)
    kat["detail"] = ("%s Katoshi total · %s Katoshi spendable as plain "
                     "KAT · %s Katoshi in protected/UNKNOWN UTXOs"
                     % (format(total_sat, ","), format(spendable_sat, ","),
                        format(total_sat - spendable_sat, ",")))
    for key, _label in ASSET_CATEGORIES[1:]:
        card = cards[key]
        n = len(card["items"])
        card["count"] = n if unknown == 0 else None
        if unknown and n == 0:
            card["display"] = "UNKNOWN"
        elif unknown:
            card["display"] = "≥ %d · UNKNOWN" % n
        else:
            card["display"] = str(n)
        card["detail"] = ("; ".join(card["items"][:6])
                          + ("; …" if n > 6 else "")
                          or ("none found in classified UTXOs"
                              if unknown == 0 else
                              "may be hidden in %d UNKNOWN UTXO(s)" % unknown))
    if inv["protected"]:
        inv["warnings"].append(
            "⚠ %d protected/UNKNOWN UTXO(s) excluded from plain KAT "
            "sends — KatRunes/Katordinals/KATLAS/characters/domains/"
            "Rare KATs are never spent as KAT or used for fees."
            % len(inv["protected"]))
    if unknown:
        inv["warnings"].append(
            "⚠ %d UTXO(s) have UNKNOWN classification — asset counts "
            "are lower bounds (UNKNOWN), not zeroes." % unknown)
    return inv


def asset_send_decision(asset_key, psbt=None):
    """Fail-closed send gate for the asset selector. Only plain KAT
    has a verified local signing path in this wallet (and it still
    requires the gateway witness gate + protected-UTXO cross-check).
    Any other asset, an unknown selection, or any PSBT supplied to
    this wallet blocks before signing — no partial/fake transfer."""
    if psbt:
        return {"allowed": False, "asset": asset_key,
                "reason": "PSBT signing is not verified in the Pi wallet "
                          "— blocked fail-closed, nothing signed."}
    if asset_key == "kat":
        return {"allowed": True, "asset": "kat",
                "reason": "Plain KAT: local signing after the witness "
                          "gate and protected-UTXO cross-check."}
    label = ASSET_LABELS.get(asset_key)
    if label is None:
        return {"allowed": False, "asset": asset_key,
                "reason": "UNKNOWN asset selection — blocked fail-closed, "
                          "nothing signed."}
    return {"allowed": False, "asset": asset_key,
            "reason": "%s transfer has no verified PSBT/signing builder "
                      "in the Pi wallet yet — blocked fail-closed. The "
                      "protected UTXO stays untouched; nothing was "
                      "signed or broadcast." % label}
