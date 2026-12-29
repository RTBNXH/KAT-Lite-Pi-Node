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
  classification evidence and no protection flag (rare-sat, push-
  envelope, inscription, rune, domain, unclassified, ...). Anything
  missing on either side fails closed.
"""
import json
import os
import re
import secrets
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
    rare-sat / push-envelope / inscription / rune / domain / explicitly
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
