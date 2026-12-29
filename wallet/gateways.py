"""KAT gateway list + value-transfer gate (Phase A, 2026-12-29).

Reads /status (and /witness on the RAK gateways) from the three KAT
testnet gateways and reports height/peers/indexer lag/source plus a
disagreement warning, mirroring the portal gateway-failover module
(KAT-Five-Guardians PR #2, commit 221107ca).

Phase A remediation (KAT-2026-008/011/022, Pi side):
- Every request carries an explicit User-Agent. The default Python UA
  gets Cloudflare 403 on gateway2/3 (verified live 2026-12-29);
  "KAT-Lite-Pi-Node/1.0" gets 200 on all three.
- Strict validators: height must be an int (never bool/str/float),
  best/genesis hashes 64-hex, genesis == canonical, witness
  observedAt/expiresAt numeric (never bool/str), sig base64 64 bytes.
- Witness is bound to its own gateway's /status (height, best hash,
  genesis must match exactly) and its Ed25519 signature is verified
  in pure Python (stdlib has no Ed25519; verifier below is RFC 8032
  verify-only, no signing, no keys). If verification cannot run the
  witness is UNVERIFIED — never faked as VERIFIED.
- cross_check() sets value_transfer_authorized=True ONLY when the
  primary is valid, every gateway answered with well-formed data,
  every RAK witness is VERIFIED + bound to its status, heights agree
  with the primary within MAX_HEIGHT_GAP, and same-height hashes
  match. Fetch failure, malformed data, stale/expired witness,
  disagreement, or an UNVERIFIED witness all fail closed
  (value_transfer_authorized=False with a named block reason).
  kat_lite_wallet.send() re-probes fresh and blocks on False.

Phase 2 Sybil/eclipse (2026-12-29): value transfer additionally
requires peer-diversity ok on every gateway (wallet/peer_diversity.py);
missing/eclipse-risk diversity blocks fail-closed.

Primary (AWS) is unsigned; gateway2/3 are RAK Pi witnesses with
pinned Ed25519 pubkeys and DEGRADED PARITY indexers (441 vs 944
inscriptions at last check) — labeled, never complete.
Testnet only — mainnet not live.
1 KAT = 100,000,000 Katoshi (display unit only).
"""
import base64
import binascii
import hashlib
import json
import math
import re
import time
import urllib.error
import urllib.request

try:
    import peer_diversity as _pd
except ImportError:  # package-style import fallback
    from wallet import peer_diversity as _pd  # type: ignore

BOOTSTRAP_SEEDS = _pd.BOOTSTRAP_SEEDS
DNS_SEED_PLAN = _pd.DNS_SEED_PLAN
evaluate_diversity = _pd.evaluate_diversity

GENESIS = "00000000099973128de7aa365e79c0ef1493fd8f1e7ece02b0d7e3ed18f4d878"

# Explicit UA on EVERY gateway request (KAT-2026-008): Cloudflare in
# front of gateway2/3 returns 403 for the default Python-urllib UA.
USER_AGENT = "KAT-Lite-Pi-Node/1.0"

GATEWAYS = [
    {"id": "gateway1", "label": "Gateway 1 · AWS (primary, unsigned)",
     "base": "https://gateway.8ie8ieengine.xyz", "primary": True,
     "witness_pubkey": None},
    {"id": "gateway2", "label": "Gateway 2 · RAK Pi (witness, degraded parity)",
     "base": "https://gateway2.8ie8ieengine.xyz", "primary": False,
     "witness_pubkey": "de61b69009e0e3f63ff15b90df22b7123809be73f6abbbaa4560f1370a4d8433"},
    {"id": "gateway3", "label": "Gateway 3 · RAK Pi (witness, degraded parity)",
     "base": "https://gateway3.8ie8ieengine.xyz", "primary": False,
     "witness_pubkey": "2892389f35abb4155dd6484aef5769717d84e735661a14166df53c9520164992"},
]

TIMEOUT_SEC = 3
MAX_HEIGHT_GAP = 5
# Witness freshness: live witnesses expire observedAt+120s. A witness
# observed longer ago than this, or dated in the future beyond clock
# skew, is stale and blocks value transfer (fail-closed).
MAX_WITNESS_AGE_SEC = 300
MAX_CLOCK_SKEW_SEC = 60
# A probe older than this cannot authorize a send; send() re-probes.
MAX_PROBE_AGE_SEC = 60

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def _is_int(v):
    """True only for a real int — bool is a subclass, reject it."""
    return type(v) is int


def _is_number(v):
    return type(v) in (int, float) and math.isfinite(v)


def _is_hex64(v):
    return isinstance(v, str) and bool(_HEX64.match(v))


def _fetch_json(url, timeout=TIMEOUT_SEC):
    req = urllib.request.Request(url, headers={
        "accept": "application/json",
        "User-Agent": USER_AGENT,
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# --- Ed25519 verify-only (RFC 8032), pure Python, no keys/signing ---
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if (x * x - xx) % _ED_Q != 0:
        raise ValueError("point not on curve")
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_B = (_ed_xrecover(4 * pow(5, _ED_Q - 2, _ED_Q) % _ED_Q),
         4 * pow(5, _ED_Q - 2, _ED_Q) % _ED_Q)
_ED_IDENTITY = (0, 1)


def _ed_add(p, q_):
    x1, y1 = p
    x2, y2 = q_
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _ED_Q - 2, _ED_Q) % _ED_Q
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _ED_Q - 2, _ED_Q) % _ED_Q
    return (x3, y3)


def _ed_mul(p, e):
    """Scalar multiplication in extended coordinates (a=-1 twisted
    Edwards formulas) — one modular inverse at the end instead of one
    per addition, so verification stays fast on a Pi."""
    def to_ext(pt):
        x, y = pt
        return (x, y, 1, x * y % _ED_Q)

    def add_ext(p1, p2):
        x1, y1, z1, t1 = p1
        x2, y2, z2, t2 = p2
        a = (y1 - x1) * (y2 - x2) % _ED_Q
        b = (y1 + x1) * (y2 + x2) % _ED_Q
        c = 2 * _ED_D * t1 * t2 % _ED_Q
        d = 2 * z1 * z2 % _ED_Q
        e_, f, g, h = b - a, d - c, d + c, b + a
        return (e_ * f % _ED_Q, g * h % _ED_Q, f * g % _ED_Q, e_ * h % _ED_Q)

    def double_ext(p1):
        x1, y1, z1, _t1 = p1
        a = x1 * x1 % _ED_Q
        b = y1 * y1 % _ED_Q
        c = 2 * z1 * z1 % _ED_Q
        d = -a % _ED_Q
        e_ = ((x1 + y1) * (x1 + y1) - a - b) % _ED_Q
        g = (d + b) % _ED_Q
        f = (g - c) % _ED_Q
        h = (d - b) % _ED_Q
        return (e_ * f % _ED_Q, g * h % _ED_Q, f * g % _ED_Q, e_ * h % _ED_Q)

    result = to_ext(_ED_IDENTITY)
    addend = to_ext(p)
    while e > 0:
        if e & 1:
            result = add_ext(result, addend)
        addend = double_ext(addend)
        e >>= 1
    x, y, z, _t = result
    z_inv = pow(z, _ED_Q - 2, _ED_Q)
    return (x * z_inv % _ED_Q, y * z_inv % _ED_Q)


def _ed_decode(data):
    if len(data) != 32:
        raise ValueError("bad point length")
    bits = int.from_bytes(data, "little")
    sign = (bits >> 255) & 1
    y = bits & ((1 << 255) - 1)
    if y >= _ED_Q:
        raise ValueError("y out of range")
    x = _ed_xrecover(y)
    if x % 2 != sign:
        x = _ED_Q - x
    if (-x * x + y * y - 1 - _ED_D * x * x * y * y) % _ED_Q != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _ed25519_verify(pubkey_bytes, sig_bytes, message):
    """RFC 8032 verification: [S]B == R + [H(R||A||M)]A.

    Returns True/False. Raises only on malformed encodings, which the
    caller treats as INVALID (never as verified). Small-order public
    keys / R values are rejected.
    """
    if len(pubkey_bytes) != 32 or len(sig_bytes) != 64:
        return False
    r_enc, s = sig_bytes[:32], int.from_bytes(sig_bytes[32:], "little")
    if s >= _ED_L:
        return False
    try:
        a_point = _ed_decode(pubkey_bytes)
        r_point = _ed_decode(r_enc)
    except ValueError:
        return False  # malformed point encoding: INVALID, not UNVERIFIED
    if _ed_mul(a_point, 8) == _ED_IDENTITY or _ed_mul(r_point, 8) == _ED_IDENTITY:
        return False  # small-order point
    k = int.from_bytes(
        hashlib.sha512(r_enc + pubkey_bytes + message).digest(), "little")
    return _ed_mul(_ED_B, s) == _ed_add(r_point, _ed_mul(a_point, k))


def witness_signed_payload(w):
    """Canonical JSON of the signed fields (all but sig/pubkey/sigAlg),
    matching the RAK gateway + portal gateway-list.mjs: sorted keys,
    compact separators."""
    copy = {k: v for k, v in w.items() if k not in ("sig", "pubkey", "sigAlg")}
    return json.dumps(copy, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def check_witness(gateway, w, now_sec=None, status=None):
    """Strict witness validation + Ed25519 verification.

    status, when given, is the normalized /status probe for the same
    gateway; witness height/best hash/genesis must equal it exactly.
    Returns {status: VERIFIED|UNVERIFIED|INVALID, reason, ...}.
    UNVERIFIED only when the verifier itself cannot run — and that
    still blocks value transfer (fail-closed, never faked).
    """
    now_sec = int(time.time()) if now_sec is None else now_sec

    def invalid(reason):
        return {"status": "INVALID", "reason": reason}

    if not isinstance(w, dict):
        return invalid("no witness (not an object)")
    if w.get("chain") != "test":
        return invalid("chain not test")
    if not _is_hex64(w.get("genesisHash")):
        return invalid("genesis hash malformed (not 64-hex)")
    if w["genesisHash"].lower() != GENESIS:
        return invalid("genesis mismatch")
    if w.get("gateway") != gateway["id"]:
        return invalid("gateway name mismatch")
    if not gateway.get("witness_pubkey") or w.get("pubkey") != gateway["witness_pubkey"]:
        return invalid("pubkey not pinned")
    if w.get("sigAlg") != "ed25519-canonical-json":
        return invalid("sigAlg not ed25519-canonical-json")
    if not _is_int(w.get("height")) or w["height"] < 0:
        return invalid("witness height malformed (not a non-negative int)")
    if not _is_hex64(w.get("bestHash")):
        return invalid("witness best hash malformed (not 64-hex)")
    if not _is_number(w.get("observedAt")):
        return invalid("witness observedAt malformed (not numeric)")
    if not _is_number(w.get("expiresAt")):
        return invalid("witness expiresAt malformed (not numeric)")
    if w["expiresAt"] <= w["observedAt"]:
        return invalid("witness expiry not after observedAt")
    if w["observedAt"] > now_sec + MAX_CLOCK_SKEW_SEC:
        return invalid("witness observedAt in the future (stale/clock)")
    if now_sec - w["observedAt"] > MAX_WITNESS_AGE_SEC:
        return invalid("witness stale (observed too long ago)")
    if w["expiresAt"] <= now_sec:
        return invalid("witness expired")
    sig = w.get("sig")
    if not isinstance(sig, str) or not sig:
        return invalid("unsigned witness")
    try:
        sig_bytes = base64.b64decode(sig, validate=True)
    except (binascii.Error, ValueError):
        return invalid("witness sig malformed (not base64)")
    if len(sig_bytes) != 64:
        return invalid("witness sig malformed (not 64 bytes)")
    if status is not None:
        if w["height"] != status.get("height"):
            return invalid("witness height != status height (%s != %s)"
                           % (w["height"], status.get("height")))
        if w["bestHash"].lower() != (status.get("best_hash") or "").lower():
            return invalid("witness best hash != status best hash")
        if w["genesisHash"].lower() != (status.get("genesis_hash") or "").lower():
            return invalid("witness genesis != status genesis")
    try:
        ok = _ed25519_verify(bytes.fromhex(gateway["witness_pubkey"]),
                             sig_bytes, witness_signed_payload(w))
    except Exception as e:
        return {"status": "UNVERIFIED",
                "reason": "Ed25519 verifier could not run: %s" % e}
    if not ok:
        return invalid("Ed25519 signature invalid")
    return {"status": "VERIFIED",
            "reason": "pinned Ed25519 signature valid, bound to status"}


def normalize_status(gateway, s):
    """Validate + normalize a /status body. Raises ValueError with a
    named reason on any malformed field (fail-closed)."""
    if not isinstance(s, dict):
        raise ValueError("status not an object")
    if "ok" in s and s["ok"] is not True:
        raise ValueError("status ok flag not true")
    if s.get("gateway") is not None and s["gateway"] != gateway["id"]:
        raise ValueError("status gateway name mismatch")
    height = s.get("height", s.get("blocks"))
    if "height" in s and "blocks" in s and s["height"] != s["blocks"]:
        raise ValueError("status height/blocks disagree")
    if not _is_int(height) or height < 0:
        raise ValueError("status height malformed (not a non-negative int)")
    best_hash = s.get("bestHash") or s.get("bestblockhash")
    if (s.get("bestHash") and s.get("bestblockhash")
            and str(s["bestHash"]).lower() != str(s["bestblockhash"]).lower()):
        raise ValueError("status bestHash/bestblockhash disagree")
    if not _is_hex64(best_hash):
        raise ValueError("status best hash malformed (not 64-hex)")
    genesis = s.get("genesisHash")
    if not _is_hex64(genesis):
        raise ValueError("status genesis hash malformed (not 64-hex)")
    if genesis.lower() != GENESIS:
        raise ValueError("status genesis mismatch")
    indexer_height = s.get("indexerHeight")
    if indexer_height is not None and (not _is_int(indexer_height)
                                       or indexer_height < 0):
        raise ValueError("status indexerHeight malformed")
    lag = s.get("indexerLag")
    if lag is not None and not _is_int(lag):
        raise ValueError("status indexerLag malformed")
    if lag is None and indexer_height is not None:
        lag = height - indexer_height
    peers = s.get("peers", s.get("connectionCount"))
    if peers is not None and (not _is_int(peers) or peers < 0):
        raise ValueError("status peers malformed")
    inscriptions = s.get("inscriptions", s.get("inscriptionCount"))
    if inscriptions is not None and (not _is_int(inscriptions)
                                     or inscriptions < 0):
        raise ValueError("status inscription count malformed")
    return {
        "id": gateway["id"], "label": gateway["label"], "base": gateway["base"],
        "primary": bool(gateway["primary"]), "ok": True, "chain": s.get("chain"),
        "height": height, "best_hash": best_hash.lower(),
        "genesis_hash": genesis.lower(),
        "peers": peers,
        # Phase 2 Sybil/eclipse: diversity summary from gateway
        # getpeerinfo; verdict recomputed locally, never trusted.
        "peer_diversity": s.get("peerDiversity"),
        "diversity_verdict": _pd.evaluate_diversity(s.get("peerDiversity"))[0],
        "diversity_reasons": _pd.evaluate_diversity(s.get("peerDiversity"))[1],
        "indexer_height": indexer_height, "indexer_lag": lag,
        "inscriptions": inscriptions,
        "source": ("gateway1 (primary, unsigned)" if gateway["primary"]
                   else gateway["id"] + " — DEGRADED PARITY (partial indexer, not complete)"),
    }


def _fetch_with_retry(fetch, url):
    """One retry on connection-level failure only (live RAK tunnels
    intermittently drop connections: RemoteDisconnected). HTTP errors
    (e.g. Cloudflare 403) and malformed bodies are NOT retried, and a
    retried response must still pass every validator + signature
    check — retry never weakens the gate."""
    try:
        return fetch(url)
    except urllib.error.HTTPError:
        raise
    except (ConnectionError, TimeoutError, urllib.error.URLError):
        return fetch(url)


def probe_gateway(gateway, fetch=_fetch_json, now_sec=None):
    now_sec = int(time.time()) if now_sec is None else now_sec
    base_probe = {"id": gateway["id"], "label": gateway["label"],
                  "base": gateway["base"], "primary": bool(gateway["primary"]),
                  "probed_at": now_sec}
    try:
        probe = normalize_status(gateway, _fetch_with_retry(fetch, gateway["base"] + "/status"))
    except Exception as e:
        return dict(base_probe, ok=False,
                    error=str(e) or e.__class__.__name__,
                    witness={"status": "UNVERIFIED",
                             "reason": "status fetch/validation failed"},
                    source=gateway["id"] + " unreachable")
    probe.update(base_probe)
    if probe["chain"] != "test":
        probe.update(ok=False, error="chain not test")
        return probe
    if not gateway.get("witness_pubkey"):
        probe["witness"] = {"status": "NONE",
                            "reason": "primary has no witness endpoint yet (unsigned)"}
        return probe
    try:
        w = _fetch_with_retry(fetch, gateway["base"] + "/witness")
    except Exception as e:
        # Display may still show the status row, but value transfer is
        # blocked: witness UNVERIFIED on fetch failure (fail-closed).
        probe["witness"] = {"status": "UNVERIFIED",
                            "reason": "witness fetch failed: " + str(e)}
        probe["witness_fetch_failed"] = True
        return probe
    probe["witness"] = check_witness(gateway, w, now_sec, status=probe)
    if isinstance(w, dict):
        probe["witness_height"] = w.get("height")
        probe["witness_hash"] = (w["bestHash"].lower()
                                 if _is_hex64(w.get("bestHash")) else None)
        probe["witness_genesis"] = (w["genesisHash"].lower()
                                    if _is_hex64(w.get("genesisHash")) else None)
    if probe["witness"]["status"] == "INVALID":
        probe.update(ok=False, error="witness " + probe["witness"]["reason"])
    return probe


def _value_block_reason(probes, primary, state_name, now_sec):
    """None iff value transfer is authorized; else the named reason.
    Every failure mode fails closed."""
    if state_name == "disagree":
        return "gateways disagree (see warning)"
    if primary is None:
        return "no primary gateway configured"
    if not primary.get("ok"):
        return "primary gateway down/malformed: %s" % (primary.get("error") or "unreachable")
    if not _is_int(primary.get("height")) or not _is_hex64(primary.get("best_hash")):
        return "primary height/hash malformed"
    if (primary.get("genesis_hash") or "").lower() != GENESIS:
        return "primary genesis mismatch"
    secondaries = [p for p in probes if not p.get("primary")]
    if not secondaries:
        return "no witness gateway configured"
    for p in probes:
        if not p.get("ok"):
            return "%s fetch/validation failed: %s" % (
                p.get("id"), p.get("error") or "unreachable")
        probed_at = p.get("probed_at")
        if not _is_number(probed_at) or now_sec - probed_at > MAX_PROBE_AGE_SEC:
            return "%s probe stale — re-probe before sending" % p.get("id")
    for p in secondaries:
        wit = p.get("witness") or {}
        if p.get("witness_fetch_failed"):
            return "%s witness fetch failed" % p.get("id")
        if wit.get("status") != "VERIFIED":
            return "%s witness %s: %s" % (p.get("id"),
                                           wit.get("status", "UNVERIFIED"),
                                           wit.get("reason", "not verified"))
        if p.get("witness_height") != p.get("height"):
            return "%s witness height != status height" % p.get("id")
        if (p.get("witness_hash") or "") != (p.get("best_hash") or ""):
            return "%s witness hash != status hash" % p.get("id")
        if (p.get("witness_genesis") or "") != GENESIS:
            return "%s witness genesis mismatch" % p.get("id")
        if abs(p["height"] - primary["height"]) > MAX_HEIGHT_GAP:
            return "%s height gap vs primary > %d" % (p.get("id"), MAX_HEIGHT_GAP)
        if (p["height"] == primary["height"]
                and p["best_hash"] != primary["best_hash"]):
            return "%s same-height hash != primary" % p.get("id")
    if state_name != "agree":
        return "gateways not in agreement (%s)" % state_name
    # Phase 2 Sybil/eclipse gate (fail-closed): every gateway's node
    # must show peer diversity — distinct netgroups, direction
    # diversity, ASN diversity when known. Missing diversity data
    # (gateway pre-v2.2) is UNKNOWN and blocks exactly like an
    # eclipse-risk verdict; peer count alone never authorizes.
    for p in probes:
        verdict, reasons = _pd.evaluate_diversity(p.get("peer_diversity"))
        if verdict != "ok":
            return ("%s peer diversity %s — eclipse check failed: %s"
                    % (p.get("id"), verdict.upper(), "; ".join(reasons)))
    return None


def cross_check(probes, now_sec=None):
    now_sec = int(time.time()) if now_sec is None else now_sec
    good = [p for p in probes if p.get("ok")]
    primary = next((p for p in probes if p.get("primary")), None)
    state = {"probes": probes, "primary": primary, "state": "down",
             "cross_checked": False,
             "value_transfer_authorized": False,
             "value_transfer_block_reason": "all gateways unreachable",
             "warning": "ALL GATEWAYS UNREACHABLE — showing no live chain data",
             "summary": None}
    if good:
        heights = [p["height"] for p in good if _is_int(p.get("height"))]
        gap = (max(heights) - min(heights)) if heights else 0
        conflict = any(
            _is_int(a.get("height")) and a["height"] == b.get("height")
            and a.get("best_hash") and b.get("best_hash")
            and a["best_hash"] != b["best_hash"]
            for a in good for b in good)
        secondaries = [p for p in good if not p.get("primary")]
        state["cross_checked"] = bool(primary and primary.get("ok") and secondaries)
        if conflict or gap > MAX_HEIGHT_GAP:
            state["state"] = "disagree"
            state["warning"] = ("⚠ GATEWAYS DISAGREE — " +
                                ("different best hash at the same height" if conflict
                                 else "height gap %d > %d" % (gap, MAX_HEIGHT_GAP)) +
                                ". Treat displayed data as unverified.")
        elif not primary or not primary.get("ok"):
            state["state"] = "primary-down"
            state["warning"] = ("⚠ PRIMARY GATEWAY DOWN — list is a read-only "
                                "cross-check from RAK witnesses (DEGRADED PARITY). "
                                "Balance/send source unchanged.")
        elif not state["cross_checked"]:
            state["state"] = "single-source"
            state["warning"] = ("⚠ SINGLE GATEWAY — not cross-checked; "
                                "no RAK witness answered.")
        else:
            state["state"] = "agree"
            state["warning"] = None
            verified = [p for p in secondaries
                        if (p.get("witness") or {}).get("status") == "VERIFIED"]
            state["summary"] = ("%d gateways agree at height %s "
                                "(%d/%d witness VERIFIED)"
                                % (len(good), primary.get("height"),
                                   len(verified), len(secondaries)))
    reason = _value_block_reason(probes, primary, state["state"], now_sec)
    state["value_transfer_authorized"] = reason is None
    state["value_transfer_block_reason"] = reason
    return state


def probe_all(fetch=_fetch_json, gateways=None, now_sec=None):
    # Sequential on purpose: concurrent probing made gateway2's tunnel
    # drop connections repeatedly in live testing (2026-12-29), while
    # sequential probing authorized 4/4. Send gate waits ~5s; the UI
    # shows "Checking gateways before send…" from a worker thread.
    now_sec = int(time.time()) if now_sec is None else now_sec
    return cross_check([probe_gateway(g, fetch, now_sec)
                        for g in (gateways or GATEWAYS)], now_sec=now_sec)


def format_row(p):
    if not p.get("ok"):
        return "%s: UNREACHABLE (%s)" % (p["label"], p.get("error") or "error")
    lag = p.get("indexer_lag")
    wit = ("unsigned" if p.get("primary")
           else "witness " + (p.get("witness") or {}).get("status", "UNVERIFIED"))
    return ("%s: height %s · peers %s · indexer lag %s · %s · source %s"
            % (p["label"],
               p.get("height") if p.get("height") is not None else "—",
               p.get("peers") if p.get("peers") is not None else "—",
               lag if lag is not None else "—", wit, p["source"]))


def format_list(state):
    lines = ["Gateways (testnet only — mainnet not live):"]
    lines += ["  " + format_row(p) for p in state["probes"]]
    lines.append(state.get("warning") or state.get("summary") or "")
    if state.get("value_transfer_authorized"):
        lines.append("Value transfer: AUTHORIZED (testnet; primary agrees, "
                     "witnesses VERIFIED)")
    else:
        lines.append("Value transfer: BLOCKED — %s"
                     % (state.get("value_transfer_block_reason") or "unverified"))
    return "\n".join(lines)
