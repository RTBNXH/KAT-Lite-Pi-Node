"""KAT gateway list — display-only cross-check (2026-12-29).

Reads /status (and /witness on the RAK gateways) from the three KAT
testnet gateways and reports height/peers/indexer lag/source plus a
disagreement warning, mirroring the portal gateway-failover module
(KAT-Five-Guardians PR #2, commit 221107ca). Display only: it never
changes which gateway this wallet uses for balance/send/broadcast,
and it holds no keys. Primary (AWS) is unsigned; gateway2/3 are RAK
Pi witnesses with pinned Ed25519 pubkeys and DEGRADED PARITY indexers
(441 vs 944 inscriptions at last check) — labeled, never complete.

Python's stdlib has no Ed25519 verifier, so a RAK witness is checked
for chain/genesis/gateway-name/pinned-pubkey/expiry and labeled
UNVERIFIED (signature not checked in this app) — never faked as
VERIFIED. Testnet only — mainnet not live.
1 KAT = 100,000,000 Katoshi (display unit only).
"""
import json
import time
import urllib.request

GENESIS = "00000000099973128de7aa365e79c0ef1493fd8f1e7ece02b0d7e3ed18f4d878"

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


def _fetch_json(url, timeout=TIMEOUT_SEC):
    req = urllib.request.Request(url, headers={"accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_witness(gateway, w, now_sec=None):
    """Pinned-key/identity checks only; signature is UNVERIFIED here."""
    now_sec = int(time.time()) if now_sec is None else now_sec
    if not isinstance(w, dict):
        return {"status": "INVALID", "reason": "no witness"}
    if w.get("chain") != "test":
        return {"status": "INVALID", "reason": "chain not test"}
    if w.get("genesisHash") != GENESIS:
        return {"status": "INVALID", "reason": "genesis mismatch"}
    if w.get("gateway") != gateway["id"]:
        return {"status": "INVALID", "reason": "gateway name mismatch"}
    if not gateway.get("witness_pubkey") or w.get("pubkey") != gateway["witness_pubkey"]:
        return {"status": "INVALID", "reason": "pubkey not pinned"}
    if not w.get("sig"):
        return {"status": "INVALID", "reason": "unsigned witness"}
    if isinstance(w.get("expiresAt"), (int, float)) and w["expiresAt"] < now_sec:
        return {"status": "INVALID", "reason": "witness expired"}
    return {"status": "UNVERIFIED",
            "reason": "pinned pubkey matches; Ed25519 signature not checked in this app"}


def normalize_status(gateway, s):
    height = s.get("height", s.get("blocks"))
    indexer_height = s.get("indexerHeight")
    lag = s.get("indexerLag")
    if lag is None and indexer_height is not None and height is not None:
        lag = height - indexer_height
    return {
        "id": gateway["id"], "label": gateway["label"], "base": gateway["base"],
        "primary": bool(gateway["primary"]), "ok": True, "chain": s.get("chain"),
        "height": height, "best_hash": s.get("bestHash") or s.get("bestblockhash"),
        "peers": s.get("peers", s.get("connectionCount")),
        "indexer_height": indexer_height, "indexer_lag": lag,
        "inscriptions": s.get("inscriptions", s.get("inscriptionCount")),
        "source": ("gateway1 (primary, unsigned)" if gateway["primary"]
                   else gateway["id"] + " — DEGRADED PARITY (partial indexer, not complete)"),
    }


def probe_gateway(gateway, fetch=_fetch_json, now_sec=None):
    try:
        probe = normalize_status(gateway, fetch(gateway["base"] + "/status"))
    except Exception as e:
        return {"id": gateway["id"], "label": gateway["label"],
                "base": gateway["base"], "primary": bool(gateway["primary"]),
                "ok": False, "error": str(e) or e.__class__.__name__,
                "source": gateway["id"] + " unreachable"}
    if probe["chain"] != "test":
        probe.update(ok=False, error="chain not test")
        return probe
    if not gateway.get("witness_pubkey"):
        probe["witness"] = {"status": "NONE",
                            "reason": "primary has no witness endpoint yet"}
        return probe
    try:
        w = fetch(gateway["base"] + "/witness")
        probe["witness"] = check_witness(gateway, w, now_sec)
        probe["witness_height"] = w.get("height") if isinstance(w, dict) else None
        if probe["witness"]["status"] == "INVALID":
            probe.update(ok=False, error="witness " + probe["witness"]["reason"])
    except Exception as e:
        probe["witness"] = {"status": "UNVERIFIED",
                            "reason": "witness fetch failed: " + str(e)}
    return probe


def cross_check(probes):
    good = [p for p in probes if p.get("ok")]
    primary = next((p for p in probes if p.get("primary")), None)
    state = {"probes": probes, "primary": primary, "state": "down",
             "cross_checked": False,
             "warning": "ALL GATEWAYS UNREACHABLE — showing no live chain data",
             "summary": None}
    if not good:
        return state
    heights = [p["height"] for p in good if p.get("height") is not None]
    gap = (max(heights) - min(heights)) if heights else 0
    conflict = any(
        a.get("height") is not None and a["height"] == b.get("height")
        and a.get("best_hash") and b.get("best_hash")
        and a["best_hash"] != b["best_hash"]
        for a in good for b in good)
    if conflict or gap > MAX_HEIGHT_GAP:
        state["state"] = "disagree"
        state["warning"] = ("⚠ GATEWAYS DISAGREE — " +
                            ("different best hash at the same height" if conflict
                             else "height gap %d > %d" % (gap, MAX_HEIGHT_GAP)) +
                            ". Treat displayed data as unverified.")
        return state
    secondaries = [p for p in good if not p.get("primary")]
    state["cross_checked"] = bool(primary and primary.get("ok") and secondaries)
    if not primary or not primary.get("ok"):
        state["state"] = "primary-down"
        state["warning"] = ("⚠ PRIMARY GATEWAY DOWN — list is a read-only "
                            "cross-check from RAK witnesses (DEGRADED PARITY). "
                            "Balance/send source unchanged.")
        return state
    if not state["cross_checked"]:
        state["state"] = "single-source"
        state["warning"] = ("⚠ SINGLE GATEWAY — not cross-checked; "
                            "no RAK witness answered.")
        return state
    state["state"] = "agree"
    state["warning"] = None
    state["summary"] = ("%d gateways agree at height %s "
                        "(witness signature UNVERIFIED in this app)"
                        % (len(good), primary.get("height")))
    return state


def probe_all(fetch=_fetch_json, gateways=None, now_sec=None):
    return cross_check([probe_gateway(g, fetch, now_sec)
                        for g in (gateways or GATEWAYS)])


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
    return "\n".join(lines)
