#!/usr/bin/env python3
"""Offline tests for wallet/gateways.py — mock fetch, no network.

Phase A (KAT-2026-008/011/022): explicit User-Agent on every fetch
(Cloudflare 403s the default Python UA on gateway2/3), strict
validators, witness=status binding, pure-Python Ed25519 verification,
and fail-closed value_transfer_authorized (the send() gate).

Run: python3 wallet/tests/test_gateways.py
"""
import base64
import hashlib
import io
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import gateways as G  # noqa: E402

HASH = "ab" * 32
NOW = 2000
N = 0


def t(name, cond):
    global N
    assert cond, name
    N += 1
    print("ok", name)


# --- test-only Ed25519 signer (production code is verify-only) ---
def _encode_point(p):
    x, y = p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _keypair(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _encode_point(G._ed_mul(G._ED_B, a))
    return a, h[32:], pub


def _sign(seed, msg):
    a, prefix, pub = _keypair(seed)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % G._ED_L
    r_enc = _encode_point(G._ed_mul(G._ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little")
    s = (r + k * a) % G._ED_L
    return r_enc + s.to_bytes(32, "little")


SEEDS = {"gateway2": b"\x02" * 32, "gateway3": b"\x03" * 32}
TEST_GATEWAYS = []
for _g in G.GATEWAYS:
    _copy = dict(_g)
    if _copy["id"] in SEEDS:
        _copy["witness_pubkey"] = _keypair(SEEDS[_copy["id"]])[2].hex()
    TEST_GATEWAYS.append(_copy)
gw1, gw2, gw3 = TEST_GATEWAYS


DIVERSITY_OK = {"v": 1, "total": 3, "inbound": 1, "outbound": 2,
                "distinctGroups": 3, "largestGroup": 1, "asnKnown": False,
                "distinctAsns": None, "seedSources": 1, "verdict": "ok"}


def status(height=4676, best=HASH, peers=3, lag=0, chain="test", **over):
    s = {"chain": chain, "height": height, "bestHash": best, "peers": peers,
         "peerDiversity": dict(DIVERSITY_OK),
         "genesisHash": G.GENESIS,
         "indexerHeight": height - lag if type(height) is int else 4676,
         "inscriptionCount": 944}
    s.update(over)
    return s


def witness(gw, **over):
    w = {"v": 1, "gateway": gw["id"], "chain": "test", "genesisHash": G.GENESIS,
         "height": 4676, "bestHash": HASH, "indexerHeight": 4676,
         "inscriptionCount": 441, "observedAt": NOW - 50,
         "expiresAt": NOW + 70, "pubkey": gw["witness_pubkey"],
         "sigAlg": "ed25519-canonical-json"}
    w.update(over)
    if "sig" not in over:
        w["sig"] = base64.b64encode(
            _sign(SEEDS[gw["id"]], G.witness_signed_payload(w))).decode()
    return w


def by_base(mapping):
    """mapping: base -> {suffix: value}; dispatch on full url prefix."""
    def fetch(url):
        for base, routes in mapping.items():
            if url.startswith(base):
                suffix = url[len(base):]
                val = routes[suffix]
                if isinstance(val, Exception):
                    raise val
                return val
        raise RuntimeError("unexpected url " + url)
    return fetch


def all_routes(s1=None, s2=None, s3=None, w2=None, w3=None):
    return by_base({
        gw1["base"]: {"/status": s1 if s1 is not None else status(4676)},
        gw2["base"]: {"/status": s2 if s2 is not None else status(4676),
                      "/witness": w2 if w2 is not None else witness(gw2)},
        gw3["base"]: {"/status": s3 if s3 is not None else status(4676),
                      "/witness": w3 if w3 is not None else witness(gw3)},
    })


def probe(fetch):
    return G.probe_all(fetch, gateways=TEST_GATEWAYS, now_sec=NOW)


# --- pinned production gateways unchanged ---
p1, p2, p3 = G.GATEWAYS
t("pinned pubkeys + bases exact",
  p1["base"] == "https://gateway.8ie8ieengine.xyz" and p1["witness_pubkey"] is None
  and p2["witness_pubkey"] == "de61b69009e0e3f63ff15b90df22b7123809be73f6abbbaa4560f1370a4d8433"
  and p3["witness_pubkey"] == "2892389f35abb4155dd6484aef5769717d84e735661a14166df53c9520164992")
t("explicit UA is the live-verified KAT-Lite-Pi-Node/1.0",
  G.USER_AGENT == "KAT-Lite-Pi-Node/1.0")

# --- RFC 8032 test vector 1: verifier is a real Ed25519 verifier ---
t("RFC8032 vector verifies",
  G._ed25519_verify(
      bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
      bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
      b""))
t("RFC8032 vector with wrong message rejected",
  not G._ed25519_verify(
      bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
      bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
      b"x"))

# --- UA on every fetch + Cloudflare-403 regression (KAT-2026-008) ---
seen_uas = []
routes = {
    gw1["base"] + "/status": status(4676),
    gw2["base"] + "/status": status(4676),
    gw2["base"] + "/witness": witness(gw2),
    gw3["base"] + "/status": status(4676),
    gw3["base"] + "/witness": witness(gw3),
}


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def fake_urlopen_cloudflare(req, timeout=None):
    """Mimic live Cloudflare: 403 unless the explicit UA is present."""
    ua = req.get_header("User-agent")
    seen_uas.append(ua)
    if ua != "KAT-Lite-Pi-Node/1.0":
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)
    return FakeResp(json.dumps(routes[req.full_url]).encode())


_real_urlopen = urllib.request.urlopen
try:
    urllib.request.urlopen = fake_urlopen_cloudflare
    state = G.probe_all(gateways=TEST_GATEWAYS, now_sec=NOW)  # default fetch
finally:
    urllib.request.urlopen = _real_urlopen
t("every fetch (status+witness, all gateways) carries explicit UA",
  len(seen_uas) == 5 and all(u == "KAT-Lite-Pi-Node/1.0" for u in seen_uas))
t("UA fetch path: agree + witnesses VERIFIED + value authorized",
  state["state"] == "agree" and state["value_transfer_authorized"] is True
  and state["value_transfer_block_reason"] is None)
t("summary reports 2/2 witness VERIFIED", "2/2 witness VERIFIED" in state["summary"])
rows = [G.format_row(p) for p in state["probes"]]
t("row shows height/peers/lag/source + degraded parity + witness VERIFIED",
  "height 4676" in rows[0] and "peers 3" in rows[0] and "indexer lag 0" in rows[0]
  and "DEGRADED PARITY" in rows[1] and "witness VERIFIED" in rows[1])


def fake_urlopen_403(req, timeout=None):
    raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)


try:
    urllib.request.urlopen = fake_urlopen_403
    p = G.probe_gateway(gw2, now_sec=NOW)  # default fetch
    state403 = G.probe_all(gateways=TEST_GATEWAYS, now_sec=NOW)
finally:
    urllib.request.urlopen = _real_urlopen
t("403 response -> probe not ok, error names 403",
  p["ok"] is False and "403" in p["error"])
t("403 -> value transfer blocked (fail-closed)",
  state403["value_transfer_authorized"] is False
  and state403["value_transfer_block_reason"])

# --- agreement / authorization happy paths and boundaries ---
state = probe(all_routes(s3=status(4675, best="cd" * 32),
                         w3=witness(gw3, height=4675, bestHash="cd" * 32)))
t("agree within gap, bound witnesses -> authorized",
  state["state"] == "agree" and state["cross_checked"]
  and state["value_transfer_authorized"] is True)

state = probe(all_routes(
    s2=status(4671, best="cd" * 32), w2=witness(gw2, height=4671, bestHash="cd" * 32),
    s3=status(4671, best="cd" * 32), w3=witness(gw3, height=4671, bestHash="cd" * 32)))
t("height gap exactly 5 vs primary -> authorized",
  state["value_transfer_authorized"] is True)

# --- disagreement blocks ---
state = probe(all_routes(s2=status(4676, best="ff" * 32),
                         w2=witness(gw2, bestHash="ff" * 32)))
t("same-height hash conflict -> disagree + blocked",
  state["state"] == "disagree" and state["value_transfer_authorized"] is False)

state = probe(all_routes(s2=status(4660),
                         w2=witness(gw2, height=4660)))
t("height gap > 5 -> disagree + blocked",
  state["state"] == "disagree" and state["value_transfer_authorized"] is False)

# --- fetch failures block (any gateway, incl. witness-only) ---
state = probe(all_routes(s1=RuntimeError("down")))
t("primary down -> primary-down + blocked",
  state["state"] == "primary-down" and state["value_transfer_authorized"] is False
  and "primary" in state["value_transfer_block_reason"])

state = probe(all_routes(s3=RuntimeError("down")))
t("one secondary down -> blocked (fetch-fail fails closed)",
  state["value_transfer_authorized"] is False)

state = probe(all_routes(w2=RuntimeError("boom")))
t("witness fetch-fail -> UNVERIFIED + blocked with reason",
  state["probes"][1]["witness"]["status"] == "UNVERIFIED"
  and state["value_transfer_authorized"] is False
  and "witness fetch failed" in state["value_transfer_block_reason"])

state = probe(by_base({g["base"]: {"/status": RuntimeError("down")}
                       for g in TEST_GATEWAYS}))
t("all down -> down + blocked",
  state["state"] == "down" and state["value_transfer_authorized"] is False)

state = probe(all_routes(s2=RuntimeError("down"), s3=RuntimeError("down")))
t("single-source -> not cross-checked + blocked",
  state["state"] == "single-source" and not state["cross_checked"]
  and state["value_transfer_authorized"] is False)

# --- witness validation matrix (each INVALID, each blocks) ---
for name, over in [
        ("expired", {"observedAt": NOW - 200, "expiresAt": NOW - 80}),
        ("stale observedAt", {"observedAt": NOW - 10000, "expiresAt": NOW + 70}),
        ("future observedAt", {"observedAt": NOW + 3600, "expiresAt": NOW + 3720}),
        ("non-numeric expiresAt", {"expiresAt": "soon"}),
        ("bool expiresAt", {"expiresAt": True}),
        ("missing expiresAt", {"expiresAt": None}),
        ("non-numeric observedAt", {"observedAt": "1950"}),
        ("bool observedAt", {"observedAt": False}),
        ("wrong genesis", {"genesisHash": "00" * 32}),
        ("non-hex genesis", {"genesisHash": "zz" * 32}),
        ("short genesis", {"genesisHash": "ab" * 16}),
        ("unpinned pubkey", {"pubkey": "11" * 32}),
        ("wrong gateway name", {"gateway": "gateway3"}),
        ("unsigned", {"sig": None}),
        ("sig not base64", {"sig": "!!!not-base64!!!"}),
        ("sig wrong length", {"sig": base64.b64encode(b"\x01" * 32).decode()}),
        ("sig not a string", {"sig": 12345}),
        ("wrong sigAlg", {"sigAlg": "ed25519"}),
        ("bool height", {"height": True}),
        ("string height", {"height": "4676"}),
        ("float height", {"height": 4676.0}),
        ("negative height", {"height": -1}),
        ("short best hash", {"bestHash": "ab" * 16}),
        ("non-hex best hash", {"bestHash": "gg" * 32}),
        ("chain not test", {"chain": "main"})]:
    v = G.check_witness(gw2, witness(gw2, **over), now_sec=NOW)
    t("witness %s INVALID" % name, v["status"] == "INVALID")

# tampered after signing: signature no longer matches payload
w = witness(gw2)
w["height"] = 4677
t("tampered witness payload -> signature INVALID",
  G.check_witness(gw2, w, now_sec=NOW)["status"] == "INVALID")
w = witness(gw2)
raw = bytearray(base64.b64decode(w["sig"]))
raw[10] ^= 1
w["sig"] = base64.b64encode(bytes(raw)).decode()
t("tampered signature bytes -> INVALID",
  G.check_witness(gw2, w, now_sec=NOW)["status"] == "INVALID")
t("non-object witness INVALID",
  G.check_witness(gw2, ["nope"], now_sec=NOW)["status"] == "INVALID")
t("valid witness VERIFIED (never UNVERIFIED when verifier runs)",
  G.check_witness(gw2, witness(gw2), now_sec=NOW)["status"] == "VERIFIED")

# verifier cannot run -> UNVERIFIED (never faked) + blocked
_real_verify = G._ed25519_verify
try:
    G._ed25519_verify = lambda *a: (_ for _ in ()).throw(RuntimeError("no crypto"))
    v = G.check_witness(gw2, witness(gw2), now_sec=NOW)
    state = probe(all_routes())
finally:
    G._ed25519_verify = _real_verify
t("verifier failure -> UNVERIFIED, never VERIFIED",
  v["status"] == "UNVERIFIED")
t("UNVERIFIED witness -> value blocked",
  state["value_transfer_authorized"] is False
  and "UNVERIFIED" in state["value_transfer_block_reason"])

# --- witness = status binding ---
state = probe(all_routes(w2=witness(gw2, height=4675, bestHash="cd" * 32)))
t("witness height != status height -> probe not ok + blocked",
  state["probes"][1]["ok"] is False
  and "witness height != status height" in state["probes"][1]["error"]
  and state["value_transfer_authorized"] is False)

state = probe(all_routes(w2=witness(gw2, bestHash="cd" * 32)))
t("witness hash != status hash -> blocked",
  state["probes"][1]["ok"] is False
  and state["value_transfer_authorized"] is False)

state = probe(all_routes(s2=status(4676, genesisHash="00" * 32)))
t("status genesis != witness/canonical genesis -> blocked",
  state["probes"][1]["ok"] is False
  and state["value_transfer_authorized"] is False)

# --- status validation matrix (malformed -> not ok + blocked) ---
for name, over in [
        ("bool height", {"height": True}),
        ("string height", {"height": "4676"}),
        ("float height", {"height": 4676.0}),
        ("null height", {"height": None}),
        ("negative height", {"height": -5}),
        ("short best hash", {"bestHash": "ab" * 16}),
        ("non-hex best hash", {"bestHash": "zz" * 32}),
        ("null best hash", {"bestHash": None}),
        ("missing genesis", {"genesisHash": None}),
        ("wrong genesis", {"genesisHash": "00" * 32}),
        ("string peers", {"peers": "3"}),
        ("bool peers", {"peers": True}),
        ("string indexerHeight", {"indexerHeight": "4676"}),
        ("gateway name mismatch", {"gateway": "gateway9"}),
        ("ok flag false", {"ok": False})]:
    fetch = by_base({gw1["base"]: {"/status": status(**over)}})
    p = G.probe_gateway(gw1, fetch, now_sec=NOW)
    t("status %s -> probe not ok" % name, p["ok"] is False)

fetch = by_base({gw1["base"]: {"/status": ["not", "an", "object"]}})
t("non-object status -> probe not ok",
  G.probe_gateway(gw1, fetch, now_sec=NOW)["ok"] is False)
fetch = by_base({gw1["base"]: {"/status": status(chain="main")}})
t("chain != test refused",
  G.probe_gateway(gw1, fetch, now_sec=NOW)["ok"] is False)

state = probe(all_routes(s1=status(height="4676")))
t("malformed primary -> value blocked",
  state["value_transfer_authorized"] is False
  and "primary" in state["value_transfer_block_reason"])

# transient connection drop retried once; persistent failure blocks
_flaky = {"n": 0}
_routes = all_routes()
def flaky_fetch(url):
    if url.endswith("/witness") and "gateway2" in url and _flaky["n"] == 0:
        _flaky["n"] += 1
        raise ConnectionResetError("Remote end closed connection without response")
    return _routes(url)
state = probe(flaky_fetch)
t("transient witness connection drop retried -> authorized",
  state["value_transfer_authorized"] is True)
state = probe(all_routes(w2=ConnectionResetError("dropped")))
t("persistent connection failure -> blocked after retry",
  state["value_transfer_authorized"] is False
  and "witness fetch failed" in state["value_transfer_block_reason"])

# stale probe cannot authorize (send() must re-probe fresh)
state = probe(all_routes())
stale = G.cross_check(state["probes"], now_sec=NOW + 3600)
t("stale probe -> value blocked",
  stale["value_transfer_authorized"] is False
  and "stale" in stale["value_transfer_block_reason"])

# lag derived from indexerHeight when indexerLag absent
s = status(4676, lag=4)
del s["inscriptionCount"]
t("indexer lag derived", G.normalize_status(gw2, s)["indexer_lag"] == 4)

# format_list carries testnet label + authorization line both ways
txt = G.format_list(probe(all_routes()))
t("format_list: testnet label + 3 rows + AUTHORIZED",
  "testnet only" in txt and txt.count("Gateway ") == 3
  and "Value transfer: AUTHORIZED" in txt)
txt = G.format_list(probe(all_routes(w2=RuntimeError("boom"))))
t("format_list: BLOCKED with reason",
  "Value transfer: BLOCKED" in txt and "witness fetch failed" in txt)

# --- send() gate wiring (wallet file, source-level regression) ---
wallet_src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "..", "kat_lite_wallet.py")).read()
send_src = wallet_src[wallet_src.index("    def send(self):"):]
t("send() fresh-probes gateways before confirm/sign",
  "gateways_mod.probe_all()" in send_src
  and send_src.index("value_transfer_authorized")
  < send_src.index("Confirm send"))
t("send() blocks with named reason, no sign/broadcast on block",
  "Send blocked" in send_src
  and "value_transfer_block_reason" in send_src
  and send_src.index("Send blocked") < send_src.index("_send_local")
  and '"cmd": "sign"' in send_src
  and "sendrawtransaction" in send_src)  # local broadcast, gate first
t("wallet RPC fetch also carries explicit UA",
  '"User-Agent": gateways_mod.USER_AGENT' in wallet_src)

# --- Phase 2 Sybil/eclipse diversity gate (fail-closed) ---
import peer_diversity as PD  # noqa: E402

_eclipse = dict(DIVERSITY_OK, total=8, inbound=0, outbound=8,
                distinctGroups=1, largestGroup=8)
state = G.probe_all(all_routes(s2=status(4676, peerDiversity=_eclipse)),
                    gateways=TEST_GATEWAYS, now_sec=NOW)
t("8-peer single-/16 eclipse blocks value despite count+witness",
  state["value_transfer_authorized"] is False
  and "peer diversity ECLIPSE-RISK" in state["value_transfer_block_reason"])
_asn = dict(DIVERSITY_OK, total=4, inbound=0, outbound=4, distinctGroups=4,
            largestGroup=1, asnKnown=True, distinctAsns=1)
state = G.probe_all(all_routes(s1=status(4676, peerDiversity=_asn)),
                    gateways=TEST_GATEWAYS, now_sec=NOW)
t("/16-spread single-ASN eclipse blocks value",
  state["value_transfer_authorized"] is False
  and "one ASN" in state["value_transfer_block_reason"])
_s = status(4676); del _s["peerDiversity"]
state = G.probe_all(all_routes(s3=_s), gateways=TEST_GATEWAYS, now_sec=NOW)
t("missing diversity (pre-v2.2 gateway) UNKNOWN blocks value",
  state["value_transfer_authorized"] is False
  and "peer diversity UNKNOWN" in state["value_transfer_block_reason"])
_forged = dict(_eclipse, verdict="ok")
state = G.probe_all(all_routes(s2=status(4676, peerDiversity=_forged)),
                    gateways=TEST_GATEWAYS, now_sec=NOW)
t("forged verdict string ignored — recomputed from numbers",
  state["value_transfer_authorized"] is False)
t("summarize: RAK 2-peer anchor+LAN ok, asn unverified + single-seed warnings",
  PD.summarize_peers([{"addr": "3.143.3.104:19333", "inbound": False},
                      {"addr": "192.168.1.223:19333", "inbound": True}])["verdict"] == "ok")
t("summarize: seed role inbound-diverse ok without outbound",
  PD.summarize_peers([{"addr": "1.2.3.4:19333", "inbound": True},
                      {"addr": "5.6.7.8:19333", "inbound": True},
                      {"addr": "9.10.11.12:19333", "inbound": True}])["verdict"] == "ok")
t("summarize: getpeerinfo unavailable = unknown",
  PD.summarize_peers(None)["verdict"] == "unknown")
t("bootstrap config: 1 public P2P source, gw2/3 HTTP not P2P, DNS stub not live",
  PD.PUBLIC_P2P_SEED_SOURCES == 1 and PD.DNS_SEED_PLAN["live"] is False
  and all(e["kind"] != "p2p" for e in PD.BOOTSTRAP_SEEDS
          if "gateway2" in e["host"] or "gateway3" in e["host"]))

print("\n%d gateway tests passed" % N)
