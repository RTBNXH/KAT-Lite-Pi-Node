#!/usr/bin/env python3
"""Offline tests for wallet/gateways.py — mock fetch, no network.

Run: python3 wallet/tests/test_gateways.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import gateways as G  # noqa: E402

HASH = "ab" * 32
N = 0


def t(name, cond):
    global N
    assert cond, name
    N += 1
    print("ok", name)


def status(height=4676, best=HASH, peers=3, lag=0, chain="test"):
    return {"chain": chain, "height": height, "bestHash": best, "peers": peers,
            "indexerHeight": height - lag, "inscriptionCount": 944}


def witness(gw, **over):
    w = {"v": 1, "gateway": gw["id"], "chain": "test", "genesisHash": G.GENESIS,
         "height": 4676, "bestHash": HASH, "indexerHeight": 4676,
         "inscriptionCount": 441, "observedAt": 1000, "expiresAt": 9999999999,
         "sig": "c2ln", "pubkey": gw["witness_pubkey"],
         "sigAlg": "ed25519-canonical-json"}
    w.update(over)
    return w


def mock_fetch(routes):
    def fetch(url):
        for suffix, val in routes.items():
            if url.endswith(suffix):
                if isinstance(val, Exception):
                    raise val
                return val(url) if callable(val) else val
        raise RuntimeError("unexpected url " + url)
    return fetch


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


gw1, gw2, gw3 = G.GATEWAYS
t("pinned pubkeys + bases exact",
  gw1["base"] == "https://gateway.8ie8ieengine.xyz" and gw1["witness_pubkey"] is None
  and gw2["witness_pubkey"] == "de61b69009e0e3f63ff15b90df22b7123809be73f6abbbaa4560f1370a4d8433"
  and gw3["witness_pubkey"] == "2892389f35abb4155dd6484aef5769717d84e735661a14166df53c9520164992")

# agree: all three answer, heights within gap
fetch = by_base({
    gw1["base"]: {"/status": status(4676)},
    gw2["base"]: {"/status": status(4676, peers=3), "/witness": witness(gw2)},
    gw3["base"]: {"/status": status(4675, best="cd" * 32), "/witness": witness(gw3)},
})
state = G.probe_all(fetch, now_sec=2000)
t("agree state, cross-checked, no warning",
  state["state"] == "agree" and state["cross_checked"] and state["warning"] is None)
t("summary labels witness UNVERIFIED (stdlib, never faked)",
  "UNVERIFIED" in state["summary"])
rows = [G.format_row(p) for p in state["probes"]]
t("row shows height/peers/lag/source + degraded parity on RAK",
  "height 4676" in rows[0] and "peers 3" in rows[0] and "indexer lag 0" in rows[0]
  and "DEGRADED PARITY" in rows[1] and "witness UNVERIFIED" in rows[1])

# disagree: same height, different hash
fetch = by_base({
    gw1["base"]: {"/status": status(4676)},
    gw2["base"]: {"/status": status(4676, best="ff" * 32), "/witness": witness(gw2)},
    gw3["base"]: {"/status": RuntimeError("down")},
})
state = G.probe_all(fetch, now_sec=2000)
t("same-height hash conflict -> disagree warning",
  state["state"] == "disagree" and "GATEWAYS DISAGREE" in state["warning"])
t("unreachable row labeled", "UNREACHABLE" in G.format_row(state["probes"][2]))

# disagree: height gap > 5
fetch = by_base({
    gw1["base"]: {"/status": status(4676)},
    gw2["base"]: {"/status": status(4660), "/witness": witness(gw2)},
    gw3["base"]: {"/status": RuntimeError("down")},
})
t("height gap > 5 -> disagree",
  G.probe_all(fetch, now_sec=2000)["state"] == "disagree")

# primary down, secondaries answer
fetch = by_base({
    gw1["base"]: {"/status": RuntimeError("down")},
    gw2["base"]: {"/status": status(4676), "/witness": witness(gw2)},
    gw3["base"]: {"/status": status(4676), "/witness": witness(gw3)},
})
state = G.probe_all(fetch, now_sec=2000)
t("primary down labeled, degraded parity",
  state["state"] == "primary-down" and "PRIMARY GATEWAY DOWN" in state["warning"])

# single source
fetch = by_base({
    gw1["base"]: {"/status": status(4676)},
    gw2["base"]: {"/status": RuntimeError("down")},
    gw3["base"]: {"/status": RuntimeError("down")},
})
t("single gateway not cross-checked",
  G.probe_all(fetch, now_sec=2000)["state"] == "single-source")

# all down
fetch = mock_fetch({"/status": RuntimeError("down"), "/witness": RuntimeError("down")})
t("all down", G.probe_all(fetch, now_sec=2000)["state"] == "down")

# witness identity failures are INVALID and mark probe not-ok
for name, over in [("expired", {"expiresAt": 10}),
                   ("wrong genesis", {"genesisHash": "00" * 32}),
                   ("unpinned pubkey", {"pubkey": "11" * 32}),
                   ("wrong gateway name", {"gateway": "gateway3"}),
                   ("unsigned", {"sig": None})]:
    v = G.check_witness(gw2, witness(gw2, **over), now_sec=2000)
    t("witness " + name + " INVALID", v["status"] == "INVALID")

fetch = by_base({gw2["base"]: {"/status": status(4676),
                               "/witness": witness(gw2, pubkey="11" * 32)}})
p = G.probe_gateway(gw2, fetch, now_sec=2000)
t("invalid witness -> probe not ok", p["ok"] is False and "witness" in p["error"])

# non-test chain refused
fetch = by_base({gw1["base"]: {"/status": status(chain="main")}})
t("chain != test refused", G.probe_gateway(gw1, fetch)["ok"] is False)

# lag derived from indexerHeight when indexerLag absent
s = status(4676, lag=4)
del s["inscriptionCount"]
p = G.normalize_status(gw2, s)
t("indexer lag derived", p["indexer_lag"] == 4)

# format_list carries testnet label + warning/summary
txt = G.format_list(G.probe_all(by_base({
    gw1["base"]: {"/status": status(4676)},
    gw2["base"]: {"/status": status(4676), "/witness": witness(gw2)},
    gw3["base"]: {"/status": status(4676), "/witness": witness(gw3)},
}), now_sec=2000))
t("format_list: testnet label + 3 rows + summary",
  "testnet only" in txt and txt.count("Gateway ") == 3 and "agree" in txt)

print("\n%d gateway tests passed" % N)
