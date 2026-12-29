"""KAT peer-diversity / eclipse gate (Phase 2 Sybil push, 2026-12-29).

Peer COUNT alone is not eclipse resistance (Phase 2 part 2: an
8-attacker-peer eclipse and a /16-spread single-ASN eclipse both pass a
bare count gate). This module computes a diversity summary from katd
``getpeerinfo`` and evaluates it fail-closed for value actions:

- total >= 2 peers
- >= 2 distinct netgroups (IPv4 /16, IPv6 /32, other networks by type)
- direction diversity: >= 1 outbound, OR seed role (>= 3 inbound across
  >= 3 netgroups) — the public seed is inbound-heavy by design
- no single netgroup holds > 75% of peers when total >= 4
- when ASN data is present for every peer (``mapped_as`` from an asmap),
  >= 2 distinct ASNs; when ASN data is absent the verdict is still
  computable from netgroups but is labeled ``asnKnown: False`` — an
  ASN-level eclipse is then UNVERIFIED, never claimed covered.
- ``seedSources`` is reported honestly (configured public P2P bootstrap
  sources; today exactly 1 — gateway2/3 are HTTP witnesses, NOT P2P
  seeds) and surfaced as a warning, not silently treated as redundancy.

Missing/malformed/inconsistent diversity data evaluates to ``unknown``
and blocks value actions (fail-closed). Clients recompute the verdict
from the numeric fields; a gateway-supplied verdict string is never
trusted. Testnet only — mainnet not live.
"""
import ipaddress

# Bootstrap seed config (KAT-2026-028). P2P vs HTTP is explicit:
# only entries with kind "p2p" can bootstrap a node. gateway2/3 are
# Cloudflare-Tunnel HTTP witnesses — dialing them as addnode does
# nothing. LAN entries are Ivan's home RAKs, useless outside his LAN.
BOOTSTRAP_SEEDS = [
    {"kind": "p2p", "host": "testnet-seed.8ie8ieengine.xyz", "port": 19333,
     "role": "public seed (AWS anchor)", "public": True},
    {"kind": "p2p", "host": "3.143.3.104", "port": 19333,
     "role": "public seed fallback IP (same anchor — not a second seed)",
     "public": True},
    {"kind": "http-witness", "host": "gateway.8ie8ieengine.xyz",
     "role": "gateway1 HTTP (primary, unsigned)", "public": True},
    {"kind": "http-witness", "host": "gateway2.8ie8ieengine.xyz",
     "role": "gateway2 HTTP witness (RAK Node1) — NOT a P2P seed",
     "public": True},
    {"kind": "http-witness", "host": "gateway3.8ie8ieengine.xyz",
     "role": "gateway3 HTTP witness (RAK Node2) — NOT a P2P seed",
     "public": True},
    {"kind": "p2p-lan", "host": "192.168.1.160", "port": 19333,
     "role": "RAK Node1 P2P (LAN only)", "public": False},
    {"kind": "p2p-lan", "host": "192.168.1.223", "port": 19333,
     "role": "RAK Node2 P2P (LAN only)", "public": False},
]
# Distinct public P2P failure domains today: 1 (the AWS anchor; its DNS
# name and IP are the same box). A second public seed in another
# failure domain is Ivan-gated hardware/account work (KAT-2026-056).
PUBLIC_P2P_SEED_SOURCES = 1
# DNS seed plan stub — NOT live. Do not enable dnsseed=1 against this
# name until Ivan creates it with A records for >= 2 public P2P seeds
# in distinct failure domains and a crawler keeps it fresh. Shipping
# the name in config before then would be a fake redundancy claim.
DNS_SEED_PLAN = {"host": "seed.8ie8ieengine.xyz", "live": False,
                 "requires": ">=2 public P2P seeds, distinct failure "
                             "domains, A-record crawler, Ivan DNS change"}


def _netgroup(addr):
    """Netgroup key for a getpeerinfo addr ('ip:port' / '[v6]:port')."""
    if not isinstance(addr, str) or not addr:
        return "unknown"
    host = addr.rsplit(":", 1)[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "name:" + host.lower()  # onion/i2p/hostname: own group each
    if ip.version == 4:
        o = host.split(".")
        return "v4:%s.%s" % (o[0], o[1])  # /16
    return "v6:" + ":".join(ip.exploded.split(":")[:2])  # /32


def summarize_peers(peerinfo, seed_sources=PUBLIC_P2P_SEED_SOURCES):
    """Diversity summary dict from a getpeerinfo list (or None)."""
    if not isinstance(peerinfo, list):
        return {"v": 1, "verdict": "unknown",
                "reasons": ["getpeerinfo unavailable"]}
    groups, asns, inbound, outbound, asn_known = {}, set(), 0, 0, True
    for p in peerinfo:
        if not isinstance(p, dict):
            continue
        g = _netgroup(p.get("addr"))
        groups[g] = groups.get(g, 0) + 1
        if p.get("inbound") is True:
            inbound += 1
        elif p.get("inbound") is False:
            outbound += 1
        asn = p.get("mapped_as")
        if type(asn) is int and asn > 0:
            asns.add(asn)
        else:
            asn_known = False
    total = inbound + outbound
    summary = {
        "v": 1, "total": total, "inbound": inbound, "outbound": outbound,
        "distinctGroups": len(groups),
        "largestGroup": max(groups.values()) if groups else 0,
        "asnKnown": bool(asn_known and total > 0),
        "distinctAsns": len(asns) if asn_known and total > 0 else None,
        "seedSources": seed_sources,
    }
    summary["verdict"], summary["reasons"] = evaluate_diversity(summary)
    return summary


def _is_int(v):
    return type(v) is int


def evaluate_diversity(d):
    """(verdict, reasons): 'ok' | 'eclipse-risk' | 'unknown'.

    Recomputed from numeric fields only; any supplied verdict string
    is ignored. Malformed/inconsistent input is 'unknown' (blocks
    value actions exactly like 'eclipse-risk')."""
    if not isinstance(d, dict):
        return "unknown", ["peer diversity missing (gateway pre-v2.2?)"]
    fields = ("total", "inbound", "outbound", "distinctGroups",
              "largestGroup", "seedSources")
    for f in fields:
        if not _is_int(d.get(f)) or d[f] < 0:
            return "unknown", ["peer diversity field %s missing/malformed" % f]
    total, inbound, outbound = d["total"], d["inbound"], d["outbound"]
    groups, largest = d["distinctGroups"], d["largestGroup"]
    if inbound + outbound != total or groups > total or largest > total \
            or (total > 0 and (groups == 0 or largest == 0)):
        return "unknown", ["peer diversity fields inconsistent"]
    asn_known = d.get("asnKnown") is True
    if asn_known and (not _is_int(d.get("distinctAsns"))
                      or d["distinctAsns"] < 0 or d["distinctAsns"] > total):
        return "unknown", ["peer diversity ASN fields inconsistent"]
    reasons = []
    if total < 2:
        reasons.append("only %d peer(s) — eclipse/partition risk" % total)
    if groups < 2:
        reasons.append("all peers in one netgroup (/16) — Sybil eclipse risk")
    if outbound < 1 and not (inbound >= 3 and groups >= 3):
        reasons.append("no outbound peer and not a diverse seed "
                       "(inbound %d, netgroups %d)" % (inbound, groups))
    if total >= 4 and largest * 4 > total * 3:
        reasons.append("one netgroup holds %d/%d peers (>75%%)"
                       % (largest, total))
    if asn_known and d["distinctAsns"] < 2:
        reasons.append("all peers in one ASN — Sybil eclipse risk")
    if reasons:
        return "eclipse-risk", reasons
    warnings = []
    if not asn_known:
        warnings.append("ASN diversity unverified (no asmap) — "
                        "netgroup check only")
    if d["seedSources"] < 2:
        warnings.append("single public P2P seed source — bootstrap is a "
                        "single point of failure (KAT-2026-056)")
    return "ok", warnings
