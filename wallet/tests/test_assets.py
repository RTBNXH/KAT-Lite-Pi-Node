#!/usr/bin/env python3
"""Offline tests: KATRUNES display + asset inventory/selector.
No network, no node, no real funds. UNKNOWN never renders as zero;
non-KAT / PSBT signing blocks fail-closed."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import wallet_core as wc

def tx(n):
    return ("%02x" % n) * 32

def local(n, sat=1000):
    return {"txid": tx(n), "vout": 0, "valueSat": sat,
            "height": 4000, "coinbase": False}

def gw(n, sat=1000, **kw):
    u = {"txid": tx(n), "vout": 0, "valueSat": sat,
         "hasClassified": True, "protected": False, "spendable": True}
    u.update(kw)
    return u

def cards(inv):
    return {c["key"]: c for c in inv["cards"]}

def test_inventory_categories():
    locals_ = [local(i) for i in range(1, 9)]
    classified = [
        gw(1, 1000),  # plain KAT, spendable
        gw(2, protected=True, spendable=False,
           runeBalances={"FORGE•KAT•NAME": 21000000}),
        gw(3, protected=True, spendable=False,
           inscriptions=[{"id": tx(30) + "i0", "type": "image"}]),
        gw(4, protected=True, spendable=False,
           inscriptions=[{"id": tx(40) + "i0", "type": "katlas plot",
                          "name": "Cabin 50005000"}]),
        gw(5, protected=True, spendable=False,
           characters=[{"name": "Kujo", "type": "character"}]),
        gw(6, protected=True, spendable=False, domains=["killahstore.kat"]),
        gw(7, protected=True, spendable=False,
           inscriptions=[{"id": tx(70) + "i0", "name": "hero.kom"}]),
        gw(8, protected=True, spendable=False, domain="music.8ie"),
    ]
    inv = wc.build_asset_inventory(locals_, classified, chain_height=5000)
    c = cards(inv)
    assert [x["label"] for x in inv["cards"]] == [
        "KAT", "KATRUNES", "Katordinals", "KATLAS plots",
        "Characters", "Domains (.kat/.kom/.rom/.8ie)"]
    assert c["katrunes"]["display"] == "1"
    assert "FORGE•KAT•NAME" in c["katrunes"]["detail"]
    assert "raw units (divisibility UNKNOWN)" in c["katrunes"]["detail"]
    assert c["katordinals"]["display"] == "1"
    assert c["katlas"]["display"] == "1" and "Cabin" in c["katlas"]["detail"]
    assert c["characters"]["display"] == "1"
    assert c["domains"]["display"] == "3"  # .kat + .kom + .8ie
    assert inv["total_kat_sat"] == 8000
    assert inv["spendable_kat_sat"] == 1000  # only plain UTXO
    assert "7,000 Katoshi in protected" in c["kat"]["detail"]
    assert inv["unknown_utxos"] == 0
    assert any("protected/UNKNOWN UTXO" in w for w in inv["warnings"])
    print("inventory categories OK")

def test_unknown_never_zero():
    # gateway or local unavailable -> UNKNOWN cards, no fake zero
    for inv in (wc.build_asset_inventory([local(1)], None),
                wc.build_asset_inventory(None, [gw(1)]),
                wc.build_asset_inventory(None, None, source_error="down")):
        assert all(c["display"] == "UNKNOWN" for c in inv["cards"])
        assert inv["spendable_kat_sat"] is None
    # unclassified / missing / value-mismatch UTXOs -> UNKNOWN counts
    locals_ = [local(1), local(2), local(3)]
    classified = [gw(1, runeBalances={"A•B": 5}, protected=True,
                     spendable=False),
                  {"txid": tx(2), "vout": 0, "valueSat": 1000}]  # stripped
    # tx(3) missing entirely
    inv = wc.build_asset_inventory(locals_, classified, chain_height=5000)
    c = cards(inv)
    assert c["katrunes"]["display"] == "≥ 1 · UNKNOWN"
    assert c["katrunes"]["count"] is None
    assert c["domains"]["display"] == "UNKNOWN"  # not 0
    assert inv["unknown_utxos"] == 2
    assert inv["spendable_kat_sat"] == 0
    # fully classified empty wallet: known zeroes are honest
    inv = wc.build_asset_inventory([], [], chain_height=5000)
    c = cards(inv)
    assert c["katrunes"]["display"] == "0" and c["domains"]["display"] == "0"
    assert c["kat"]["display"] == "0.00000000 KAT"
    # unrecognized shapes stay UNKNOWN, not guessed
    inv = wc.build_asset_inventory(
        [local(1), local(2)],
        [gw(1, balances=[{"mystery": 1}], protected=True, spendable=False),
         gw(2, domains=["name.example"], protected=True, spendable=False)],
        chain_height=5000)
    assert inv["unknown_utxos"] == 2
    assert cards(inv)["katrunes"]["display"] == "UNKNOWN"
    print("UNKNOWN handling OK")

def test_send_decision_fail_closed():
    assert wc.asset_send_decision("kat")["allowed"] is True
    for key in ("katrunes", "katordinals", "katlas", "characters",
                "domains", "bogus", None, ""):
        d = wc.asset_send_decision(key)
        assert d["allowed"] is False and "fail-closed" in d["reason"], key
    # any PSBT blocks, even for KAT (no verified PSBT path here)
    assert wc.asset_send_decision("kat", psbt="cHNidP8=")["allowed"] is False
    assert "KATRUNES" in wc.asset_send_decision("katrunes")["reason"]
    # Rare KATs display label (API rareSats field unchanged)
    inv = wc.build_asset_inventory(
        [local(1)],
        [gw(1, rareSats=["uncommon"], protected=True, spendable=False)],
        chain_height=5000)
    assert any("Rare KATs" in x for x in inv["protected"]), inv["protected"]
    assert inv["spendable_kat_sat"] == 0
    print("send decision fail-closed OK")

if __name__ == "__main__":
    test_inventory_categories()
    test_unknown_never_zero()
    test_send_decision_fail_closed()
    print("ALL ASSET TESTS PASS")
