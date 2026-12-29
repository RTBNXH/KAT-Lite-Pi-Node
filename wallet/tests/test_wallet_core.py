#!/usr/bin/env python3
"""Offline tests: KAT-2026-007/015/029 wallet_core safety helpers.
No network, no node, no real seed (throwaway fixture words only)."""
import json
import os
import stat
import sys
import tempfile
from decimal import Decimal

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import wallet_core as wc

TX = "11" * 32
TX2 = "22" * 32


def mode_of(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def test_vault_io():
    with tempfile.TemporaryDirectory() as d:
        vault = os.path.join(d, "vault.json")
        assert wc.load_vault_file(vault) is None  # missing != corrupt
        wc.save_json_atomic(vault, {"v": 1, "ciphertext": "aa"}, backup=True)
        assert mode_of(vault) == 0o600, oct(mode_of(vault))
        assert wc.load_vault_file(vault)["v"] == 1
        assert not os.path.exists(vault + ".bak")  # nothing to back up yet
        wc.save_json_atomic(vault, {"v": 2, "ciphertext": "bb"}, backup=True)
        assert wc.load_vault_file(vault)["v"] == 2
        assert json.load(open(vault + ".bak"))["v"] == 1  # prior vault kept
        assert mode_of(vault + ".bak") == 0o600
        # no tmp litter
        assert [f for f in os.listdir(d) if ".tmp-" in f] == []
        # corrupt vault: hard error, never "no vault"
        with open(vault, "wb") as f:
            f.write(b"{not json")
        try:
            wc.load_vault_file(vault)
            raise AssertionError("corrupt vault must raise")
        except wc.VaultCorruptError:
            pass
        with open(vault, "w") as f:
            f.write('["not", "an", "object"]')
        try:
            wc.load_vault_file(vault)
            raise AssertionError("non-object vault must raise")
        except wc.VaultCorruptError:
            pass
    print("vault io OK (0600, backup, corrupt hard error)")


def test_amounts_password_confirm():
    assert wc.parse_amount_sat("1") == 100_000_000
    assert wc.parse_amount_sat("0.00000330") == 330
    assert wc.parse_amount_sat("12.375") == 1_237_500_000
    assert wc.parse_amount_sat(" 2.5 ") == 250_000_000
    for bad in ("", "1e-8", "-1", "+1", "1,000", "0.000000001", "1.",
                ".5", "abc", "1.2.3", "NaN", "inf"):
        try:
            wc.parse_amount_sat(bad)
            raise AssertionError("accepted bad amount %r" % bad)
        except ValueError:
            pass
    assert wc.parse_fee_rate("1") == Decimal(1)
    assert wc.parse_fee_rate("2.5") == Decimal("2.5")
    for bad in ("0", "-1", "1001", "1e3", ""):
        try:
            wc.parse_fee_rate(bad)
            raise AssertionError("accepted bad fee %r" % bad)
        except ValueError:
            pass
    assert not wc.new_password_ok("short123")       # 8 chars: old min, now no
    assert not wc.new_password_ok("elevenchars")    # 11
    assert wc.new_password_ok("twelvechars!")       # 12
    words = ["w%d" % i for i in range(12)]
    for _ in range(50):
        pos = wc.confirmation_positions(12)
        assert len(pos) == 3 and len(set(pos)) == 3 and pos == sorted(pos)
    pos = [0, 5, 11]
    assert wc.check_confirmation(words, pos, {0: "w0", 5: " W5 ", 11: "w11"})
    assert not wc.check_confirmation(words, pos, {0: "w0", 5: "w6", 11: "w11"})
    assert not wc.check_confirmation(words, pos, {0: "w0", 5: "w5"})
    assert not wc.check_confirmation(words, [0, 5], {0: "w0", 5: "w5"})
    print("amounts/password/confirm OK")


def test_scantxoutset_and_crosscheck():
    result = {"success": True, "height": 5000,
              "total_amount": Decimal("3.00000330"),
              "unspents": [
                  {"txid": TX, "vout": 0, "amount": Decimal("2.5"),
                   "height": 4000, "coinbase": False},
                  {"txid": TX2, "vout": 1, "amount": Decimal("0.50000330"),
                   "height": 4990, "coinbase": True}]}
    utxos, total, height = wc.parse_scantxoutset(result)
    assert total == 300_000_330 and height == 5000 and len(utxos) == 2
    # float money refused; total mismatch refused; failure refused
    for bad in ({"success": False, "unspents": []},
                {"success": True, "total_amount": Decimal("9"),
                 "unspents": result["unspents"]},
                {"success": True, "unspents": [
                    {"txid": TX, "vout": 0, "amount": 2.5}]}):
        try:
            wc.parse_scantxoutset(bad)
            raise AssertionError("accepted bad scantxoutset")
        except ValueError:
            pass

    local = utxos
    plain = {"txid": TX, "vout": 0, "valueSat": 250_000_000,
             "hasClassified": True, "protected": False, "spendable": True}
    # classified plain + immature coinbase (11 confs): only plain spendable
    cb = {"txid": TX2, "vout": 1, "valueSat": 50_000_330,
          "hasClassified": True, "protected": False, "spendable": True}
    spendable, excluded = wc.spendable_local_utxos(local, [plain, cb], 5000)
    assert [u["txid"] for u in spendable] == [TX] and excluded == 1
    assert spendable[0]["confirmations"] == 1001
    # every protection flavour fails closed
    for flag in ({"rareSats": ["uncommon"]}, {"rareSatOnly": True},
                 {"pushEnvelope": True}, {"push_envelope": True},
                 {"inscriptions": ["x i0"]}, {"runeBalances": {"R": 1}},
                 {"unclassified": True}, {"hasClassified": False},
                 {"classification": "unclassified"},
                 {"spendable": False}, {"protected": True}):
        gw = dict(plain, **flag)
        spendable, _ = wc.spendable_local_utxos(local, [gw], 5000)
        assert spendable == [], flag
    # flag-stripped (no evidence) fails closed
    stripped = {"txid": TX, "vout": 0, "valueSat": 250_000_000}
    assert wc.spendable_local_utxos(local, [stripped], 5000)[0] == []
    # protected/spendable boolean pair is evidence
    pair = {"txid": TX, "vout": 0, "valueSat": 250_000_000,
            "protected": False, "spendable": True}
    assert len(wc.spendable_local_utxos(local, [pair], 5000)[0]) == 1
    # value mismatch / missing classification / not local: excluded
    assert wc.spendable_local_utxos(
        local, [dict(plain, valueSat=1)], 5000)[0] == []
    assert wc.spendable_local_utxos(local, [], 5000)[0] == []
    ghost = dict(plain, txid="33" * 32)
    assert wc.spendable_local_utxos(local, [ghost], 5000)[0] == []
    print("scantxoutset + cross-check OK")


def test_tx_history_and_layout():
    # KAT-2026-064 regression fixture: live gateway shape (deltaSat,
    # label, coinbase, NO time) — coinbase/faucet/send/receive.
    tip = 4735
    raw = [
        {"txid": "aa" * 32, "height": 4700, "confirmations": 36,
         "type": "coinbase", "label": "Coinbase", "receivedSat": 1237500000,
         "sentSat": 0, "deltaSat": 1237500000, "coinbase": True},
        {"txid": "bb" * 32, "height": 4600, "confirmations": 136,
         "type": "coinbase", "label": "Coinbase", "receivedSat": 1237500000,
         "sentSat": 0, "deltaSat": 1237500000, "coinbase": True},
        {"txid": "cc" * 32, "height": 4650, "confirmations": 86,
         "type": "transfer",
         "label": "Received 10 KAT (possible faucet claim — sender not verified)",
         "receivedSat": 1000000000, "sentSat": 0, "deltaSat": 1000000000,
         "coinbase": False},
        {"txid": "dd" * 32, "height": 4720, "confirmations": 16,
         "type": "transfer", "label": "Transfer",
         "receivedSat": 5198986000, "sentSat": 5199988000,
         "deltaSat": -1002000, "coinbase": False},
        {"txid": "ee" * 32, "height": 4710, "confirmations": 26,
         "type": "transfer", "label": "Received",
         "receivedSat": 89991500, "sentSat": 0, "deltaSat": 89991500,
         "coinbase": False},
    ]
    items = wc.normalize_activity(raw)
    assert [i["kind"] for i in items] == \
        ["coinbase", "coinbase", "faucet", "sent", "received"]
    assert all(i["amountSat"] is not None for i in items)
    # local katd block time first; one height fails -> gateway labeled
    def block_time(h):
        if h == 4650:
            raise RuntimeError("pruned")
        return 1798181892 + h
    wc.enrich_times(items, block_time_fn=block_time)
    wc.enrich_times(items, tx_time_fn=lambda t: 1798181892)
    rows = wc.build_tx_rows(items, [], tip)
    by_txid = {r[4]: r for r in rows}
    assert "immature 36/100 conf" in by_txid["aa" * 32][1]
    assert by_txid["bb" * 32][1].endswith("mature")
    assert by_txid["aa" * 32][2] == "+12.37500000 KAT (+1,237,500,000 Katoshi)"
    assert by_txid["dd" * 32][2].startswith("-0.01002000 KAT (-1,002,000 Katoshi)")
    assert by_txid["cc" * 32][1].startswith("Faucet (possible")
    assert by_txid["cc" * 32][0].endswith("(gateway)")  # labeled fallback
    assert "(gateway)" not in by_txid["aa" * 32][0]     # local katd time
    assert all("—" != r[0] and "—" != r[2] for r in rows)  # no blank dashes
    assert rows[0][3] == 4720  # newest first
    # local scantxoutset-only coinbase row (gateway missed it)
    merged = wc.merge_local_utxo_rows(items, [
        {"txid": "ff" * 32, "vout": 0, "valueSat": 1237500000,
         "height": 4735, "coinbase": True}])
    wc.enrich_times(merged, block_time_fn=lambda h: 1798181892 + h)
    top = wc.build_tx_rows(merged, [], tip)[0]
    assert top[3] == 4735 and "immature 1/100 conf" in top[1], top
    # unconfirmed local sent-log leads, signed, named (not dashed)
    sent = [{"txid": "99" * 32, "amountSat": 50000000, "time": 1798181892}]
    first = wc.build_tx_rows(items, sent, tip)[0]
    assert first[1].startswith("Sent · unconfirmed")
    assert first[2].startswith("-0.50000000 KAT")
    assert wc.format_signed_amount(None) == "amount unknown"
    assert wc.format_block_time(None) == "time unknown"
    # KAT-2026-065 layout at Pi sizes: window fits screen, balance
    # stacks + font steps down before clipping, full balance fits.
    for sw, sh in [(800, 480), (1024, 600), (1280, 720), (1920, 1080)]:
        w, h, mw, mh = wc.window_size(sw, sh)
        assert w <= sw and h <= sh and mw <= w and mh <= h, (sw, sh)
    assert wc.topbar_layout(800)["stacked"] is True
    assert wc.topbar_layout(1280)["stacked"] is False
    for width in (640, 800, 900, 1024, 1280):
        lay = wc.topbar_layout(width)
        # ~0.62*font px/char bold; "109.00000180 KAT" is 16 chars
        assert lay["balance_wrap"] >= 16 * 0.62 * lay["balance_font"], width
        assert lay["address_wrap"] >= 240
    print("tx history (064) + layout (065) OK")


if __name__ == "__main__":
    test_vault_io()
    test_amounts_password_confirm()
    test_scantxoutset_and_crosscheck()
    test_tx_history_and_layout()
    print("ALL WALLET CORE TESTS PASS")
