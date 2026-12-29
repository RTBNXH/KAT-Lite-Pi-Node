#!/usr/bin/env python3
"""Offline miner tests: mock getblocktemplate, easy target, real RandomX
if librandomx is available (KAT_LIBRANDOMX=/path/to/librandomx.so).
No network, nothing submitted anywhere real."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import miner

ADDR = "tkat1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqjluzml"  # BIP86 test-vector address, not a funded wallet


def mock_template(bits="207fffff", height=4239):
    return {
        "version": 0x20000000,
        "previousblockhash": "00" * 31 + "ab",
        "transactions": [],
        "coinbaseaux": {"flags": ""},
        "coinbasevalue": 1237500000,
        "target": "7fffff" + "00" * 29,
        "mintime": 1796000000,
        "curtime": 1796000100,
        "bits": bits,
        "height": height,
        "default_witness_commitment":
            "6a24aa21a9ed" + "11" * 32,
    }


def test_units():
    prog = miner.decode_taproot(ADDR)
    assert len(prog) == 32
    assert miner.script_pubkey_p2tr(ADDR)[:2] == b"\x51\x20"
    for bad in ["tkat1pinvalid", "bc1p" + ADDR[6:], ADDR[:-1] + "q"]:
        try:
            miner.decode_taproot(bad)
            raise AssertionError(f"accepted bad address {bad}")
        except miner.MinerError:
            pass
    # target: era-2 floor 0x2000ffff, easy 0x207fffff
    assert miner.target_from_bits(0x2000FFFF) == 0xFFFF << (8 * 29)
    assert miner.target_from_bits(0x207FFFFF) == 0x7FFFFF << (8 * 29)
    assert miner.target_from_bits(0x1D00FFFF) == 0xFFFF << (8 * 26)
    tpl = mock_template()
    block, header, cb_txid = miner.assemble_block(tpl, ADDR, extranonce=7, nonce=42)
    assert len(header) == 80
    assert struct.unpack("<I", header[76:80])[0] == 42
    assert block[:80] == header
    assert block[80] == 1  # 1 tx (coinbase)
    # coinbase contains height push, value, p2tr script, witness commitment
    assert struct.pack("<q", 1237500000) in block
    assert miner.script_pubkey_p2tr(ADDR) in block
    assert bytes.fromhex(tpl["default_witness_commitment"]) in block
    assert len(cb_txid) == 64
    # merkle of single tx = txid internal
    _cb, txid_internal = miner.build_coinbase(tpl, ADDR, 7)
    assert miner.merkle_root([txid_internal]) == txid_internal
    assert header[36:68] == txid_internal
    print("unit tests OK")


def test_mock_mine():
    submitted = {}
    calls = []

    def fake_rpc(method, params=None, timeout=10):
        calls.append(method)
        if method == "getblockchaininfo":
            return {"blocks": 4238, "headers": 4238, "initialblockdownload": False}
        if method == "getblocktemplate":
            return mock_template()
        if method == "submitblock":
            submitted["hex"] = params[0]
            return None  # accepted
        raise AssertionError(method)

    logs, stats = [], []
    m = miner.Miner(fake_rpc, ADDR, threads=2, log=logs.append, stats=stats.append)
    # stop after first accepted block: wrap run loop by stopping in log
    orig_log = m.log
    def log_and_stop(msg):
        orig_log(msg)
        if "accepted" in msg:
            m.stop()
    m.log = log_and_stop
    m.run()
    assert m.blocks_found == 1, logs
    assert submitted.get("hex"), "no block submitted"
    block = bytes.fromhex(submitted["hex"])
    header = block[:80]
    rx = miner.RandomX()
    h = rx.hash(header)
    rx.close()
    target = miner.target_from_bits(0x207FFFFF)
    assert int.from_bytes(h, "little") <= target, "submitted header fails PoW check"
    assert stats and stats[-1]["hashes"] > 0
    print(f"mock mine OK: hashes={m.hashes} block={miner.sha256d(header)[::-1].hex()}")


def test_unsynced_refusal():
    def fake_rpc(method, params=None, timeout=10):
        assert method == "getblockchaininfo"
        return {"blocks": 0, "headers": 0, "initialblockdownload": True}
    m = miner.Miner(fake_rpc, ADDR, threads=1)
    try:
        m.run()
        raise AssertionError("mined while unsynced")
    except miner.MinerError as e:
        assert "headers=0" in str(e)
    print("unsynced refusal OK")


if __name__ == "__main__":
    test_units()
    test_unsynced_refusal()
    try:
        miner.RandomX().close()
    except miner.MinerError as e:
        print(f"SKIP mock mine (no librandomx): {e}")
    else:
        test_mock_mine()
    print("ALL TESTS PASS")
