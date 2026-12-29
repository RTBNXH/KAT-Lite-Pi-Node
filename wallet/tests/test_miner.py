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




# ---- Phase E (KAT-2026-018/019): threads/thermal/stale/reconnect/GBT key ----
import tempfile, time as _time

class _FakeRX:
    def hash(self, data): return b"\xff" * 32  # never meets target
    def close(self): pass

def test_phase_e():
    # thread cap: CPU count and hard max
    assert miner.effective_threads(8, cpu_count=4) == 4
    assert miner.effective_threads(99, cpu_count=64) == 8
    assert miner.effective_threads(0, cpu_count=4) == 1
    assert miner.effective_threads(2, cpu_count=4) == 2
    # thermal parse
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write("72340\n"); path = f.name
    assert abs(miner.read_temp_c((path,)) - 72.34) < 1e-9
    assert miner.read_temp_c(("/nonexistent/temp",)) is None
    # backoff bounded exponential
    assert [miner.backoff_delay(i) for i in range(6)] == [5, 10, 20, 40, 60, 60]
    # GBT randomxkey contract: absent ok, genesis ok, wrong/epoch refused
    miner.validate_template_key({})
    miner.validate_template_key({"randomxkey": miner.GENESIS_DISPLAY, "randomxseedheight": 0})
    for bad in ({"randomxkey": "00" * 32}, {"randomxseedheight": 2048}):
        try:
            miner.validate_template_key(bad); raise AssertionError(bad)
        except miner.MinerError:
            pass
    # reconnect: 2 failures then template, delays recorded, no real sleep
    delays, calls = [], {"n": 0}
    def flaky(method, params=None, timeout=10):
        calls["n"] += 1
        if calls["n"] <= 2: raise ConnectionError("node down")
        return mock_template()
    m = miner.Miner(flaky, ADDR, threads=1, sleep=lambda s: delays.append(s) or False,
                    temp_reader=lambda: None, rx_factory=_FakeRX)
    assert m._fetch_template()["height"] == 4239 and delays == [5, 10]
    # thermal: grind refuses to start hot; wait_thermal cools then proceeds
    hot = miner.Miner(flaky, ADDR, threads=1, temp_reader=lambda: 85.0,
                      rx_factory=_FakeRX, sleep=lambda s: False)
    assert hot._grind(mock_template(), 0) is None
    temps = iter([85.0, 82.0, 70.0])
    cool = miner.Miner(flaky, ADDR, threads=1, temp_reader=lambda: next(temps),
                       rx_factory=_FakeRX, sleep=lambda s: False)
    assert cool._wait_thermal() is True
    # stale: longpoll prevhash change abandons grind fast; immaterial wake re-arms
    seq = [dict(mock_template(), longpollid="lp2"),  # same prev/value -> re-arm
           dict(mock_template(), previousblockhash="11" * 32, longpollid="lp3")]
    seen = []
    def lp_rpc(method, params=None, timeout=10):
        seen.append(params[0].get("longpollid"))
        return seq.pop(0)
    tpl = dict(mock_template(), longpollid="lp1")
    m2 = miner.Miner(lp_rpc, ADDR, threads=1, temp_reader=lambda: 50.0,
                     rx_factory=_FakeRX)
    m2.started_at = _time.time()
    t0 = _time.time()
    assert m2._grind(tpl, 0) is None
    assert _time.time() - t0 < 10, "stale grind did not stop promptly"
    assert seen == ["lp1", "lp2"], seen  # re-armed once, then stale stop
    print("phase-e thread/thermal/stale/reconnect/GBT-key tests OK")


if __name__ == "__main__":
    test_units()
    test_unsynced_refusal()
    try:
        miner.RandomX().close()
    except miner.MinerError as e:
        print(f"SKIP mock mine (no librandomx): {e}")
    else:
        test_mock_mine()
    test_phase_e()
    print("ALL TESTS PASS")
