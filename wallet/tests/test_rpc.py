#!/usr/bin/env python3
"""Offline RPC tests: HTTP500 JSON body, -28 loading text, cookie refresh."""
import io
import json
import os
import sys
import tempfile
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import kat_lite_wallet as w


class FakeResp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()
    def read(self):
        return self._b
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


def http_error(code, payload):
    body = json.dumps(payload).encode() if payload is not None else b""
    return urllib.error.HTTPError(w.RPC_URL, code, "err", {}, io.BytesIO(body))


def main():
    tmp = tempfile.mkdtemp()
    cookie = os.path.join(tmp, ".cookie")
    with open(cookie, "w") as f:
        f.write("__cookie__:first")
    w.COOKIE_FILE = cookie
    seen_auth = []

    # 1) HTTP 500 with -28 body -> real message, loading text, no bare 500
    def fake_500(req, timeout=None):
        seen_auth.append(req.headers.get("Authorization"))
        raise http_error(500, {"result": None, "error":
                               {"code": -28, "message": "Loading block index…"}})
    w.urllib.request.urlopen = fake_500
    try:
        w.rpc("getblockchaininfo", [], 3)
        raise AssertionError("expected RpcError")
    except w.RpcError as e:
        assert e.code == -28 and "Loading block index" in str(e), e
        txt = w.rpc_error_text(e)
        assert "loading block index" in txt and "HTTP" not in txt, txt
    print("http500 -28 body OK:", txt)

    # 2) Cookie re-read every call + 401 retry with fresh cookie
    calls = {"n": 0}
    def fake_401_then_ok(req, timeout=None):
        calls["n"] += 1
        seen_auth.append(req.headers.get("Authorization"))
        if calls["n"] == 1:
            with open(cookie, "w") as f:   # katd restart rewrites cookie
                f.write("__cookie__:second")
            raise http_error(401, None)
        return FakeResp({"result": 4397, "error": None})
    w.urllib.request.urlopen = fake_401_then_ok
    assert w.rpc("getblockcount", [], 3) == 4397
    assert calls["n"] == 2
    assert seen_auth[-1] != seen_auth[-2], "retry must use fresh cookie"
    print("cookie refresh + 401 retry OK")

    # 3) JSON error on HTTP 200 keeps code; error text shows it
    w.urllib.request.urlopen = lambda req, timeout=None: FakeResp(
        {"result": None, "error": {"code": -32601, "message": "Method not found"}})
    try:
        w.rpc("nope", [], 3)
        raise AssertionError("expected RpcError")
    except w.RpcError as e:
        assert e.code == -32601
        assert "not available" in w.rpc_error_text(e)
    print("json error code OK")

    # 4) Emblem assets are OPTIONAL (KAT-2026-047 clean clone):
    # wallet/assets/*.png are not tracked in git, so a clean clone
    # has none and the wallet falls back to the drawn "K" logo.
    # Validate PNG headers for any asset that IS present; absence
    # is a labeled skip, never a crash and never a fake pass.
    present = []
    for name in ["kat-emblem.png", "kat-emblem-128.png", "kat-emblem-104.png",
                 "kat-emblem-64.png", "kat-emblem-48.png", "kat-emblem-32.png"]:
        path = os.path.join(w.ASSETS_DIR, name)
        if not os.path.exists(path):
            continue
        present.append(name)
        with open(path, "rb") as f:
            assert f.read(8) == b"\x89PNG\r\n\x1a\n", name
    assert os.path.basename(w.LOGO_FILE) == "kat-emblem-104.png"
    assert os.path.basename(w.ICON_FILE) == "kat-emblem.png"
    if present:
        print("emblem assets OK:", ", ".join(present))
    else:
        print("emblem assets SKIP (clean clone, asset-optional; "
              "wallet uses drawn-K fallback)")
    print("ALL RPC TESTS PASS")


if __name__ == "__main__":
    main()
