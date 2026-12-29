#!/usr/bin/env python3
"""KAT testnet external miner: getblocktemplate -> coinbase -> RandomX -> submitblock.

Matches reconstructed katd consensus (see node/katd/katd-reconstructed.patch):
- PoW hash = RandomX(seed_key, 80-byte pure header), light mode.
- Seed key = genesis block hash (internal byte order) at every observed
  height (RandomXSeedHeight()==0; proven past h4096 — Pi mined
  Pi-mined blocks accepted by katd with genesis seed).
- Valid iff int.from_bytes(pow_hash, 'little') <= target(bits)
  (UintToArith256 comparison in pow.cpp CheckProofOfWorkHeader).
- Block identity hash = SHA256d(header) (display = reversed).

No fake mining: hashrate is measured hashes/elapsed; if the node is not
synced (headers 0 / IBD), the template is unavailable, or librandomx is
missing, the miner stops with an honest error.
"""
import ctypes
import hashlib
import os
import struct
import threading
import time

GENESIS_DISPLAY = "00000000099973128de7aa365e79c0ef1493fd8f1e7ece02b0d7e3ed18f4d878"
SEED_KEY = bytes.fromhex(GENESIS_DISPLAY)[::-1]  # uint256 internal order
MAX_THREADS = 8
DEFAULT_THERMAL_LIMIT_C = 80.0
THERMAL_PATHS = ("/sys/class/thermal/thermal_zone0/temp",)


def effective_threads(requested, cpu_count=None):
    """Cap miner threads at the CPU count (Pi/RAK: 4) and MAX_THREADS.

    Oversubscribing RandomX light VMs only adds heat/contention; mining
    stays opt-in and thread-capped (KAT-2026-018/027)."""
    cpus = cpu_count if cpu_count is not None else (os.cpu_count() or 1)
    return max(1, min(MAX_THREADS, int(cpus) or 1, int(requested)))


def read_temp_c(paths=THERMAL_PATHS):
    """SoC temperature in C from sysfs millidegrees, or None if absent."""
    for path in paths:
        try:
            with open(path) as f:
                return int(f.read().strip()) / 1000.0
        except (OSError, ValueError):
            continue
    return None


def backoff_delay(attempt):
    """Reconnect delay seconds: 5,10,20,40,60,60,... (bounded)."""
    return min(60, 5 * (2 ** max(0, int(attempt))))


def validate_template_key(template):
    """GBT RandomX contract (KAT-2026-019): if the node sends
    randomxkey/randomxseedheight they must name the fixed genesis key
    (display hex) at seed height 0, else fail closed. Absent fields =
    legacy anchor, hardcoded genesis key applies."""
    key = template.get("randomxkey")
    if key is not None and str(key).lower() != GENESIS_DISPLAY:
        raise MinerError(f"GBT randomxkey mismatch: {key!r} != genesis key; "
                         "refusing to mine on an unknown seed")
    seed_h = template.get("randomxseedheight")
    if seed_h is not None and int(seed_h) != 0:
        raise MinerError(f"GBT randomxseedheight={seed_h!r} != 0; "
                         "refusing epoch-seed work")


class MinerError(Exception):
    pass


# ---------- bech32m (BIP350) decode for tkat1p addresses ----------
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _convertbits(data, frombits, tobits, pad=False):
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def decode_taproot(address, hrp="tkat"):
    """Return 32-byte witness program or raise MinerError."""
    a = address.strip().lower()
    pos = a.rfind("1")
    if pos < 1 or a[:pos] != hrp:
        raise MinerError(f"address HRP is not {hrp}1…")
    try:
        data = [_CHARSET.index(c) for c in a[pos + 1:]]
    except ValueError:
        raise MinerError("address has invalid bech32 characters")
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    if _bech32_polymod(hrp_exp + data) != 0x2BC830A3:  # bech32m constant
        raise MinerError("address checksum invalid (not bech32m)")
    payload = data[:-6]
    if not payload or payload[0] != 1:
        raise MinerError("not a witness-v1 (Taproot) address")
    prog = _convertbits(payload[1:], 5, 8, False)
    if prog is None or len(prog) != 32:
        raise MinerError("Taproot program is not 32 bytes")
    return bytes(prog)


def script_pubkey_p2tr(address):
    return b"\x51\x20" + decode_taproot(address)


# ---------- tx / block building ----------
def _varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _push(data):
    if len(data) < 0x4C:
        return bytes([len(data)]) + data
    if len(data) <= 0xFF:
        return b"\x4c" + bytes([len(data)]) + data
    raise MinerError("push too large")


def _height_push(height):
    # BIP34: CScript() << height  (CScriptNum minimal, little-endian signed)
    if height == 0:
        return b"\x00"
    b = height.to_bytes((height.bit_length() + 8) // 8, "little")
    if b[-1] & 0x80:
        b += b"\x00"
    return _push(b)


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def build_coinbase(template, address, extranonce=0):
    """Return (coinbase_tx_bytes_with_witness, coinbase_txid_internal)."""
    height = int(template["height"])
    value = int(template["coinbasevalue"])
    aux = bytes.fromhex((template.get("coinbaseaux") or {}).get("flags", "") or "")
    script_sig = _height_push(height) + aux + _push(struct.pack("<I", extranonce)) \
        + b"/KAT Lite Pi miner/"
    if len(script_sig) > 100:
        script_sig = script_sig[:100]
    outputs = [(value, script_pubkey_p2tr(address))]
    witness_commitment = template.get("default_witness_commitment")
    if witness_commitment:
        outputs.append((0, bytes.fromhex(witness_commitment)))
    # non-witness serialization (for txid)
    tx = struct.pack("<i", 2)                       # version
    tx += _varint(1)                                # 1 input
    tx += b"\x00" * 32 + struct.pack("<I", 0xFFFFFFFF)  # prevout null
    tx += _varint(len(script_sig)) + script_sig
    tx += struct.pack("<I", 0xFFFFFFFF)              # sequence
    tx += _varint(len(outputs))
    for v, spk in outputs:
        tx += struct.pack("<q", v) + _varint(len(spk)) + spk
    tx += struct.pack("<I", 0)                       # locktime
    txid = sha256d(tx)
    if not witness_commitment:
        return tx, txid
    # witness serialization: marker/flag + reserved value witness
    wtx = struct.pack("<i", 2) + b"\x00\x01" + tx[4:-4]
    wtx += _varint(1) + _varint(32) + b"\x00" * 32   # coinbase witness stack
    wtx += struct.pack("<I", 0)
    return wtx, txid


def merkle_root(txids_internal):
    layer = list(txids_internal)
    if not layer:
        raise MinerError("no transactions")
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [sha256d(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def target_from_bits(bits):
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise MinerError("negative target")
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def build_header(template, merkle_internal, nonce, curtime=None):
    version = int(template["version"])
    prev_internal = bytes.fromhex(template["previousblockhash"])[::-1]
    t = int(curtime if curtime is not None else template["curtime"])
    bits = int(template["bits"], 16)
    return (struct.pack("<i", version) + prev_internal + merkle_internal
            + struct.pack("<I", t) + struct.pack("<I", bits)
            + struct.pack("<I", nonce & 0xFFFFFFFF))


def assemble_block(template, address, extranonce=0, nonce=0, curtime=None):
    """Return (block_bytes, header_bytes, coinbase_txid_display)."""
    coinbase, cb_txid = build_coinbase(template, address, extranonce)
    txids = [cb_txid]
    tx_bytes = [coinbase]
    for t in template.get("transactions") or []:
        raw = bytes.fromhex(t["data"])
        tx_bytes.append(raw)
        txids.append(bytes.fromhex(t["txid"])[::-1])
    header = build_header(template, merkle_root(txids), nonce, curtime)
    block = header + _varint(len(tx_bytes)) + b"".join(tx_bytes)
    return block, header, cb_txid[::-1].hex()


# ---------- RandomX via ctypes ----------
def _load_librandomx():
    candidates = []
    env = os.environ.get("KAT_LIBRANDOMX")
    if env:
        candidates.append(env)
    candidates += ["librandomx.so.1", "librandomx.so",
                   "/usr/lib/aarch64-linux-gnu/librandomx.so.1",
                   "/usr/lib/aarch64-linux-gnu/librandomx.so",
                   "/usr/local/lib/librandomx.so"]
    for c in candidates:
        try:
            return ctypes.CDLL(c)
        except OSError:
            continue
    raise MinerError(
        "librandomx not found — run install-pi.sh (apt librandomx-dev) "
        "or set KAT_LIBRANDOMX=/path/to/librandomx.so")


class RandomX:
    """One light-mode VM. Not thread-safe: one instance per mining thread."""

    def __init__(self, seed_key=SEED_KEY):
        lib = _load_librandomx()
        self._lib = lib
        lib.randomx_get_flags.restype = ctypes.c_int
        lib.randomx_alloc_cache.restype = ctypes.c_void_p
        lib.randomx_alloc_cache.argtypes = [ctypes.c_int]
        lib.randomx_init_cache.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.randomx_create_vm.restype = ctypes.c_void_p
        lib.randomx_create_vm.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
        lib.randomx_calculate_hash.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
                                               ctypes.c_size_t, ctypes.c_char_p]
        lib.randomx_destroy_vm.argtypes = [ctypes.c_void_p]
        lib.randomx_release_cache.argtypes = [ctypes.c_void_p]
        flags = lib.randomx_get_flags()
        self._cache = lib.randomx_alloc_cache(flags) or lib.randomx_alloc_cache(0)
        if not self._cache:
            raise MinerError("randomx_alloc_cache failed")
        lib.randomx_init_cache(self._cache, seed_key, len(seed_key))
        self._vm = lib.randomx_create_vm(flags, self._cache, None) \
            or lib.randomx_create_vm(0, self._cache, None)
        if not self._vm:
            lib.randomx_release_cache(self._cache)
            raise MinerError("randomx_create_vm failed")

    def hash(self, data):
        out = ctypes.create_string_buffer(32)
        self._lib.randomx_calculate_hash(self._vm, data, len(data), out)
        return out.raw

    def close(self):
        if getattr(self, "_vm", None):
            self._lib.randomx_destroy_vm(self._vm)
            self._vm = None
        if getattr(self, "_cache", None):
            self._lib.randomx_release_cache(self._cache)
            self._cache = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


# ---------- miner engine ----------
class Miner:
    """rpc(method, params, timeout) -> result (raises on error).
    log(msg), stats(dict) callbacks — called from miner threads."""

    def __init__(self, rpc, address, threads=1, log=None, stats=None,
                 thermal_limit_c=DEFAULT_THERMAL_LIMIT_C, temp_reader=None,
                 rx_factory=None, sleep=None):
        self.rpc = rpc
        self.address = address
        self.threads_requested = int(threads)
        self.threads = effective_threads(threads)
        self.thermal_limit_c = float(thermal_limit_c)
        self.temp_reader = temp_reader or read_temp_c
        self.rx_factory = rx_factory or RandomX
        self._sleep = sleep  # callable(seconds)->True if stopping; tests inject
        self.log = log or (lambda m: None)
        self.stats_cb = stats or (lambda s: None)
        self.stop_event = threading.Event()
        self.hashes = 0
        self.blocks_found = 0
        self.started_at = None
        self._lock = threading.Lock()

    def stop(self):
        self.stop_event.set()

    def _check_synced(self):
        info = self.rpc("getblockchaininfo", [], 10)
        headers, blocks = info.get("headers", 0), info.get("blocks", 0)
        if not headers:
            raise MinerError(
                "Node not synced: headers=0. "
                "Mining a height-1 fork would be rejected by the network — "
                "fix node sync first. Miner stopped, no fake mining.")
        if info.get("initialblockdownload") and blocks < headers:
            raise MinerError(
                f"Node still in initial block download (blocks {blocks} / "
                f"headers {headers}). Wait for sync, then mine.")
        return info

    def run(self):
        decode_taproot(self.address)  # validate before anything
        self._check_synced()
        # Fail fast if librandomx missing (probe VM, closed immediately).
        self.rx_factory().close()
        self.started_at = time.time()
        self.log(f"Mining to {self.address} with {self.threads} thread(s), "
                 "RandomX light mode, genesis seed.")
        extranonce = 0
        while not self.stop_event.is_set():
            if not self._wait_thermal():
                return
            template = self._fetch_template()
            if template is None:
                return
            validate_template_key(template)
            height = template.get("height")
            if height and height >= 4096 and not getattr(self, "_seed_noted", False):
                self._seed_noted = True
                self.log("Genesis RandomX seed proven past h4096 "
                         "(Pi-mined blocks accepted).")
            self.log(f"Template height {height} bits {template.get('bits')} "
                     f"txs {len(template.get('transactions') or [])} "
                     f"coinbase {int(template.get('coinbasevalue', 0)) / 1e8:.8f} KAT")
            found = self._grind(template, extranonce)
            extranonce += 1
            if found is None:
                continue  # stale/stop/extranonce bump -> fresh template
            block_hex, header = found
            self.log(f"⛏ Solution found, submitting block "
                     f"{sha256d(header)[::-1].hex()} …")
            try:
                result = self.rpc("submitblock", [block_hex], 60)
            except Exception as e:
                self.log(f"submitblock RPC error: {e}")
                continue
            if result is None:
                self.blocks_found += 1
                self.log(f"✅ Block accepted by katd (height {height}). "
                         "Coinbase matures after 100 blocks.")
            else:
                self.log(f"❌ Block rejected by katd: {result}")

    def _wait_seconds(self, seconds):
        if self._sleep is not None:
            return bool(self._sleep(seconds))
        return self.stop_event.wait(seconds)

    def _fetch_template(self):
        """GBT fetch with bounded exponential reconnect backoff.
        Returns template, or None if stopping; raises after 13 attempts."""
        for attempt in range(13):
            try:
                return self.rpc("getblocktemplate", [{"rules": ["segwit"]}], 30)
            except Exception as e:
                if attempt >= 12:
                    raise MinerError(f"getblocktemplate failed: {e}")
                delay = backoff_delay(attempt)
                self.log(f"Template fetch failed ({e}); retrying in {delay}s")
                if self._wait_seconds(delay):
                    return None

    def _wait_thermal(self):
        """Block while SoC temp >= limit (checked every 5s).
        Returns False if stopping. No sensor = no block (labeled in stats)."""
        while not self.stop_event.is_set():
            temp = self.temp_reader()
            if temp is None or temp < self.thermal_limit_c:
                return True
            self.log(f"Thermal limit: {temp:.1f}C >= {self.thermal_limit_c:.0f}C; "
                     "pausing mining until cool")
            if self._wait_seconds(5):
                return False
        return False

    def _grind(self, template, extranonce):
        """Grind one template up to ~30s. Return (block_hex, header) or None."""
        validate_template_key(template)
        temp = self.temp_reader()
        if temp is not None and temp >= self.thermal_limit_c:
            self.log(f"Thermal limit: {temp:.1f}C >= {self.thermal_limit_c:.0f}C; "
                     "not starting work on this template")
            return None
        target = target_from_bits(int(template["bits"], 16))
        block, header0, _ = assemble_block(template, self.address, extranonce)
        # header is first 80 bytes; nonce at offset 76
        found = {}
        done = threading.Event()
        deadline = time.time() + 30
        base_hashes = self.hashes
        base_time = time.time()

        def worker(tid):
            rx = None
            try:
                rx = self.rx_factory()
                nonce = tid
                local = 0
                while not done.is_set() and not self.stop_event.is_set():
                    header = header0[:76] + struct.pack("<I", nonce & 0xFFFFFFFF)
                    h = rx.hash(header)
                    local += 1
                    if int.from_bytes(h, "little") <= target:
                        with self._lock:
                            self.hashes += local
                        found["nonce"] = nonce
                        found["header"] = header
                        done.set()
                        return
                    nonce += self.threads
                    if nonce > 0xFFFFFFFF:
                        break
                    if local % 64 == 0:
                        with self._lock:
                            self.hashes += 64
                        local = 0
                        if time.time() > deadline:
                            break
                with self._lock:
                    self.hashes += local
            except Exception as e:
                found["error"] = str(e)
                done.set()
            finally:
                if rx:
                    rx.close()

        # GBT longpoll watcher: wakes on new tip (hash-based, so
        # same-height reorgs count) or material mempool fee change
        # server-side; stale work stops instead of grinding to deadline.
        lp_id = template.get("longpollid")
        if lp_id:
            def longpoll_watch():
                # Re-arm after immaterial wakes so a later tip change is
                # still caught inside this grind (stale-work guard).
                cur = lp_id
                while cur and not done.is_set() and not self.stop_event.is_set():
                    try:
                        fresh = self.rpc("getblocktemplate",
                            [{"rules": ["segwit"], "longpollid": cur}], 120)
                    except Exception:
                        return
                    try:
                        validate_template_key(fresh)
                    except MinerError:
                        done.set()
                        return
                    if (fresh.get("previousblockhash") != template.get("previousblockhash")
                            or fresh.get("coinbasevalue") != template.get("coinbasevalue")):
                        done.set()
                        return
                    nxt = fresh.get("longpollid")
                    if not nxt or nxt == cur:
                        return
                    cur = nxt
            threading.Thread(target=longpoll_watch, daemon=True).start()
        threads = [threading.Thread(target=worker, args=(i,), daemon=True)
                   for i in range(self.threads)]
        for t in threads:
            t.start()
        while any(t.is_alive() for t in threads):
            if self.stop_event.is_set():
                done.set()
            temp = self.temp_reader()
            if temp is not None and temp >= self.thermal_limit_c:
                self.log(f"Thermal limit hit mid-grind: {temp:.1f}C; "
                         "abandoning stale work until cool")
                done.set()
            elapsed = max(0.001, time.time() - (self.started_at or time.time()))
            window = max(0.001, time.time() - base_time)
            self.stats_cb({
                "hashes": self.hashes,
                "hashrate": (self.hashes - base_hashes) / window,
                "avg_hashrate": self.hashes / elapsed,
                "elapsed": elapsed,
                "blocks_found": self.blocks_found,
                "height": template.get("height"),
                "bits": template.get("bits"),
                "temp_c": self.temp_reader(),
                "threads": self.threads,
            })
            time.sleep(0.5)
        for t in threads:
            t.join(timeout=2)
        elapsed = max(0.001, time.time() - (self.started_at or time.time()))
        window = max(0.001, time.time() - base_time)
        self.stats_cb({
            "hashes": self.hashes,
            "hashrate": (self.hashes - base_hashes) / window,
            "avg_hashrate": self.hashes / elapsed,
            "elapsed": elapsed,
            "blocks_found": self.blocks_found,
            "height": template.get("height"),
            "bits": template.get("bits"),
            "temp_c": self.temp_reader(),
            "threads": self.threads,
        })
        if "error" in found:
            raise MinerError(found["error"])
        if "nonce" not in found:
            return None
        block, header, _ = assemble_block(template, self.address, extranonce,
                                          nonce=found["nonce"])
        return block.hex(), header
