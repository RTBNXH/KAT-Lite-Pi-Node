#!/usr/bin/env python3
"""KAT Phase 2.5 — Node Update & Release Management (opt-in only).

Notify. Verify. Ask permission. Stage. Install. Validate. Roll back.
No silent installs: `accept-install` requires explicit --yes consent.
No hardcoded GitHub repo: config official_repo_url starts empty; the
manual path appears only once the operator/developer configures it.
Stdlib only. Signatures: Ed25519 (pure-Python RFC 8032 verify/sign)
and/or HMAC-SHA256 operator key, plus SHA-256 package integrity.
"""
import argparse, base64, hashlib, hmac, json, os, platform, re, shutil
import subprocess, sys, tarfile, time, urllib.request, urllib.error
from pathlib import Path

SCHEMA = 1
CLASSIFICATIONS = {"security", "bugfix", "consensus", "optional", "feature"}

DEFAULT_CONFIG = {
    "enabled": True,                      # update checking on/off
    "official_repo_url": "",              # supplied later; never invented
    "manifest_url": "",                   # https://…/kat-release-manifest.json
    "channel": "stable",
    "surface": "pi-node",                 # manifest surface this client accepts (071)
    "check_interval_hours": 24,
    "network": "kat-testnet",
    "platform": "",                       # auto-detect when empty
    "current_version": "",                # override; else RPC / katd -version
    "katd_binary": "~/katd",
    "datadir": "~/.kat",
    "install_root": "~/kat-node-versions",  # versioned dirs + current symlink
    "staging_dir": "~/.kat/update-staging",
    "state_file": "~/.kat/update-state.json",
    "notification_file": "~/.kat/update-notification.json",
    "service_name": "katd",
    "service_stop_cmd": "",               # default: sudo systemctl stop <svc>
    "service_start_cmd": "",
    "rpc_port": 19332,
    "health_check": "rpc",                # rpc | process | none (tests)
    "health_timeout_s": 120,
    "require_signature": True,
    "trusted_ed25519_pubkey_hex": "",
    "hmac_key_file": "",                  # operator-shared key file (0600)
    "allow_downgrade": False,
    "min_free_disk_mb": 200,
    "download_retries": 3,
}

def expand(p): return Path(os.path.expanduser(str(p)))
def now(): return int(time.time())
def sha256_bytes(b): return hashlib.sha256(b).hexdigest()
def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

def atomic_write_json(path, data, mode=0o600):
    path = expand(path); path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
    os.chmod(tmp, mode); os.replace(tmp, path)

def load_json(path, default):
    try: return json.loads(expand(path).read_text())
    except Exception: return default

def parse_version(v):
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$", str(v).strip())
    if not m: raise ValueError(f"bad version: {v!r}")
    return tuple(int(x) for x in m.groups())

def detect_platform():
    m = platform.machine().lower()
    arch = {"aarch64": "aarch64", "arm64": "aarch64", "x86_64": "x86_64",
            "amd64": "x86_64", "armv7l": "armv7"}.get(m, m)
    return f"{platform.system().lower()}-{arch}"

# ---------- Ed25519 (RFC 8032, pure Python; verify + sign for tooling) ----------
_B, _Q = 256, 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
def _xrecover(y):
    xx = (y*y - 1) * pow(_D*y*y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x*x - xx) % _Q != 0: x = (x * _I) % _Q
    if x % 2 != 0: x = _Q - x
    return x
_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BPT = (_xrecover(_BY), _BY)
def _edwards(P, Qp):
    x1, y1 = P; x2, y2 = Qp
    den = pow(1 + _D*x1*x2*y1*y2, _Q - 2, _Q)
    den2 = pow(1 - _D*x1*x2*y1*y2, _Q - 2, _Q)
    return ((x1*y2 + x2*y1) * den % _Q, (y1*y2 + x1*x2) * den2 % _Q)
def _scalarmult(P, e):
    if e == 0: return (0, 1)
    Qp = _scalarmult(P, e // 2); Qp = _edwards(Qp, Qp)
    return _edwards(Qp, P) if e & 1 else Qp
def _encodeint(y): return y.to_bytes(32, "little")
def _encodepoint(P):
    bits = [(P[1] >> i) & 1 for i in range(255)] + [P[0] & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))
def _decodeint(s): return int.from_bytes(s, "little")
def _decodepoint(s):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7): x = _Q - x
    return (x, y)
def _Hint(m): return int.from_bytes(hashlib.sha512(m).digest(), "little")
def ed25519_publickey(seed32):
    h = hashlib.sha512(seed32).digest()
    a = 2**254 + sum(2**i * ((h[i//8] >> (i % 8)) & 1) for i in range(3, 254))
    return _encodepoint(_scalarmult(_BPT, a)), a, h
def ed25519_sign(seed32, msg):
    pk, a, h = ed25519_publickey(seed32)
    r = _Hint(h[32:64] + msg) % _L
    R = _encodepoint(_scalarmult(_BPT, r))
    S = (r + _Hint(R + pk + msg) * a) % _L
    return R + _encodeint(S)
def ed25519_verify(pub32, sig64, msg):
    try:
        if len(pub32) != 32 or len(sig64) != 64: return False
        R = _decodepoint(sig64[:32]); A = _decodepoint(pub32)
        S = _decodeint(sig64[32:])
        if S >= _L: return False
        h = _Hint(sig64[:32] + pub32 + msg)
        return _scalarmult(_BPT, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False

class UpdateError(Exception): pass

# ---------- ReleaseManifest ----------
MANIFEST_FIELDS = ["version", "channel", "network", "platforms", "release_date",
                   "package_url", "package_sha256", "signature", "min_version",
                   "classification", "migrations", "release_notes",
                   "operator_action_required"]
class ReleaseManifest:
    def __init__(self, data):
        if not isinstance(data, dict): raise UpdateError("manifest not an object")
        missing = [f for f in MANIFEST_FIELDS if f not in data]
        if missing: raise UpdateError(f"manifest missing fields: {missing}")
        parse_version(data["version"]); parse_version(data["min_version"])
        if data["classification"] not in CLASSIFICATIONS:
            raise UpdateError(f"bad classification {data['classification']!r}")
        if not re.fullmatch(r"[0-9a-f]{64}", str(data["package_sha256"])):
            raise UpdateError("package_sha256 must be 64 hex chars")
        if not isinstance(data["platforms"], list) or not data["platforms"]:
            raise UpdateError("platforms must be a non-empty list")
        # KAT-2026-071 schema 2: surface/commit/rollback/expiry. Legacy
        # schema-1/absent manifests still accepted (deployed flow), but any
        # schema-2 field present is validated; schema>2 is refused.
        schema = data.get("schema", 1)
        if schema not in (1, 2):
            raise UpdateError(f"unsupported manifest schema {schema!r}")
        if schema == 2:
            if data.get("surface") not in ("pi-node", "tv", "portable",
                    "extension", "desktop", "wallet"):
                raise UpdateError("schema2: unknown surface")
            if not re.fullmatch(r"[0-9a-f]{40}", str(data.get("commit", ""))):
                raise UpdateError("schema2: commit must be 40-hex")
            if data.get("channel") not in ("stable", "beta"):
                raise UpdateError("schema2: channel must be stable|beta")
            ia, ea = data.get("issued_at"), data.get("expires_at")
            if not (isinstance(ia, int) and isinstance(ea, int) and ea > ia):
                raise UpdateError("schema2: issued_at/expires_at ints, expires>issued")
            rb = data.get("rollback")
            if not isinstance(rb, dict):
                raise UpdateError("schema2: rollback object required")
            parse_version(rb.get("version", ""))
            if not isinstance(rb.get("notes"), str) or len(rb["notes"]) > 1000:
                raise UpdateError("schema2: rollback.notes plain text <=1000")
            if (rb.get("package_url") is None) != (rb.get("package_sha256") is None):
                raise UpdateError("schema2: rollback url/sha256 both or neither")
            if rb.get("package_url") is not None and not (
                    str(rb["package_url"]).startswith("https://")
                    and re.fullmatch(r"[0-9a-f]{64}", str(rb["package_sha256"]))):
                raise UpdateError("schema2: rollback package https + 64-hex")
            if len(str(data.get("release_notes", ""))) > 2000:
                raise UpdateError("schema2: release_notes <=2000 chars")
        self.data = data
    @property
    def version(self): return self.data["version"]
    def canonical(self):
        d = {k: v for k, v in self.data.items() if k != "signature"}
        return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
    def summary(self, current):
        d = self.data
        return {"current_version": current, "available_version": d["version"],
                "release_date": d["release_date"], "channel": d["channel"],
                "classification": d["classification"],
                "consensus_critical": d["classification"] == "consensus",
                "migrations": d["migrations"], "release_notes": d["release_notes"],
                "operator_action_required": d["operator_action_required"],
                "platforms": d["platforms"], "network": d["network"],
                "schema": d.get("schema", 1), "surface": d.get("surface"),
                "commit": d.get("commit"),
                "rollback_version": (d.get("rollback") or {}).get("version"),
                "auto_install": False, "requires_explicit_approval": True}

# ---------- SignatureVerifier ----------
class SignatureVerifier:
    def __init__(self, cfg): self.cfg = cfg
    def verify_manifest(self, manifest):
        sig = str(manifest.data.get("signature", ""))
        pub = self.cfg.get("trusted_ed25519_pubkey_hex", "")
        key_file = self.cfg.get("hmac_key_file", "")
        if pub:
            try: ok = ed25519_verify(bytes.fromhex(pub), bytes.fromhex(sig),
                                      manifest.canonical())
            except Exception: ok = False
            if not ok: raise UpdateError("Ed25519 signature INVALID — rejected")
            return "ed25519"
        if key_file:
            key = expand(key_file).read_bytes().strip()
            expect = hmac.new(key, manifest.canonical(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, sig):
                raise UpdateError("HMAC signature INVALID — rejected")
            return "hmac-sha256"
        if self.cfg.get("require_signature", True):
            raise UpdateError("no trusted signing key configured and "
                              "require_signature=true — refusing unsigned release")
        return "none (require_signature disabled by operator)"
    @staticmethod
    def verify_package(path, manifest):
        actual = sha256_file(path)
        if not hmac.compare_digest(actual, manifest.data["package_sha256"]):
            raise UpdateError(f"package SHA-256 mismatch (got {actual}) — rejected")
        return actual

# ---------- version detection ----------
def detect_current_version(cfg):
    if cfg.get("current_version"): return cfg["current_version"]
    # RPC getnetworkinfo via cookie
    try:
        cookie = expand(cfg["datadir"]) / "testnet3" / ".cookie"
        user, pw = cookie.read_text().strip().split(":", 1)
        req = urllib.request.Request(
            f"http://127.0.0.1:{cfg['rpc_port']}/",
            data=json.dumps({"jsonrpc": "1.0", "id": "kat-update",
                             "method": "getnetworkinfo", "params": []}).encode(),
            headers={"Content-Type": "application/json", "Authorization":
                     "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()})
        with urllib.request.urlopen(req, timeout=5) as r:
            info = json.load(r)["result"]
        sub = info.get("subversion", "")
        m = re.search(r"(\d+\.\d+\.\d+)", sub)
        if m: return m.group(1)
    except Exception:
        pass
    try:
        out = subprocess.run([str(expand(cfg["katd_binary"])), "-version"],
                             capture_output=True, text=True, timeout=10).stdout
        m = re.search(r"(\d+\.\d+\.\d+)", out)
        if m: return m.group(1)
    except Exception:
        pass
    raise UpdateError("cannot detect installed version (RPC + katd -version failed); "
                      "set current_version in config")

# ---------- ReleaseChecker / NotificationManager ----------
class ReleaseChecker:
    def __init__(self, cfg): self.cfg = cfg
    def fetch_manifest(self):
        url = self.cfg.get("manifest_url", "")
        if not url: raise UpdateError("manifest_url not configured (no official "
                                      "release endpoint set yet)")
        if not (url.startswith("https://") or url.startswith("file://")):
            raise UpdateError("manifest_url must be https:// (or file:// for local testing)")
        try:
            with urllib.request.urlopen(url, timeout=20) as r:
                raw = r.read(1 << 20)
        except Exception as e:
            raise UpdateError(f"release check failed (network/endpoint): {e}")
        try: return ReleaseManifest(json.loads(raw))
        except UpdateError: raise
        except Exception as e: raise UpdateError(f"malformed manifest: {e}")
    def check(self):
        """Returns (manifest, summary) or (None, reason). Never installs."""
        if not self.cfg.get("enabled", True):
            return None, "update checking disabled by operator"
        manifest = self.fetch_manifest()
        SignatureVerifier(self.cfg).verify_manifest(manifest)
        if manifest.data["channel"] != self.cfg.get("channel", "stable"):
            return None, f"channel {manifest.data['channel']} != {self.cfg['channel']}"
        # 071: surface + expiry gates (schema2 manifests; legacy has neither)
        msurf = manifest.data.get("surface")
        if msurf and msurf != self.cfg.get("surface", "pi-node"):
            return None, f"surface {msurf} != {self.cfg.get('surface', 'pi-node')}"
        if manifest.data.get("expires_at") and now() > manifest.data["expires_at"]:
            return None, "manifest expired — rejected (stale notice replay)"
        current = detect_current_version(self.cfg)
        if parse_version(manifest.version) <= parse_version(current):
            return None, f"up to date ({current} >= {manifest.version})"
        return manifest, manifest.summary(current)

class NotificationManager:
    def __init__(self, cfg):
        self.cfg = cfg
        self.state = load_json(cfg["state_file"], {"schema": SCHEMA})
    def save(self): atomic_write_json(self.cfg["state_file"], self.state)
    def should_notify(self, version):
        if self.state.get("skipped_version") == version: return False, "skipped by operator"
        if self.state.get("declined_version") == version: return False, "declined by operator"
        if self.state.get("remind_after", 0) > now(): return False, "remind-me-later active"
        return True, "notify"
    def notify(self, manifest, summary):
        ok, why = self.should_notify(manifest.version)
        note = {"available": ok, "reason": why, "checked_at": now(),
                "summary": summary,
                "manual_release_url": manual_release_url(self.cfg, manifest),
                "choices": ["install", "view-github-release", "remind-later", "skip-version"]}
        atomic_write_json(self.cfg["notification_file"], note)
        self.state["last_check"] = now(); self.state["pending_version"] = manifest.version
        self.save()
        return note
    def decline(self, version):
        self.state["declined_version"] = version; self.save()
    def skip(self, version):
        self.state["skipped_version"] = version; self.save()
    def remind_later(self, hours=24):
        self.state["remind_after"] = now() + int(hours * 3600); self.save()

def manual_release_url(cfg, manifest=None):
    repo = (cfg.get("official_repo_url") or "").rstrip("/")
    if not repo: return None
    if manifest: return f"{repo}/releases/tag/v{manifest.version.lstrip('v')}"
    return f"{repo}/releases"

# ---------- CompatibilityChecker / Downloader ----------
class CompatibilityChecker:
    def __init__(self, cfg): self.cfg = cfg
    def check(self, manifest, current, allow_migration=False):
        plat = self.cfg.get("platform") or detect_platform()
        if plat not in manifest.data["platforms"] and "any" not in manifest.data["platforms"]:
            raise UpdateError(f"unsupported platform {plat}; release supports "
                              f"{manifest.data['platforms']}")
        if manifest.data["network"] != self.cfg.get("network"):
            raise UpdateError(f"network mismatch: release {manifest.data['network']} "
                              f"!= node {self.cfg.get('network')}")
        if parse_version(current) < parse_version(manifest.data["min_version"]):
            raise UpdateError(f"current {current} below min_version "
                              f"{manifest.data['min_version']} — manual step-upgrade required")
        if (parse_version(manifest.version) < parse_version(current)
                and not self.cfg.get("allow_downgrade")):
            raise UpdateError("downgrade blocked (allow_downgrade=false)")
        mig = manifest.data.get("migrations") or []
        if mig and not allow_migration:
            raise UpdateError(f"release requires migrations {mig}; re-run with "
                              "--allow-migration after reviewing (DB migration "
                              "must be recoverable; snapshot first)")
        return plat

class UpdateDownloader:
    def __init__(self, cfg): self.cfg = cfg
    def download(self, manifest, dest_dir):
        url = manifest.data["package_url"]
        if not (url.startswith("https://") or url.startswith("file://")):
            raise UpdateError("package_url must be https:// (or file:// local)")
        dest_dir = expand(dest_dir); dest_dir.mkdir(parents=True, exist_ok=True)
        free_mb = shutil.disk_usage(dest_dir).free // (1 << 20)
        if free_mb < self.cfg.get("min_free_disk_mb", 200):
            raise UpdateError(f"insufficient disk: {free_mb}MB free")
        name = Path(urllib.request.urlparse(url).path).name or "kat-release.tar.gz"
        part, final = dest_dir / (name + ".part"), dest_dir / name
        last = None
        for attempt in range(self.cfg.get("download_retries", 3)):
            try:
                have = part.stat().st_size if part.exists() else 0
                req = urllib.request.Request(url)
                if have and url.startswith("https://"):
                    req.add_header("Range", f"bytes={have}-")
                with urllib.request.urlopen(req, timeout=60) as r:
                    mode = "ab" if have and r.status == 206 else "wb"
                    with open(part, mode) as f:
                        shutil.copyfileobj(r, f, 1 << 20)
                os.replace(part, final)
                SignatureVerifier.verify_package(final, manifest)
                return final
            except UpdateError:
                raise
            except Exception as e:      # interrupted / network outage: keep .part
                last = e; time.sleep(min(2 ** attempt, 8))
        raise UpdateError(f"download failed after retries (partial kept for resume): {last}")

# ---------- Installer / HealthMonitor / RollbackManager ----------
def run_cmd(cmd, timeout=120):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise UpdateError(f"command failed ({r.returncode}): {cmd}\n{r.stdout}{r.stderr}")
    return r.stdout

class HealthMonitor:
    def __init__(self, cfg): self.cfg = cfg
    def check(self):
        mode = self.cfg.get("health_check", "rpc")
        if mode == "none": return {"mode": "none", "ok": True}
        if mode == "process":
            r = subprocess.run(["pgrep", "-x", "katd"], capture_output=True)
            if r.returncode != 0: raise UpdateError("health: katd process not running")
            return {"mode": "process", "ok": True}
        deadline = time.time() + self.cfg.get("health_timeout_s", 120)
        last = None
        while time.time() < deadline:
            try:
                cookie = expand(self.cfg["datadir"]) / "testnet3" / ".cookie"
                user, pw = cookie.read_text().strip().split(":", 1)
                def rpc(method):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{self.cfg['rpc_port']}/",
                        data=json.dumps({"jsonrpc": "1.0", "id": "kat-update",
                                         "method": method, "params": []}).encode(),
                        headers={"Content-Type": "application/json", "Authorization":
                                 "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()})
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return json.load(r)["result"]
                chain = rpc("getblockchaininfo"); peers = rpc("getconnectioncount")
                return {"mode": "rpc", "ok": True, "blocks": chain.get("blocks"),
                        "headers": chain.get("headers"), "peers": peers,
                        "initialblockdownload": chain.get("initialblockdownload")}
            except Exception as e:
                last = e; time.sleep(3)
        raise UpdateError(f"health check failed (RPC/peers/sync): {last}")

class RollbackManager:
    def __init__(self, cfg): self.cfg = cfg
    def _svc(self, action):
        cmd = self.cfg.get(f"service_{action}_cmd") or \
            f"sudo systemctl {action} {self.cfg.get('service_name', 'katd')}"
        if cmd.strip() and cmd.strip() != "none": run_cmd(cmd)
    def rollback(self, state):
        prev = state.get("previous_version_dir")
        if not prev or not Path(prev).exists():
            raise UpdateError("no known-good previous version recorded for rollback")
        self._svc("stop")
        self._activate(Path(prev))
        self._svc("start")
        health = HealthMonitor(self.cfg).check()
        state["active_version_dir"] = prev; state["rolled_back_at"] = now()
        atomic_write_json(self.cfg["state_file"], state)
        return {"rolled_back_to": prev, "health": health}
    def _activate(self, version_dir):
        root = expand(self.cfg["install_root"]); root.mkdir(parents=True, exist_ok=True)
        link = root / "current"
        tmp = root / ".current.tmp"
        if tmp.exists() or tmp.is_symlink(): tmp.unlink()
        tmp.symlink_to(version_dir); os.replace(tmp, link)
        # point katd_binary at the activated version (atomic replace of symlink)
        binary = expand(self.cfg["katd_binary"])
        target = version_dir / "katd"
        if target.exists():
            btmp = binary.with_name(binary.name + ".tmp")
            if btmp.exists() or btmp.is_symlink(): btmp.unlink()
            btmp.symlink_to(target); os.replace(btmp, binary)

class UpdateInstaller:
    def __init__(self, cfg): self.cfg = cfg
    def stage(self, package, manifest):
        root = expand(self.cfg["install_root"])
        vdir = root / f"kat-{manifest.version}"
        if vdir.exists(): shutil.rmtree(vdir)
        tmp = root / f".staging-{manifest.version}"
        if tmp.exists(): shutil.rmtree(tmp)
        tmp.mkdir(parents=True)
        try:
            with tarfile.open(package) as tf:
                for member in tf.getmembers():
                    dest = (tmp / member.name).resolve()
                    if not str(dest).startswith(str(tmp.resolve())):
                        raise UpdateError(f"unsafe path in package: {member.name}")
                    if member.issym() or member.islnk():
                        raise UpdateError(f"links not allowed in package: {member.name}")
                tf.extractall(tmp)  # paths validated above
        except UpdateError: raise
        except Exception as e: raise UpdateError(f"package extract failed: {e}")
        # flatten single top-level dir if present
        entries = list(tmp.iterdir())
        src = entries[0] if len(entries) == 1 and entries[0].is_dir() else tmp
        if not (src / "katd").exists():
            raise UpdateError("staged package has no katd binary — refusing install")
        os.chmod(src / "katd", 0o755)
        if src != tmp:
            os.replace(src, vdir); shutil.rmtree(tmp)
        else:
            os.replace(tmp, vdir)
        return vdir
    def install(self, manifest, package, allow_migration=False):
        cfg = self.cfg
        current = detect_current_version(cfg)
        CompatibilityChecker(cfg).check(manifest, current, allow_migration)
        SignatureVerifier.verify_package(package, manifest)
        datadir = expand(cfg["datadir"]).resolve()
        if str(datadir).startswith(str(expand(cfg["install_root"]).resolve())):
            raise UpdateError("datadir inside install_root — refusing (would risk chain data)")
        state = load_json(cfg["state_file"], {"schema": SCHEMA})
        # preserve known-good: snapshot current binary into versions/ if unmanaged
        root = expand(cfg["install_root"]); root.mkdir(parents=True, exist_ok=True)
        prev_dir = state.get("active_version_dir")
        if not prev_dir or not Path(prev_dir).exists():
            prev_dir = str(root / f"kat-{current}-known-good")
            if not Path(prev_dir).exists():
                Path(prev_dir).mkdir(parents=True)
                binary = expand(cfg["katd_binary"])
                real = binary.resolve() if binary.exists() else None
                if real and real.exists():
                    shutil.copy2(real, Path(prev_dir) / "katd")
                    cli = binary.with_name("kat-cli")
                    if cli.exists(): shutil.copy2(cli.resolve(), Path(prev_dir) / "kat-cli")
        vdir = self.stage(package, manifest)
        rb = RollbackManager(cfg)
        try:
            rb._svc("stop")                      # graceful stop
            rb._activate(vdir)                   # safe switch; datadir untouched
            rb._svc("start")
            health = HealthMonitor(cfg).check()  # RPC/peers/sync validation
        except Exception as e:
            state["previous_version_dir"] = prev_dir
            try:
                result = rb.rollback(state)
            except Exception as re_:
                raise UpdateError(f"install failed ({e}) AND rollback failed ({re_}) "
                                  "— manual recovery required, datadir preserved")
            raise UpdateError(f"install failed, rolled back to known-good: {e}; {result}")
        state.update({"previous_version_dir": prev_dir,
                      "active_version_dir": str(vdir),
                      "installed_version": manifest.version,
                      "installed_at": now(), "health": health})
        state.pop("pending_version", None)
        atomic_write_json(cfg["state_file"], state)
        return {"installed": manifest.version, "version_dir": str(vdir),
                "previous_kept": prev_dir, "health": health,
                "consensus_critical": manifest.data["classification"] == "consensus"}

# ---------- CLI ----------
def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    if path and expand(path).exists(): cfg.update(load_json(path, {}))
    return cfg

def main(argv=None):
    ap = argparse.ArgumentParser(prog="kat_update", description=__doc__)
    ap.add_argument("--config", default="config.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check"); sub.add_parser("notify"); sub.add_parser("status")
    p = sub.add_parser("accept-install")
    p.add_argument("--yes", action="store_true", help="explicit operator consent")
    p.add_argument("--allow-migration", action="store_true")
    p.add_argument("--package", help="local package file (manual download path)")
    p.add_argument("--manifest", help="local manifest JSON (manual download path)")
    for name in ("decline", "skip-version"):
        q = sub.add_parser(name); q.add_argument("--version", required=True)
    q = sub.add_parser("remind-later"); q.add_argument("--hours", type=float, default=24)
    sub.add_parser("disable-check"); sub.add_parser("enable-check")
    sub.add_parser("manual-link"); sub.add_parser("rollback")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    nm = NotificationManager(cfg)
    try:
        if args.cmd in ("check", "notify"):
            manifest, result = ReleaseChecker(cfg).check()
            if manifest is None:
                print(json.dumps({"update_available": False, "reason": result}, indent=2))
                return 0
            note = nm.notify(manifest, result)
            print(json.dumps({"update_available": True, **note}, indent=2))
            if note["available"] and note["summary"]["consensus_critical"]:
                print("WARNING: consensus-critical update — review activation "
                      "requirements before installing.", file=sys.stderr)
            return 0
        if args.cmd == "status":
            print(json.dumps({
                "enabled": cfg.get("enabled", True),
                "current_version": _safe_version(cfg),
                "platform": cfg.get("platform") or detect_platform(),
                "network": cfg.get("network"), "channel": cfg.get("channel"),
                "check_interval_hours": cfg.get("check_interval_hours"),
                "official_repo_url": cfg.get("official_repo_url") or None,
                "manual_release_url": manual_release_url(cfg),
                "state": nm.state,
                "notification": load_json(cfg["notification_file"], None)}, indent=2))
            return 0
        if args.cmd == "accept-install":
            if args.manifest:
                manifest = ReleaseManifest(load_json(args.manifest, {}))
                SignatureVerifier(cfg).verify_manifest(manifest)
                current = detect_current_version(cfg)
                summary = manifest.summary(current)
            else:
                manifest, summary = ReleaseChecker(cfg).check()
                if manifest is None:
                    print(json.dumps({"installed": False, "reason": summary}, indent=2)); return 0
            print(json.dumps({"review": summary}, indent=2))
            if not args.yes:
                print("REFUSING: opt-in only. Re-run with --yes to explicitly "
                      "authorize installation. Node keeps running normally.")
                return 2
            package = (Path(args.package) if args.package else
                       UpdateDownloader(cfg).download(manifest, cfg["staging_dir"]))
            result = UpdateInstaller(cfg).install(manifest, package, args.allow_migration)
            print(json.dumps({"installed": True, **result}, indent=2)); return 0
        if args.cmd == "decline":
            nm.decline(args.version); print(f"declined {args.version}; node runs normally, "
                                           "no repeat nag for this version"); return 0
        if args.cmd == "skip-version":
            nm.skip(args.version); print(f"skipped {args.version}; newer releases still checked")
            return 0
        if args.cmd == "remind-later":
            nm.remind_later(args.hours); print(f"remind in {args.hours}h; nothing installed")
            return 0
        if args.cmd in ("disable-check", "enable-check"):
            data = load_json(args.config, {}); data["enabled"] = args.cmd == "enable-check"
            atomic_write_json(args.config, data)
            print(f"update checking {'enabled' if data['enabled'] else 'disabled'}"); return 0
        if args.cmd == "manual-link":
            url = manual_release_url(cfg)
            print(url or "official_repo_url not configured yet — no manual link "
                         "(repo URL to be supplied; not invented)")
            return 0
        if args.cmd == "rollback":
            print(json.dumps(RollbackManager(cfg).rollback(nm.state), indent=2)); return 0
    except UpdateError as e:
        print(f"ERROR: {e}", file=sys.stderr); return 1
    return 0

def _safe_version(cfg):
    try: return detect_current_version(cfg)
    except Exception as e: return f"unknown ({e})"

if __name__ == "__main__":
    sys.exit(main())
