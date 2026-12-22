#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hello-mesh :: main.py
=====================

The entry point, the user interface, the dealer, and one of the four paranoid
nodes in a full-mesh surveillance network whose sole purpose is to show you a
thirteen-byte greeting.

What this file deliberately does NOT contain: the greeting. Not as a literal,
not in a comment. At every certification ceremony it is re-derived by a
unanimous jury of independent witnesses, split into XOR secret shares (one per
node), dealt out, and then FORGOTTEN. From then on, this process can only show
you the greeting by collecting a fresh, verified share from every node, every
frame. Any node that withholds its share vetoes the greeting, and nothing in
this process can override it. That is the point.

    Run:    python3 main.py
    Stop:   Ctrl-C (orderly)  ·  Ctrl-C again (immediate)
    Break:  python3 chaos.py --help
    Prove:  python3 gauntlet.py
"""
from __future__ import annotations

import sys

if sys.version_info < (3, 8):
    sys.stderr.write("hello-mesh needs Python 3.8+. I am not about to trust an older interpreter.\n")
    raise SystemExit(2)

import argparse
import base64
import codecs
import collections
import hashlib
import hmac
import json
import os
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD_DIR = os.path.join(HERE, "build")
RUN_DIR = os.path.join(HERE, "run")
STATE_FILE = os.path.join(RUN_DIR, "state.json")

G_LEN = 13
# SHA-256 of the greeting, pinned. Every witness and every node must agree with it.
PINNED_DIGEST = "dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f"

# ---------------------------------------------------------------------------
# Timing. All nodes receive the same values from the dealer at every ceremony.
# ---------------------------------------------------------------------------
BEAT_MS = 200          # every node heartbeats to every other node this often
LATE_MS = 700          # a peer silent this long is LATE (veto)
DEAD_MS = 1500         # a peer silent this long is DEAD (veto)
TTL_MS = 800           # a released share older than this is stale, unusable
CERT_BEATS = 5         # consecutive clean audits required before (re)granting consent
ORPHAN_MS = 15000      # a node whose UI is silent this long exits on its own
ALARM_MS = 3000        # after a forged/replayed packet, veto for at least this long
STALL_S = 0.6          # a gap this long in my OWN loop means *I* was frozen

RECOVER_COOLDOWN_S = 5.0   # after a hard fault, wait (and show the veto) this long
DEAD_RECOVER_S = 6.0       # a peer silent this long (process alive) is a hard fault
CEREMONY_CERT_TIMEOUT_S = 15.0
BUDGET_REFILL_S = 120.0    # this much continuous health restores one recovery attempt

STATUSES = ("OK", "WAIT", "LATE", "DEAD", "TAMPER")

# Merged system only: a live protocol tap, TAP(proto, direction, link, frame). None = off.
TAP = None


# ===========================================================================
#  Toolchains: detection, installation advice, cached hardened builds
# ===========================================================================
def find_cc():
    for c in ("cc", "gcc", "clang"):
        p = shutil.which(c)
        if p:
            return p
    return None


def tool_version(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except Exception:  # noqa: BLE001
        return "unknown"


def detect_package_manager():
    for pm in ("apt-get", "dnf", "yum", "pacman", "zypper", "apk", "brew"):
        if shutil.which(pm):
            return pm
    return None


def install_commands(missing):
    """Exact commands to install what's missing, for this machine's package manager."""
    pm = detect_package_manager()
    sudo = "" if (hasattr(os, "geteuid") and os.geteuid() == 0) or pm == "brew" else "sudo "
    pkgs = {
        "apt-get": {"cc": "build-essential", "rustc": "rustc", "go": "golang-go"},
        "dnf": {"cc": "gcc", "rustc": "rust", "go": "golang"},
        "yum": {"cc": "gcc", "rustc": "rust", "go": "golang"},
        "pacman": {"cc": "gcc", "rustc": "rust", "go": "go"},
        "zypper": {"cc": "gcc", "rustc": "rust", "go": "go"},
        "apk": {"cc": "build-base", "rustc": "rust", "go": "go"},
        "brew": {"cc": "gcc", "rustc": "rust", "go": "go"},
    }
    if pm is None:
        cmds = []
        if "rustc" in missing:
            cmds.append("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y")
        if "cc" in missing:
            cmds.append("# install a C compiler (gcc or clang) with your system's package manager")
        if "go" in missing:
            cmds.append("# install Go from https://go.dev/dl/ (optional; the mesh runs without it)")
        return pm, cmds
    names = " ".join(pkgs[pm][m] for m in missing)
    if pm == "apt-get":
        return pm, [f"{sudo}apt-get update && {sudo}apt-get install -y {names}"]
    if pm == "pacman":
        return pm, [f"{sudo}pacman -S --needed --noconfirm {names}"]
    if pm == "apk":
        return pm, [f"{sudo}apk add {names}"]
    if pm == "brew":
        return pm, [f"brew install {names}"]
    return pm, [f"{sudo}{pm} install -y {names}"]


def check_toolchains():
    found = {"python": sys.executable, "cc": find_cc(), "rustc": shutil.which("rustc"), "go": shutil.which("go")}
    required_missing = [k for k in ("cc", "rustc") if not found[k]]
    optional_missing = [k for k in ("go",) if not found[k]]
    return found, required_missing, optional_missing


def print_toolchain_report(found, req_missing, opt_missing):
    print("hello-mesh toolchain audit")
    print(f"  python : {sys.version.split()[0]} ({sys.executable})  [required, present]")
    for k, label, req in (("cc", "C compiler", True), ("rustc", "Rust", True), ("go", "Go", False)):
        tag = "required" if req else "optional, adds a 4th language"
        if found[k]:
            ver = tool_version([found[k], "version"] if k == "go" else [found[k], "--version"])
            print(f"  {k:<6} : {ver}  [{tag}, present]")
        else:
            print(f"  {k:<6} : MISSING  [{tag}]")
    if platform.system() != "Linux":
        print(f"\n  NOTE: you are on {platform.system()}. hello-mesh targets Linux; kernel-level")
        print("  parent-death signals are Linux-only (the other three death layers still work),")
        print("  and the Go node is built only on Linux.")
    if req_missing or opt_missing:
        pm, cmds = install_commands(req_missing + opt_missing)
        print(f"\nTo install what's missing{f' (via {pm})' if pm else ''}, run:")
        for c in cmds:
            print(f"  {c}")
        print("\nOr let me do it:  python3 main.py --install-deps")


def install_deps(assume_yes):
    found, req_missing, opt_missing = check_toolchains()
    missing = req_missing + opt_missing
    if not missing:
        print("All toolchains present. Nothing to install. (I checked twice.)")
        return 0
    pm, cmds = install_commands(missing)
    print("I will run:")
    for c in cmds:
        print(f"  {c}")
    if not assume_yes:
        try:
            ans = input("Proceed? [y/N] ").strip().lower()
        except EOFError:
            ans = ""
        if ans not in ("y", "yes"):
            print("Not installing anything. Wise, honestly.")
            return 1
    for c in cmds:
        if c.startswith("#"):
            print(c)
            continue
        print(f"$ {c}")
        rc = subprocess.call(c, shell=True)
        if rc != 0:
            print(f"Command failed with exit code {rc}. Stopping here.")
            return rc
    found, req_missing, _ = check_toolchains()
    if req_missing:
        print(f"Still missing: {', '.join(req_missing)}. You may need a new shell (rustup edits PATH).")
        return 1
    print("Toolchains installed. Now run: python3 main.py")
    return 0


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_hex(b):
    return hashlib.sha256(bytes(b)).hexdigest()


# Node specifications. "py" is this process; the rest are separate processes.
NODE_SPECS = [
    {"name": "rs", "lang": "Rust", "src": "nodes/guardian.rs", "bin": "guardian", "tool": "rustc", "optional": False},
    {"name": "c", "lang": "C", "src": "nodes/sentry.c", "bin": "sentry", "tool": "cc", "optional": False},
    {"name": "go", "lang": "Go", "src": "nodes/warden.go", "bin": "warden", "tool": "go", "optional": True},
]


def build_commands(spec, tools, out):
    src = os.path.join(HERE, spec["src"])
    if spec["tool"] == "rustc":
        return [[tools["rustc"], "--edition", "2021", "-O", "-C", "overflow-checks=on", "-o", out, src]]
    if spec["tool"] == "cc":
        base = [tools["cc"], "-O2", "-std=c11", "-Wall", "-Wextra"]
        hardened = base + ["-D_FORTIFY_SOURCE=2", "-fstack-protector-strong", "-fPIE", "-pie",
                           "-Wl,-z,relro,-z,now", "-o", out, src]
        return [hardened, base + ["-o", out, src]]  # fall back if this toolchain rejects a flag
    if spec["tool"] == "go":
        return [[tools["go"], "build", "-trimpath", "-o", out, src]]
    raise ValueError(spec)


class BuildError(Exception):
    pass


def ensure_built(spec, tools, force, say, runner=None):
    """Compile a node if its source, compiler, or binary changed. Then verify the binary hash."""
    os.makedirs(BUILD_DIR, exist_ok=True)
    out = os.path.join(BUILD_DIR, spec["bin"])
    manifest_path = os.path.join(BUILD_DIR, "manifest.json")
    try:
        with open(manifest_path) as f:
            manifest = json.load(f)
    except (OSError, ValueError):
        manifest = {}
    src_sha = sha256_file(os.path.join(HERE, spec["src"]))
    tool = tools[spec["tool"]]
    tool_ver = tool_version([tool, "version"] if spec["tool"] == "go" else [tool, "--version"])
    entry = manifest.get(spec["name"], {})
    fresh = (not force and os.path.exists(out) and entry.get("src_sha") == src_sha
             and entry.get("tool") == tool_ver and entry.get("bin_sha") == sha256_file(out))
    if fresh:
        say("py", f"{spec['lang']} node: cached binary matches its manifest (source, compiler, and binary hashes). Reusing it.")
        return out
    if os.path.exists(out) and entry.get("bin_sha") and entry.get("bin_sha") != sha256_file(out):
        say("py", f"{spec['lang']} binary on disk does NOT match the hash I recorded when I built it. "
                  "Someone touched it. Rebuilding from source. I am not happy about this.")
    say("py", f"Compiling the {spec['lang']} node with every safety flag I could find...")
    env = dict(os.environ)
    if spec["tool"] == "go":
        env.setdefault("GOCACHE", os.path.join(BUILD_DIR, ".gocache"))
        env.setdefault("GOFLAGS", "")
        env["CGO_ENABLED"] = "0"
    last_err = ""
    for cmd in build_commands(spec, tools, out):
        r = (runner or subprocess.run)(cmd, capture_output=True, text=True, env=env, cwd=HERE)
        if r.returncode == 0 and os.path.exists(out):
            manifest[spec["name"]] = {"src_sha": src_sha, "tool": tool_ver, "bin_sha": sha256_file(out)}
            tmp = manifest_path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(manifest, f, indent=2)
            os.replace(tmp, manifest_path)
            say("py", f"{spec['lang']} node compiled. binary sha256={manifest[spec['name']]['bin_sha'][:16]}…")
            return out
        last_err = (r.stderr or r.stdout).strip()
    raise BuildError(f"{spec['lang']} node failed to compile:\n{last_err[-2000:]}")


def verify_binary(spec):
    out = os.path.join(BUILD_DIR, spec["bin"])
    try:
        with open(os.path.join(BUILD_DIR, "manifest.json")) as f:
            want = json.load(f)[spec["name"]]["bin_sha"]
    except (OSError, ValueError, KeyError):
        return False
    return os.path.exists(out) and sha256_file(out) == want


# ===========================================================================
#  The jury: derive the greeting independently, demand unanimity
# ===========================================================================
def summon_witnesses():
    w = []
    w.append(("codepoints", bytes([72, 101, 108, 108, 111, 44, 32, 87, 111, 114, 108, 100, 33])))
    w.append(("base64", base64.b64decode("SGVsbG8sIFdvcmxkIQ==")))
    w.append(("hex", bytes.fromhex("48656c6c6f2c20576f726c6421")))
    w.append(("rot13", codecs.encode("Uryyb, Jbeyq!", "rot_13").encode("ascii")))
    w.append(("reversed", "!dlroW ,olleH"[::-1].encode("ascii")))
    w.append(("xor-mask", bytes(c ^ 0x5A for c in bytes.fromhex("123f363635767a0d3528363e7b"))))
    w.append(("fragments", b"".join([b"Hel", b"lo,", b" Wo", b"rld", b"!"])))
    return w


def derive_greeting_by_jury(say):
    witnesses = summon_witnesses()
    digests = collections.Counter(hashlib.sha256(v).hexdigest() for _, v in witnesses)
    winner, votes = digests.most_common(1)[0]
    for name, v in witnesses:
        ok = hashlib.sha256(v).hexdigest() == PINNED_DIGEST
        say("py", f"  witness {name:<10} testifies: sha256={hashlib.sha256(v).hexdigest()[:16]}… "
                  f"{'[agrees]' if ok else '[DEVIANT]'}")
    if votes != len(witnesses):
        raise RuntimeError(f"jury not unanimous ({votes}/{len(witnesses)}); refusing to deal a contested greeting")
    if winner != PINNED_DIGEST:
        raise RuntimeError("unanimous jury disagrees with the pinned digest; reality is compromised")
    say("py", f"Jury verdict: {votes}/{len(witnesses)} unanimous, matches pinned digest. The greeting is real. Provisionally.")
    # The witnesses' testimony lives in immutable bytes objects that Python will not let me scrub.
    # That is exactly why this process refuses to be the one that holds the greeting.
    return bytearray(witnesses[0][1])


def run_kats():
    """Verify hashlib/hmac against the same published vectors every other node checks itself against."""
    vectors = [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    ]
    for msg, want in vectors:
        if hashlib.sha256(msg).hexdigest() != want:
            raise RuntimeError(f"hashlib failed a SHA-256 known-answer test ({msg[:8]!r}…). I KNEW it.")
    macs = [
        (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
         "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    ]
    for key, msg, want in macs:
        if hmac.new(key, msg, hashlib.sha256).hexdigest() != want:
            raise RuntimeError("hmac failed an RFC 4231 known-answer test. I KNEW it.")
    return len(vectors) + len(macs)


def zeroize(buf):
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def xor_into(dst, src):
    for i in range(len(dst)):
        dst[i] ^= src[i]


# ===========================================================================
#  Mesh state (this process as a node)
# ===========================================================================
class PeerView:
    def __init__(self, name, lang, commit):
        self.name = name
        self.lang = lang
        self.commit = commit
        self.port = 0
        self.pid = None
        self.heard = False
        self.last_seen = 0.0
        self.last_seq = 0
        self.beats = 0
        self.tampered = ""
        self.consent = False
        self.share = None
        self.share_at = 0.0
        self.reason = "not yet heard"
        self.verdicts = {}
        self.last_status = None
        self.exited = None


class Mesh:
    def __init__(self, say_fn):
        self.lock = threading.RLock()
        self.say_fn = say_fn
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.me = "py"
        self.active = False
        self.epoch = 0
        self.key = b""
        self.pexp_hex = ""
        self.order = []
        self.peers = {}
        self.my_commit = b""
        self.my_share = bytearray(G_LEN)
        self.seq = 0
        self.clean = 0
        self.consent = False
        self.reason = "awaiting ceremony"
        self.recon_fail = False
        self.alarm_until = 0.0
        self.alarm_why = ""
        self.liar = False
        self.reconstructions = 0
        self.flag_tamper = False
        self.flag_lie = False
        self.my_status_cache = {}
        self.stop = threading.Event()
        self.xm = None  # merged system only: the XM1 cross-mesh link (see merge/xmesh.py)

    def say(self, text):
        self.say_fn("py", text)

    def reset(self, epoch, key, pexp_hex, specs, commits, my_share):
        with self.lock:
            self.active = False
            self.epoch = epoch
            self.key = key
            self.pexp_hex = pexp_hex
            self.order = ["py"] + [s["name"] for s in specs]
            self.peers = {s["name"]: PeerView(s["name"], s["lang"], commits[s["name"]]) for s in specs}
            self.my_commit = commits["py"]
            zeroize(self.my_share)
            self.my_share = bytearray(my_share)
            self.seq = 0
            self.clean = 0
            self.consent = False
            self.reason = "certifying"
            self.recon_fail = False
            self.alarm_until = 0.0
            self.alarm_why = ""
            self.liar = False

    # --- monitoring ---------------------------------------------------------
    def status(self, p, now):
        if p.exited:
            return "EXITED"
        if p.tampered:
            return "TAMPER"
        if not p.heard:
            return "WAIT"
        age = now - p.last_seen
        if age > DEAD_MS / 1000:
            return "DEAD"
        if age > LATE_MS / 1000:
            return "LATE"
        return "OK"

    def raise_alarm(self, now, why):
        self.say(f"ALARM: {why}. Withholding my share and re-certifying everyone from scratch.")
        self.alarm_why = why
        self.alarm_until = now + ALARM_MS / 1000

    def mark_tampered(self, p, why):
        if p.tampered:
            return
        p.tampered = why
        p.share = None
        self.say(f"{p.name} is TAMPERED ({why}). I will never trust {p.name} again this epoch.")

    def handle_packet(self, raw, addr, now):
        if TAP is not None:
            TAP("XM1" if raw[:4] == b"XM1|" else "HB1", "in", addr, raw)
        if self.xm is not None and raw[:4] == b"XM1|":
            with self.lock:
                self.xm.handle(raw, addr, now, self)
            return
        with self.lock:
            if not self.key:
                return
            if addr[0] != "127.0.0.1":
                self.raise_alarm(now, "packet from non-loopback address")
                return
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                self.raise_alarm(now, "non-UTF-8 packet")
                return
            body, sep, mac_hex = text.rpartition("|")
            if not sep:
                self.raise_alarm(now, "malformed packet")
                return
            parts = body.split("|")
            claimed = parts[2][:15] if len(parts) > 2 else "?"
            want = hmac.new(self.key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, mac_hex):
                self.raise_alarm(now, f"FORGED packet claiming to be '{claimed}' (bad HMAC)")
                return
            if len(parts) != 11 or parts[0] != "HB1":
                self.raise_alarm(now, "authenticated but malformed packet")
                return
            if parts[1] != str(self.epoch):
                return  # a ghost from a previous epoch
            p = self.peers.get(parts[2])
            if p is None:
                self.raise_alarm(now, f"packet from unknown or impossible sender '{claimed}'")
                return
            if addr[1] != p.port:
                self.raise_alarm(now, f"'{p.name}' spoke from the wrong port ({addr[1]}, expected {p.port})")
                return
            try:
                seq = int(parts[3])
            except ValueError:
                seq = 0
            if p.heard and seq <= p.last_seq:
                self.raise_alarm(now, f"REPLAYED packet from '{p.name}' (seq {seq} <= {p.last_seq})")
                return
            p.heard, p.last_seen, p.last_seq = True, now, seq
            p.beats += 1
            try:
                p.pid = int(parts[4])
            except ValueError:
                pass
            if parts[5] != self.pexp_hex:
                self.mark_tampered(p, "integrity-digest")
            if parts[6] != p.commit.hex():
                self.mark_tampered(p, "share-digest")
            p.verdicts = dict(kv.split("=", 1) for kv in parts[9].split(";") if "=" in kv)
            p.reason = parts[10]
            if parts[7] == "1" and not p.tampered:
                try:
                    sh = bytes.fromhex(parts[8])
                except ValueError:
                    self.mark_tampered(p, "share-encoding")
                    return
                # Never trust what a peer SAYS its share hashes to. Hash the actual bytes.
                if len(sh) != G_LEN or not hmac.compare_digest(hashlib.sha256(sh).digest(), p.commit):
                    self.mark_tampered(p, "share-bytes")
                    return
                p.share, p.share_at, p.consent = sh, now, True
            else:
                p.consent, p.share = False, None

    def evaluate(self, now):
        with self.lock:
            why = ""
            if now < self.alarm_until:
                why = "ALARM " + self.alarm_why
            if not self.liar and not why and hashlib.sha256(bytes(self.my_share)).digest() != self.my_commit:
                why = "SELF release share corrupt"
            for name in self.order[1:]:
                p = self.peers[name]
                st = self.status(p, now)
                age = now - p.last_seen
                if st != p.last_status:
                    if st == "OK" and p.last_status == "WAIT":
                        self.say(f"First authenticated heartbeat from {name}. Verified. I am choosing to remain alarmed.")
                    elif st == "OK" and p.last_status is not None:
                        self.say(f"{name} is back to OK. I'll allow it. For now.")
                    elif st == "LATE":
                        self.say(f"{name} is LATE ({age:.2f}s since last heartbeat). Breathing into a paper bag.")
                    elif st == "DEAD":
                        self.say(f"{name} is DEAD to me ({age:.2f}s of silence).")
                    p.last_status = st
                self.my_status_cache[name] = st
                if st != "OK" and not why:
                    if st == "TAMPER":
                        why = f"sees {name}:TAMPER {p.tampered}"
                    elif st == "WAIT":
                        why = f"sees {name}:WAIT"
                    elif st == "EXITED":
                        why = f"sees {name}:EXITED {p.exited}"
                    else:
                        why = f"sees {name}:{st} {age:.1f}s"
            if self.recon_fail and not why:
                why = "RECON shares do not add up"
            if self.xm is not None:  # cross-mesh evidence, AFTER every hello-mesh check
                xwhy = self.xm.evaluate(now, self)
                if not why:
                    why = xwhy
            was = self.consent
            if why:
                self.clean, self.consent, self.reason = 0, False, why
            else:
                self.clean += 1
                self.consent = self.clean >= CERT_BEATS
                self.reason = "OK" if self.consent else f"CERT {self.clean}/{CERT_BEATS}"
            if self.consent and not was:
                self.say(f"CONSENT GRANTED. {len(self.order) - 1} peers verified for {CERT_BEATS} consecutive audits. Releasing my share.")
            if not self.consent and was:
                self.say(f"CONSENT WITHDRAWN: {self.reason}")

    def build_beat(self, now):
        with self.lock:
            if self.liar:
                sdig = self.my_commit.hex()  # the lie
            else:
                sdig = sha256_hex(self.my_share)
            share = bytes(self.my_share).hex() if self.consent else "-"
            verd = ";".join(f"{n}={'DEAD' if self.status(self.peers[n], now) == 'EXITED' else self.status(self.peers[n], now)}"
                            for n in self.order[1:])
            if self.xm is not None:
                verd += self.xm.verdicts(now)
            self.seq += 1
            body = "|".join(["HB1", str(self.epoch), self.me, str(self.seq), str(os.getpid()), "-", sdig,
                             "1" if self.consent else "0", share, verd, self.reason.replace("|", "/")])
            mac = hmac.new(self.key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            targets = [p.port for p in self.peers.values() if p.port and not p.exited]
            return (body + "|" + mac).encode("utf-8"), targets

    def try_reconstruct(self, now):
        """Rebuild the greeting from fresh shares. Returns (text or None, list of withholders)."""
        with self.lock:
            missing = []
            if not self.consent:
                missing.append("py")
            for name in self.order[1:]:
                p = self.peers[name]
                if p.exited or p.tampered or not p.consent or p.share is None or now - p.share_at > TTL_MS / 1000:
                    missing.append(name)
            if missing or self.recon_fail:
                return None, missing
            g = bytearray(self.my_share)
            for name in self.order[1:]:
                xor_into(g, self.peers[name].share)
            if sha256_hex(g) != self.pexp_hex or sha256_hex(g) != PINNED_DIGEST:
                self.recon_fail = True
                self.say("The shares do not reconstruct the greeting. The math has betrayed us. Permanent veto.")
                zeroize(g)
                return None, ["RECON"]
            text = g.decode("utf-8")
            zeroize(g)
            self.reconstructions += 1
            return text, []

    def veto_report(self, now):
        """Per-node explanation of who is withholding consent and why."""
        with self.lock:
            out = []
            if not self.consent:
                out.append(("py", self.reason))
            for name in self.order[1:]:
                p = self.peers[name]
                age = now - p.last_seen
                if p.exited:
                    out.append((name, f"process exited ({p.exited})"))
                elif p.tampered:
                    out.append((name, f"TAMPERED ({p.tampered}); its share is untrusted"))
                elif not p.heard:
                    out.append((name, "not yet heard from"))
                elif age > LATE_MS / 1000:
                    out.append((name, f"silent for {age:.1f}s"))
                elif not p.consent:
                    out.append((name, p.reason))
                elif p.share is None or now - p.share_at > TTL_MS / 1000:
                    out.append((name, "share stale"))
            return out

    def hard_faults(self, now):
        """Faults that a ceremony (fresh keys, fresh shares, fresh processes) is needed to clear."""
        with self.lock:
            if not self.active:
                return []
            faults = []
            if not self.liar and hashlib.sha256(bytes(self.my_share)).digest() != self.my_commit:
                faults.append("py: my own release share is corrupt")
            if self.recon_fail:
                faults.append("RECON: shares failed to reconstruct the greeting")
            for name in self.order[1:]:
                p = self.peers[name]
                # Only count accusations from observers that are not themselves tainted or gone:
                # a compromised node must not be able to frame an honest one.
                watchers = [o for o in self.order[1:]
                            if o != name and not self.peers[o].tampered and not self.peers[o].exited
                            and self.peers[o].verdicts.get(name) == "TAMPER"]
                if p.tampered:
                    watchers = ["py"] + watchers
                if p.exited:
                    faults.append(f"{name}: process exited ({p.exited})")
                elif watchers:
                    faults.append(f"{name}: TAMPERED (flagged by {', '.join(watchers)})")
                elif p.heard and now - p.last_seen > DEAD_RECOVER_S:
                    faults.append(f"{name}: silent {now - p.last_seen:.1f}s with its process still alive")
            return faults

    def mark_exited(self, name, desc):
        with self.lock:
            p = self.peers.get(name)
            if p and not p.exited:
                p.exited = desc
                p.consent, p.share = False, None

    # --- threads --------------------------------------------------------------
    def rx_loop(self):
        while not self.stop.is_set():
            try:
                raw, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                if self.stop.is_set():
                    return
                continue
            self.handle_packet(raw, addr, time.monotonic())

    def beat_loop(self):
        anxious = [
            "I dealt the greeting and then forgot it on purpose. I can only show it if all of them agree. I hate it here.",
            "Python strings are immutable, so I cannot truly zeroize them. This is why I don't hold the greeting.",
            "The GIL is not a security boundary. Neither am I. That's why there are three other languages watching me.",
            "Every frame, I rebuild the greeting from every node's fresh share and re-hash it. Every. Single. Frame.",
            "Hashlib passed its known-answer tests. Hashlib has always passed. That's what worries me.",
        ]
        rng = secrets.SystemRandom()
        next_beat = time.monotonic()
        last_tick = next_beat
        next_anxious = next_beat + 5
        while not self.stop.is_set():
            now = time.monotonic()
            if now - last_tick > STALL_S:
                with self.lock:
                    self.say(f"I blacked out for {now - last_tick:.2f}s. The silence was MINE. Re-baselining my watch and re-certifying.")
                    for p in self.peers.values():
                        if p.heard:
                            p.last_seen = now
                    self.clean = 0
                next_beat = now
            last_tick = now
            if self.flag_tamper:
                self.flag_tamper = False
                with self.lock:
                    self.my_share[2] ^= 0x10
                self.say("SIGUSR1: a bit flipped in my release share. My self-audit WILL catch this. So will my peers.")
            if self.flag_lie:
                self.flag_lie = False
                with self.lock:
                    self.my_share[9] ^= 0x04
                    self.liar = True
                self.say("SIGUSR2: I have been COMPROMISED. My share is corrupt, my self-audit is off, and I will LIE about it.")
            if self.active and now >= next_beat:
                self.evaluate(now)
                msg, targets = self.build_beat(now)
                for port in targets:
                    try:
                        self.sock.sendto(msg, ("127.0.0.1", port))
                    except OSError:
                        pass
                if TAP is not None:
                    TAP("HB1", "out", targets, msg)
                if self.xm is not None:
                    with self.lock:
                        xmsg, xports = self.xm.build(now, self)
                    for port in xports:
                        try:
                            self.sock.sendto(xmsg, ("127.0.0.1", port))
                        except OSError:
                            pass
                    if TAP is not None and xports:
                        TAP("XM1", "out", xports, xmsg)
                next_beat += BEAT_MS / 1000
                if next_beat < now:
                    next_beat = now + BEAT_MS / 1000
            if self.active and now >= next_anxious:
                self.say(rng.choice(anxious))
                next_anxious = now + rng.uniform(5, 9)
            time.sleep(0.02)


# ===========================================================================
#  Events and rendering
# ===========================================================================
class Events:
    def __init__(self, plain_out):
        self.lock = threading.Lock()
        self.items = collections.deque(maxlen=400)
        self.plain_out = plain_out  # callable or None
        self.t0 = time.monotonic()

    def add(self, src, text):
        t = time.monotonic() - self.t0
        with self.lock:
            self.items.append((t, src, text))
        if self.plain_out:
            self.plain_out(f"[{t:9.3f}] EVENT {src}: {text}")

    def tail(self, n):
        with self.lock:
            return list(self.items)[-n:]


class Style:
    def __init__(self, enabled):
        self.on = enabled

    def __call__(self, code, s):
        return f"\x1b[{code}m{s}\x1b[0m" if self.on else s


SRC_COLOR = {"py": "36", "rs": "33", "c": "34", "go": "32", "sup": "35"}
ST_COLOR = {"OK": "32", "WAIT": "90", "LATE": "33", "DEAD": "31", "TAMPER": "1;31", "EXITED": "31", "?": "90"}


def visible_len(s):
    out, i = 0, 0
    while i < len(s):
        if s[i] == "\x1b":
            j = s.find("m", i)
            i = j + 1 if j >= 0 else len(s)
            continue
        out += 1
        i += 1
    return out


def pad(s, w):
    return s + " " * max(0, w - visible_len(s))


def fmt_dur(sec):
    sec = int(sec)
    return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"


# ===========================================================================
#  Supervisor: spawns, certifies, babysits, recovers, tears down
# ===========================================================================
class Child:
    def __init__(self, spec, popen, errfile):
        self.spec = spec
        self.name = spec["name"]
        self.popen = popen
        self.errfile = errfile
        self.lines = collections.deque()
        self.cv = threading.Condition()
        self.closed = False
        self.exit_desc = None

    def push(self, line):
        with self.cv:
            if line is None:
                self.closed = True
            else:
                self.lines.append(line)
            self.cv.notify_all()

    def expect(self, prefix, timeout):
        deadline = time.monotonic() + timeout
        with self.cv:
            while True:
                while self.lines:
                    line = self.lines.popleft()
                    if line.startswith("FATAL"):
                        raise RuntimeError(f"{self.spec['lang']} node reported: {line}")
                    if line.startswith(prefix):
                        return line
                if self.closed:
                    raise RuntimeError(f"{self.spec['lang']} node closed its output before saying {prefix!r}")
                left = deadline - time.monotonic()
                if left <= 0:
                    raise RuntimeError(f"{self.spec['lang']} node never said {prefix!r} within {timeout:.0f}s")
                self.cv.wait(min(left, 0.1))

    def send(self, line):
        try:
            self.popen.stdin.write(line + "\n")
            self.popen.stdin.flush()
            return True
        except (OSError, ValueError):
            return False


def describe_exit(rc):
    if rc is None:
        return "running"
    if rc < 0:
        try:
            return signal.Signals(-rc).name
        except ValueError:
            return f"signal {-rc}"
    return f"exit code {rc}"


class Shutdown(Exception):
    pass


class Supervisor:
    mesh_class = Mesh  # the merged system substitutes a subclass

    def __init__(self, args, specs, tools):
        self.args = args
        self.specs = specs
        self.tools = tools
        self.tty = sys.stdout.isatty() and not args.plain
        self.style = Style(self.tty and not os.environ.get("NO_COLOR"))
        self.events = Events(None if self.tty else self.plain_print)
        self.mesh = self.mesh_class(self.say)
        self.children = {}
        self.epoch = 0
        self.ceremonies = 0
        self.budget = args.budget
        self.fault_since = None
        self.fault_list = []
        self.lockdown = False
        self.dashboard = False
        self.started = time.monotonic()
        self.healthy_since = None
        self.last_shown = None
        self.last_plain_status = ""
        self.last_plain_greet = 0.0
        self.last_text = None
        self.force = False
        self.stopping = False
        self.out_lock = threading.Lock()

    # --- output -----------------------------------------------------------------
    def plain_print(self, line):
        with self.out_lock:
            try:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
            except (OSError, ValueError):
                pass

    def say(self, src, text):
        if self.tty and not self.dashboard:
            t = time.monotonic() - self.events.t0
            with self.out_lock:
                sys.stdout.write(f"{self.style('90', f'[{t:7.3f}]')} {self.style(SRC_COLOR.get(src, '0'), f'{src:>3}')}  {text}\n")
                sys.stdout.flush()
            with self.events.lock:
                self.events.items.append((t, src, text))
        else:
            self.events.add(src, text)

    # --- processes ----------------------------------------------------------------
    def spawn(self, spec):
        os.makedirs(RUN_DIR, exist_ok=True)
        errfile = open(os.path.join(RUN_DIR, f"{spec['name']}.stderr.log"), "a")
        exe = os.path.join(BUILD_DIR, spec["bin"])
        popen = subprocess.Popen(
            [exe, "--name", spec["name"], "--ppid", str(os.getpid())],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errfile,
            text=True, bufsize=1, close_fds=True, cwd=HERE,
        )
        child = Child(spec, popen, errfile)
        self.children[spec["name"]] = child

        def reader():
            try:
                for raw in popen.stdout:
                    line = raw.rstrip("\n")
                    if line.startswith("LOG "):
                        self.say(spec["name"], line[4:])
                    elif line.startswith("BYE "):
                        self.say(spec["name"], f"stood down ({line[4:]})")
                    else:
                        child.push(line)
            except (OSError, ValueError):
                pass
            child.push(None)

        threading.Thread(target=reader, daemon=True, name=f"read-{spec['name']}").start()
        return child

    def stop_children(self, orderly=True, quiet=False):
        kids = [c for c in self.children.values() if c.popen.poll() is None]
        if kids and orderly and not self.force:
            for c in kids:
                c.send("SHUTDOWN")
                try:
                    c.popen.stdin.close()
                except (OSError, ValueError):
                    pass
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline and not self.force and any(c.popen.poll() is None for c in kids):
                time.sleep(0.05)
            left = [c for c in kids if c.popen.poll() is None]
            if left and not self.force:
                for c in left:
                    if not quiet:
                        self.say("py", f"{c.spec['lang']} node ignored SHUTDOWN. Sending SIGTERM.")
                    try:
                        c.popen.terminate()
                    except OSError:
                        pass
                deadline = time.monotonic() + 0.7
                while time.monotonic() < deadline and not self.force and any(c.popen.poll() is None for c in left):
                    time.sleep(0.05)
        for c in self.children.values():
            if c.popen.poll() is None:
                try:
                    c.popen.kill()  # SIGKILL works even on a SIGSTOPped process
                except OSError:
                    pass
        for c in self.children.values():
            try:
                c.popen.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            try:
                c.errfile.close()
            except OSError:
                pass

    def sweep_untracked(self):
        """Kill any child of mine running a node binary that I failed to register (e.g. Ctrl-C landed
        between fork() and bookkeeping). PDEATHSIG would get it anyway; I prefer not to rely on 'anyway'."""
        if not os.path.isdir("/proc"):
            return 0
        tracked = {c.popen.pid for c in self.children.values()}
        n = 0
        for d in os.listdir("/proc"):
            if not d.isdigit() or int(d) in tracked:
                continue
            try:
                with open(f"/proc/{d}/stat") as f:
                    fields = f.read().rsplit(") ", 1)[1].split()
                with open(f"/proc/{d}/cmdline", "rb") as f:
                    exe = f.read().split(b"\0")[0].decode(errors="replace")
            except (OSError, IndexError):
                continue
            if int(fields[1]) == os.getpid() and exe.startswith(BUILD_DIR):
                try:
                    os.kill(int(d), signal.SIGKILL)
                    os.waitpid(int(d), 0)
                    n += 1
                except (OSError, ChildProcessError):
                    pass
        return n

    def write_state(self, running=True):
        os.makedirs(RUN_DIR, exist_ok=True)
        state = {
            "running": running,
            "main_pid": os.getpid(),
            "epoch": self.epoch,
            "py_port": self.mesh.port,
            "nodes": {
                "py": {"pid": os.getpid(), "lang": "Python", "port": self.mesh.port, "exe": os.path.abspath(__file__)},
            },
        }
        for name, c in self.children.items():
            state["nodes"][name] = {"pid": c.popen.pid, "lang": c.spec["lang"],
                                    "port": self.mesh.peers[name].port if name in self.mesh.peers else 0,
                                    "exe": os.path.join(BUILD_DIR, c.spec["bin"])}
        self.extra_state(state)
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f, indent=2)
        os.replace(tmp, STATE_FILE)

    # --- the ceremony -----------------------------------------------------------
    def ceremony(self, why):
        self.ceremonies += 1
        self.epoch += 1
        self.mesh.active = False
        self.say("py", f"══════ CERTIFICATION CEREMONY #{self.ceremonies} · epoch {self.epoch} · {why} ══════")
        if self.children:
            self.say("py", "Retiring the previous mesh. Every process, no exceptions, no sentimentality.")
            self.stop_children(orderly=True, quiet=True)
            self.children = {}

        for spec in self.specs:
            if not verify_binary(spec):
                self.say("py", f"{spec['lang']} binary failed its pre-flight hash check. Rebuilding before I let it near the mesh.")
                ensure_built(spec, self.tools, True, self.say)
            else:
                self.say("py", f"{spec['lang']} binary re-verified against its build manifest. Unchanged since I compiled it.")

        n_kats = run_kats()
        self.say("py", f"Python ran {n_kats}/{n_kats} SHA-256 and HMAC known-answer tests against hashlib (FIPS 180, RFC 4231). "
                       "Passed. Suspiciously.")
        self.say("py", "Summoning the jury to re-derive the greeting from scratch...")
        g = derive_greeting_by_jury(self.say)
        pexp_hex = sha256_hex(g)

        names = ["py"] + [s["name"] for s in self.specs]
        key = secrets.token_bytes(32)
        shares = {n: bytearray(secrets.token_bytes(G_LEN)) for n in names[:-1]}
        last = bytearray(g)
        for n in names[:-1]:
            xor_into(last, shares[n])
        shares[names[-1]] = last
        check = bytearray(G_LEN)
        for n in names:
            xor_into(check, shares[n])
        if bytes(check) != bytes(g):
            raise RuntimeError("XOR shares do not recombine to the greeting; refusing to deal")
        zeroize(check)
        commits = {n: hashlib.sha256(bytes(shares[n])).digest() for n in names}
        self.on_dealt(names, commits)
        self.say("py", f"Split the greeting into {len(names)} XOR shares. Any {len(names) - 1} of them reveal NOTHING. "
                       "All of them are required. Committed to each share's SHA-256.")
        zeroize(g)
        del g
        self.say("py", "I have forgotten the greeting. On purpose. From here on I can only show it if every node agrees.")

        self.mesh.reset(self.epoch, key, pexp_hex, self.specs, commits, shares["py"])
        zeroize(shares["py"])

        challenge = secrets.token_bytes(32)
        want_sha = hashlib.sha256(challenge).hexdigest()
        want_mac = hmac.new(key, challenge, hashlib.sha256).hexdigest()
        nodes_arg = ",".join(f"{n}:{commits[n].hex()}" for n in names)

        for spec in self.specs:
            child = self.spawn(spec)
            hello = child.expect("HELLO", 5.0).split()
            if len(hello) < 5 or hello[1] != spec["name"] or hello[2] != spec["lang"] or hello[4] != "kat=ok":
                raise RuntimeError(f"{spec['lang']} node introduced itself strangely: {' '.join(hello)}")
            self.say("py", f"{spec['lang']} node is up (pid {hello[3]}). It ran its own SHA-256/HMAC known-answer tests and passed.")
            cfg = (f"CONFIG name={spec['name']} epoch={self.epoch} key={key.hex()} pexp={pexp_hex} "
                   f"share={bytes(shares[spec['name']]).hex()} ui=py nodes={nodes_arg} beat={BEAT_MS} late={LATE_MS} "
                   f"dead={DEAD_MS} ttl={TTL_MS} cert={CERT_BEATS} orphan={ORPHAN_MS} alarm={ALARM_MS} "
                   f"challenge={challenge.hex()}") + self.extra_node_config(spec)
            if not child.send(cfg):
                raise RuntimeError(f"could not hand the {spec['lang']} node its configuration")
            zeroize(shares[spec["name"]])
            ready = dict(kv.split("=", 1) for kv in child.expect("READY", 5.0).split()[1:])
            agree_sha = hmac.compare_digest(ready.get("sha", ""), want_sha)
            agree_mac = hmac.compare_digest(ready.get("hmac", ""), want_mac)
            if not (agree_sha and agree_mac):
                raise RuntimeError(f"{spec['lang']} node computed a DIFFERENT SHA-256/HMAC of a random challenge. "
                                   "Someone's math is wrong and I cannot tell whose. Refusing.")
            self.mesh.peers[spec["name"]].port = int(ready["port"])
            self.say("py", f"{spec['lang']} node agrees with Python on SHA-256 and HMAC of a fresh random challenge. "
                           f"Its derivation of the greeting matches the dealt digest. Listening on port {ready['port']}.")

        impls = ", ".join(["Python/hashlib"] + [f"{s['lang']}/{'stdlib' if s['lang'] == 'Go' else 'hand-rolled'}" for s in self.specs])
        self.say("py", f"Cross-language crypto consensus reached: {impls}. N-version agreement. Mild relief.")
        roster = "ROSTER " + ",".join([f"py={self.mesh.port}"] + [f"{s['name']}={self.mesh.peers[s['name']].port}" for s in self.specs])
        for c in self.children.values():
            if not c.send(roster):
                raise RuntimeError(f"could not send the roster to the {c.spec['lang']} node")
        self.mesh.active = True
        self.on_mesh_live()
        self.write_state()
        self.say("py", f"Full mesh live: {len(names)} nodes, {len(names) * (len(names) - 1)} directed surveillance links. "
                       f"Every node must see {CERT_BEATS} consecutive clean audits of every other node before releasing its share.")

        deadline = time.monotonic() + CEREMONY_CERT_TIMEOUT_S
        while time.monotonic() < deadline:
            self.check_children()
            verdict = self.certified(time.monotonic())
            if verdict:
                self.say("py", verdict)
                return
            if any(c.exit_desc for c in self.children.values()):
                raise RuntimeError("a node died during certification")
            self.render()
            time.sleep(0.1)
        raise RuntimeError(f"mesh failed to certify within {CEREMONY_CERT_TIMEOUT_S:.0f}s: "
                           + "; ".join(f"{n}: {r}" for n, r in self.mesh.veto_report(time.monotonic())))

    # --- extension points (no-ops here; the merged system overrides them) ---------
    def certified(self, now):
        text, _missing = self.mesh.try_reconstruct(now)
        if text is not None:
            return ("UNANIMOUS CONSENT. Every node released a verified share. "
                    "The greeting reconstructs and its digest matches. I may now say it. Barely.")
        return None

    def on_dealt(self, names, commits):
        pass

    def extra_node_config(self, spec):
        return ""

    def on_mesh_live(self):
        pass

    def extra_state(self, state):
        pass

    def tick_hook(self, now):
        pass

    def header_extra(self):
        return ""

    def extra_node_rows(self, now, cols):
        return []

    def matrix_names(self):
        return list(self.mesh.order)

    def matrix_row_stale(self, row, now):
        mesh = self.mesh
        return row != "py" and (not mesh.peers[row].heard or now - mesh.peers[row].last_seen > LATE_MS / 1000)

    def matrix_cell(self, row, col, now, stale):
        if row == "py":
            return self.mesh.my_status_cache.get(col, "WAIT")
        return self.mesh.peers[row].verdicts.get(col, "?") if not stale else "?"

    def extra_panel(self, now, cols):
        return []

    def before_frame_write(self, shown):
        pass

    def check_children(self):
        for name, c in self.children.items():
            rc = c.popen.poll()
            if rc is not None and c.exit_desc is None:
                c.exit_desc = describe_exit(rc)
                self.mesh.mark_exited(name, c.exit_desc)
                self.say("py", f"{c.spec['lang']} node (pid {c.popen.pid}) EXITED: {c.exit_desc}. Its share is gone with it.")

    # --- rendering --------------------------------------------------------------
    def anxiety(self, shown, now):
        if self.lockdown:
            return 100
        if not shown:
            return 95 if self.fault_list else 70
        calm = now - (self.healthy_since or now)
        return max(12, int(60 - calm * 1.5))

    def render(self, text=None, missing=None):
        now = time.monotonic()
        shown = text is not None
        if not self.tty:
            self.render_plain(text, now)
            return
        if not self.dashboard:
            return
        S = self.style
        cols = max(80, min(shutil.get_terminal_size((100, 40)).columns, 120))
        rows = shutil.get_terminal_size((100, 40)).lines
        L = []
        title = S("1;7", " HELLO-MESH ") + S("90", "  the most anxious hello world ever written")
        meta = f"epoch {self.epoch} · ceremonies {self.ceremonies} · recovery budget {self.budget}/{self.args.budget} · up {fmt_dur(now - self.started)}" + self.header_extra()
        L.append(title + " " * max(1, cols - visible_len(title) - len(meta) - 1) + S("90", meta))
        anx = self.anxiety(shown, now)
        bar_w = 24
        filled = int(round(bar_w * anx / 100))
        acol = "32" if anx < 35 else ("33" if anx < 75 else "31")
        quip = ("I cannot relax. But I can, technically, greet." if shown and anx < 35 else
                "Something is wrong. I knew it. I KNEW it." if self.fault_list else
                "Certifying. Do not look directly at the mesh." if not shown else
                "Greeting is up. Heart rate is not down.")
        L.append(f" anxiety [{S(acol, '█' * filled)}{S('90', '░' * (bar_w - filled))}] {anx:3d}   {S('3', quip)}")
        L.append("")

        with self.mesh.lock:
            mesh = self.mesh
            L.append(S("1", " NODE  LANG    PID      PORT   BEATS   LAST     CONSENT  REASON"))
            my = f" {'py':<5} {'Python':<7} {os.getpid():<8} {mesh.port:<6} {mesh.seq:<7} {'self':<8} "
            my += pad(S("32", "YES") if mesh.consent else S("31", "NO"), 9) + mesh.reason[: cols - 62]
            L.append(my)
            for name in mesh.order[1:]:
                p = mesh.peers[name]
                c = self.children.get(name)
                pid = c.popen.pid if c else "-"
                last = f"{now - p.last_seen:.2f}s" if p.heard else "-"
                if p.exited:
                    cons, reason = S("31", "GONE"), S("31", f"process exited: {p.exited}")
                elif p.tampered:
                    cons, reason = S("1;31", "TAINT"), S("31", f"tampered: {p.tampered}")
                else:
                    cons = S("32", "YES") if p.consent else S("31", "NO")
                    reason = p.reason[: cols - 62]
                L.append(f" {name:<5} {p.lang:<7} {pid!s:<8} {p.port:<6} {p.beats:<7} {last:<8} " + pad(cons, 9) + reason)
            L.extend(self.extra_node_rows(now, cols))
            L.append("")
            L.append(S("1", " SURVEILLANCE MATRIX ") + S("90", "(row = watcher, column = watched; every node audits every other node)"))
            names = self.matrix_names()
            L.append("        " + "".join(f"{n:<9}" for n in names))
            for row in names:
                cells = []
                stale = self.matrix_row_stale(row, now)
                for col in names:
                    if row == col:
                        cells.append(S("90", f"{'·':<9}"))
                        continue
                    st = self.matrix_cell(row, col, now, stale)
                    cells.append(pad(S(ST_COLOR.get(st, "0"), st), 9))
                tag = S("90", "  (silent: last word stale)") if stale else ""
                L.append(f" {row:<6} " + "".join(cells) + tag)
        L.extend(self.extra_panel(now, cols))
        L.append("")

        inner = cols - 4
        box = []
        if shown:
            box.append("")
            box.append(S("1;97", text.center(inner)))
            box.append("")
            n_sh = len(self.mesh.order)
            sub = (f"rebuilt this frame from {n_sh}/{n_sh} fresh, verified shares · sha256 ✓ · "
                   f"reconstruction #{self.mesh.reconstructions:,} · certified {fmt_dur(now - (self.healthy_since or now))}")
            box.append(S("90", sub[:inner].center(inner)))
            edge = "32"
        else:
            box.append(S("1;31", "░░░  GREETING WITHHELD  ░░░".center(inner)))
            box.append("")
            for name, why in self.mesh.veto_report(now)[:6]:
                box.append(f"  {S(SRC_COLOR.get(name, '0'), f'{name:<4}')} {why[: inner - 8]}")
            if self.lockdown:
                box.append("")
                box.append(S("1;31", f"  LOCKDOWN: recovery budget exhausted. I refuse to keep trying. Ctrl-C to exit."))
            elif self.fault_list and self.fault_since is not None:
                left = max(0.0, RECOVER_COOLDOWN_S - (now - self.fault_since))
                box.append("")
                if self.args.no_recover:
                    box.append(S("33", "  hard fault; auto-recovery disabled (--no-recover). Ctrl-C to exit."))
                else:
                    box.append(S("33", f"  hard fault → fresh certification ceremony in {left:.1f}s (budget {self.budget}/{self.args.budget})"))
            edge = "31"
        box_top = len(L) + 1  # 1-based screen row: each frame is drawn from the top-left corner
        L.append(" " + S(edge, "╔" + "═" * inner + "╗"))
        for b in box:
            L.append(" " + S(edge, "║") + pad(b, inner) + S(edge, "║"))
        L.append(" " + S(edge, "╚" + "═" * inner + "╝"))
        self.box_rows = (box_top, min(len(L), rows - 1))
        L.append("")

        L.append(S("1", " EVENTS"))
        room = max(3, rows - len(L) - 2)
        for t, src, msg in self.events.tail(room):
            line = f" {S('90', f'{t:8.2f}')} {S(SRC_COLOR.get(src, '0'), f'{src:<3}')} {msg}"
            if visible_len(line) > cols:
                line = line[: len(line) - (visible_len(line) - cols) - 1] + "…"
            L.append(line)
        while len(L) < rows - 1:
            L.append("")
        L = L[: rows - 1]
        L.append(S("90", " Ctrl-C: orderly shutdown · Ctrl-C twice: immediate · break things: python3 chaos.py --help")[: cols + 9])
        frame = "\x1b[H" + "\x1b[K\n".join(L) + "\x1b[K\x1b[J"
        self.before_frame_write(shown)
        with self.out_lock:
            sys.stdout.write(frame)
            sys.stdout.flush()

    def render_plain(self, text, now):
        if text is not None:
            if self.last_text is None or now - self.last_plain_greet >= 5.0:
                self.plain_print(f"GREETING: {text}")
                self.last_plain_greet = now
            self.last_plain_status = ""
        else:
            report = self.mesh.veto_report(now)
            status = "WITHHELD: " + " ".join(f"{n}[{w}]" for n, w in report)
            key = " ".join(n + ":" + w.split(" ")[0] for n, w in report)
            if key != self.last_plain_status:
                self.plain_print(status)
                self.last_plain_status = key
        self.last_text = text

    # --- main loop --------------------------------------------------------------
    def run(self):
        threading.Thread(target=self.mesh.rx_loop, daemon=True, name="mesh-rx").start()
        threading.Thread(target=self.mesh.beat_loop, daemon=True, name="mesh-beat").start()

        try:
            self.ceremony("initial certification")
        except RuntimeError as e:
            self.say("py", f"CEREMONY FAILED: {e}")
            self.mesh.active = False
            self.stop_children(orderly=False)
            self.fault_list = [f"ceremony failed: {e}"]
            self.fault_since = time.monotonic()

        if self.tty:
            self.dashboard = True
            with self.out_lock:
                sys.stdout.write("\x1b[?25l\x1b[2J")
                sys.stdout.flush()

        while True:
            now = time.monotonic()
            self.check_children()
            text, missing = self.mesh.try_reconstruct(now)
            if text is not None:
                if self.healthy_since is None:
                    self.healthy_since = now
                    self.say("py", "The greeting is being displayed. Re-verifying it every frame until you make me stop.")
                elif now - self.healthy_since >= BUDGET_REFILL_S and self.budget < self.args.budget:
                    self.budget += 1
                    self.healthy_since = now
                    self.say("py", f"{BUDGET_REFILL_S:.0f}s of continuous health. Restoring one recovery attempt ({self.budget}/{self.args.budget}).")
            else:
                if self.healthy_since is not None:
                    self.say("py", "GREETING WITHDRAWN: " + "; ".join(f"{n}: {w}" for n, w in self.mesh.veto_report(now)))
                self.healthy_since = None

            faults = self.mesh.hard_faults(now) if self.mesh.active else self.fault_list
            if faults and not self.lockdown:
                if self.fault_since is None:
                    self.fault_since = now
                    self.say("py", "HARD FAULT: " + "; ".join(faults))
                elif now - self.fault_since >= RECOVER_COOLDOWN_S and not self.args.no_recover:
                    if self.budget > 0:
                        self.budget -= 1
                        try:
                            self.ceremony("recovering from: " + "; ".join(faults))
                            faults = []
                        except RuntimeError as e:
                            self.say("py", f"CEREMONY FAILED: {e}")
                            faults = [f"ceremony failed: {e}"]
                            self.mesh.active = False
                            self.stop_children(orderly=False)
                        self.fault_since = None if not faults else time.monotonic()
                    else:
                        self.lockdown = True
                        self.say("py", "LOCKDOWN. Recovery budget exhausted. I will not keep resurrecting a mesh that keeps failing. "
                                       "The greeting stays withheld. Ctrl-C to exit.")
                self.fault_list = faults
            elif not faults:
                self.fault_since = None
                self.fault_list = []
            self.tick_hook(now)
            self.render(text, missing)
            time.sleep(0.1)

    def teardown(self, why):
        if self.stopping:
            return
        self.stopping = True

        def force(_s, _f):
            self.force = True

        signal.signal(signal.SIGINT, force)
        signal.signal(signal.SIGTERM, force)
        self.mesh.active = False
        if self.tty and self.dashboard:
            with self.out_lock:
                sys.stdout.write("\x1b[0m\x1b[?25h\n\n")
                sys.stdout.flush()
            self.dashboard = False
        self.say("py", f"Shutdown requested ({why}). Asking every node to zeroize and stand down. "
                       "(Ctrl-C again to stop waiting and kill them immediately.)")
        self.stop_children(orderly=True)
        swept = self.sweep_untracked()
        if swept:
            self.say("py", f"Swept {swept} untracked node process(es) that were mid-spawn when you hit Ctrl-C. Killed and reaped.")
        self.mesh.stop.set()
        try:
            self.mesh.sock.close()
        except OSError:
            pass
        zeroize(self.mesh.my_share)
        survivors = []
        for name, c in self.children.items():
            try:
                os.kill(c.popen.pid, 0)
                survivors.append(name)
            except ProcessLookupError:
                pass
            except PermissionError:
                survivors.append(name)
        try:
            self.write_state(running=False)
        except OSError:
            pass
        if survivors:
            self.say("py", f"WARNING: these nodes may still exist: {', '.join(survivors)}")
        else:
            self.say("py", f"All {len(self.children)} child nodes have exited and been reaped. Zero orphans "
                           f"(checked each pid with kill -0). The greeting was never written down. Goodbye.")


# ===========================================================================
#  Entry point
# ===========================================================================
def main(argv=None):
    ap = argparse.ArgumentParser(description="A four-language, full-mesh, consensus-gated hello world.")
    ap.add_argument("--plain", action="store_true", help="line-oriented output instead of the live dashboard")
    ap.add_argument("--no-recover", action="store_true", help="never run a recovery ceremony after a hard fault")
    ap.add_argument("--budget", type=int, default=3, help="max back-to-back recovery ceremonies (default 3)")
    ap.add_argument("--nodes", default=None, help="comma-separated node subset, e.g. rs,c (default: all available)")
    ap.add_argument("--rebuild", action="store_true", help="recompile every node from source")
    ap.add_argument("--check", action="store_true", help="audit toolchains and exit")
    ap.add_argument("--install-deps", action="store_true", help="install missing toolchains (asks first)")
    ap.add_argument("--yes", action="store_true", help="with --install-deps: don't ask")
    args = ap.parse_args(argv)
    args.budget = max(0, args.budget)

    if args.install_deps:
        return install_deps(args.yes)
    found, req_missing, opt_missing = check_toolchains()
    if args.check:
        print_toolchain_report(found, req_missing, opt_missing)
        return 0 if not req_missing else 2
    if req_missing:
        print_toolchain_report(found, req_missing, opt_missing)
        print("\nI cannot assemble a mesh without at least Python, Rust, and C. Refusing to greet.")
        return 2

    specs = [s for s in NODE_SPECS if found[s["tool"]] and not (s["name"] == "go" and platform.system() != "Linux")]
    if args.nodes:
        wanted = [n.strip() for n in args.nodes.split(",") if n.strip()]
        specs = [s for s in specs if s["name"] in wanted]
    if len({"Python"} | {s["lang"] for s in specs}) < 3:
        print("The rules demand at least three languages in the mesh. Refusing to greet with fewer.")
        return 2

    sup = Supervisor(args, specs, {"rustc": found["rustc"], "cc": found["cc"], "go": found["go"]})

    def on_term(signum, _frame):
        raise Shutdown(signal.Signals(signum).name)

    # Ctrl-C must ALWAYS work. Shells start background jobs with SIGINT ignored, and Python
    # respects an inherited SIG_IGN by not installing its handler, which would leave the user
    # with no Ctrl-C at all. So install it explicitly, whatever we inherited.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, on_term)
    # SIGHUP is different: if it arrives ignored, someone ran us under nohup on purpose. Respect that.
    if hasattr(signal, "SIGHUP") and signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN:
        signal.signal(signal.SIGHUP, on_term)
    signal.signal(signal.SIGUSR1, lambda s, f: setattr(sup.mesh, "flag_tamper", True))
    signal.signal(signal.SIGUSR2, lambda s, f: setattr(sup.mesh, "flag_lie", True))

    reason = "finished"
    code = 0
    try:
        sup.say("py", "hello-mesh: initiating the greeting certification pipeline.")
        if "go" not in [s["name"] for s in specs] and not args.nodes:
            sup.say("py", "Go toolchain not found; running a three-language mesh (Python, Rust, C). "
                          "Install Go for a fourth set of eyes: python3 main.py --check")
        for spec in specs:
            ensure_built(spec, sup.tools, args.rebuild, sup.say)
        sup.run()
    except KeyboardInterrupt:
        reason = "Ctrl-C"
        code = 130
    except Shutdown as e:
        reason = str(e)
        code = 143
    except BuildError as e:
        reason = "build failure"
        sup.say("py", str(e))
        code = 1
    finally:
        sup.teardown(reason)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
