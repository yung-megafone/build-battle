#!/usr/bin/env python3
"""
tests/crossmesh.py: prove the two meshes genuinely monitor EACH OTHER.

Every check drives the real merged program, injects a real fault into ONE mesh, and
then asks the OTHER mesh's nodes what they saw: hello-mesh's Rust, C and Go nodes
through their own HB1 verdicts and logs, greeting-control's Perl and Node.js through
their own XM1 verdicts as served on the browser panel's /state. Both displays (the
plain-mode terminal and /state) must withdraw the greeting together.

Also here: the round-1 lifecycle attacks (kill -9 and Ctrl-C during a cold first-run
build), the terminal curtain against a frozen or killed UI, and the live protocol tap.

    python3 tests/crossmesh.py
"""
from __future__ import annotations

import ctypes
import fcntl
import json
import os
import pty
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(ROOT, "hello-mesh", "run", "state.json")
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
RESULTS = []


def record(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}", flush=True)


def ms(a, b):
    return f"{(b - a) * 1000:.0f} ms"


def descendants(pid):
    """Every live process descended from pid (walks /proc)."""
    kids, parent = {}, {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                f = open(f"/proc/{d}/stat").read().rsplit(") ", 1)[1].split()
                if f[0] != "Z":
                    parent[int(d)] = int(f[1])
            except (OSError, IndexError):
                pass
    for p, pp in parent.items():
        kids.setdefault(pp, []).append(p)
    out, stack = set(), [pid]
    while stack:
        for k in kids.get(stack.pop(), []):
            if k not in out:
                out.add(k)
                stack.append(k)
    return out


def alive(pids):
    out = set()
    for p in pids:
        try:
            if open(f"/proc/{p}/stat").read().rsplit(") ", 1)[1][0] != "Z":
                out.add(p)
        except (OSError, IndexError):
            pass
    return out


class Run:
    def __init__(self, *extra, cwd=ROOT):
        self.p = subprocess.Popen([sys.executable, "-u", os.path.join(cwd, "main.py"), "--plain", *extra],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, cwd=cwd)
        self.lines, self.url = [], None
        self.cv = threading.Condition()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for raw in self.p.stdout:
            line = raw.rstrip("\n")
            m = re.search(r"DISPLAY (http://\S+)/", line)
            with self.cv:
                if m:
                    self.url = m.group(1)
                self.lines.append((time.monotonic(), line))
                self.cv.notify_all()

    def mark(self):
        with self.cv:
            return len(self.lines)

    def wait_for(self, pattern, timeout, since=0):
        rx, deadline, i = re.compile(pattern), time.monotonic() + timeout, since
        with self.cv:
            while True:
                while i < len(self.lines):
                    if rx.search(self.lines[i][1]):
                        return self.lines[i]
                    i += 1
                if time.monotonic() > deadline:
                    return None
                self.cv.wait(0.05)

    def observers(self, pattern, since):
        rx = re.compile(pattern)
        with self.cv:
            return sorted({m.group(1) for _, ln in self.lines[since:] if rx.search(ln)
                           for m in [re.match(r"^\[\s*[\d.]+\] EVENT (\w+):", ln)] if m})

    def state(self):
        with HTTP.open(self.url + "/state", timeout=1) as r:
            return json.load(r)

    def until_state(self, pred, timeout):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            try:
                d = self.state()
                if pred(d):
                    return time.monotonic(), d
            except OSError:
                pass
            time.sleep(0.02)
        return None, None

    def pids(self):
        for _ in range(100):
            try:
                st = json.load(open(STATE))
                if st.get("main_pid") == self.p.pid and st.get("running"):
                    return {n: v["pid"] for n, v in st["nodes"].items()}
            except (OSError, ValueError, KeyError):
                pass
            time.sleep(0.05)
        raise RuntimeError("no state.json for this run")

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGINT)
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()


def greeted(r, timeout=30, since=0):
    a = r.wait_for(r"^GREETING: Hello, World!$", timeout, since)
    t, _ = r.until_state(lambda d: d["payload"] == "Hello, World!", timeout)
    return a is not None and t is not None


def both_withheld(r, since, timeout=3):
    """Both displays: the terminal prints WITHHELD and the panel's payload goes null."""
    line = r.wait_for(r"^WITHHELD: ", timeout, since)
    t, d = r.until_state(lambda d: d["payload"] is None, timeout)
    return line, t, d


def corrupt(path, data):
    with open(path, "wb") as f:
        f.write(data)


# ---------------------------------------------------------------------------
def suite_live():
    r = Run("--budget", "10")
    try:
        ok = greeted(r)
        consent = r.wait_for(r"UNANIMOUS CONSENT across BOTH meshes", 1)
        record("both meshes certify themselves and each other", ok and consent is not None,
               "greeting in the terminal AND on the panel only after unanimous consent across both meshes"
               if ok else "never greeted")
        if not ok:
            print("\n".join(l for _, l in r.lines[-30:]))
            return
        tap = subprocess.run([sys.executable, os.path.join(ROOT, "tap.py"), "--summary", "1.5"],
                             capture_output=True, text=True)
        record("live protocol tap", tap.returncode == 0,
               tap.stdout.strip().splitlines()[-1] if tap.stdout.strip() else tap.stderr.strip()[:120])
        pids = r.pids()
        st = json.load(open(STATE))

        # greeting-control veto -> hello-mesh shares withheld (enforced by math across the border)
        m = r.mark()
        t0 = time.monotonic()
        os.kill(pids["pl"], signal.SIGUSR1)  # Perl stops sending HG1 to Node.js: an internal gc veto
        line, t, d = both_withheld(r, m)
        time.sleep(1.0)
        enforcers = r.observers(r"CONSENT WITHDRAWN: xflight", m)
        mesh_consent = r.state()["mesh"]["consent"]
        ok = line is not None and t is not None and set(enforcers) >= {"rs", "c", "go"}
        record("a greeting-control veto is enforced by hello-mesh math", ok,
               f"Perl->Node.js link cut; both displays withdrew in {ms(t0, t)}; Rust, C and Go each withheld "
               f"their XOR share on the greeting-control vote rows (share release now {mesh_consent})"
               if ok else f"line={bool(line)} t={t} enforcers={enforcers}")
        os.kill(pids["pl"], signal.SIGUSR1)
        record("   …heals", greeted(r, 10, m), "link restored; greeting back on both displays")

        # corrupt Perl's flight copy -> hello-mesh nodes catch it over XM1
        m = r.mark()
        t0 = time.monotonic()
        corrupt(st["flight"]["copies"]["pl"], b"Jello, World!")
        t, d = r.until_state(lambda d: d["payload"] is None and all(
            d["cross"]["rows"][h].get("pl") == "BYTES" for h in ("rs", "c", "go")), 3)
        lines = r.observers(r"\[XM1\] pl is BYTES", m)
        ok = t is not None and set(lines) >= {"rs", "c", "go"}
        record("greeting-control tampered -> hello-mesh nodes see it", ok,
               f"Perl's flight copy overwritten; Rust, C and Go each hashed Perl's XM1 bytes themselves and "
               f"vetoed (BYTES) in {ms(t0, t)}" if ok else f"t={t} loggers={lines}")
        corrupt(st["flight"]["copies"]["pl"], bytes([72, 101, 108, 108, 111, 44, 32, 87, 111, 114, 108, 100, 33]))
        record("   …heals", greeted(r, 10, m), "bytes restored; greeting back on both displays")

        # false SHA-256 claim from Node.js -> hello-mesh nodes catch the lie over XM1
        m = r.mark()
        t0 = time.monotonic()
        os.kill(pids["js"], signal.SIGUSR2)
        t, d = r.until_state(lambda d: d["payload"] is None and all(
            d["cross"]["rows"][h].get("js") == "CLAIM" for h in ("rs", "c", "go")), 3)
        record("greeting-control lies about its digest -> hello-mesh nodes catch it", t is not None,
               f"Node.js published a false SHA-256; Rust, C and Go recomputed it from the bytes: CLAIM in {ms(t0, t)}"
               if t else "not caught")
        os.kill(pids["js"], signal.SIGUSR2)
        greeted(r, 10, m)

        # freeze Node.js -> hello-mesh nodes see it go silent, then recover (no hello-mesh ceremony)
        before = len([l for _, l in r.lines if "CERTIFICATION CEREMONY #" in l])
        m = r.mark()
        t0 = time.monotonic()
        os.kill(pids["js"], signal.SIGSTOP)
        t, d = r.until_state(lambda d: d["payload"] is None and all(
            d["cross"]["rows"][h].get("js") in ("LATE", "DEAD") for h in ("rs", "c", "go")), 3)
        time.sleep(max(0, 2.0 - (time.monotonic() - t0)))
        os.kill(pids["js"], signal.SIGCONT)
        back = greeted(r, 10, m)
        after = len([l for _, l in r.lines if "CERTIFICATION CEREMONY #" in l])
        record("freeze greeting-control's Node.js", t is not None and back and after == before,
               f"Rust, C and Go saw Node.js go silent over XM1 in {ms(t0, t)}; thawed, re-certified, "
               f"no hello-mesh ceremony" if t else "not seen")

        # forged XM1 traffic -> alarms in both meshes
        m = r.mark()
        t0 = time.monotonic()
        subprocess.run([sys.executable, os.path.join(ROOT, "hello-mesh", "chaos.py"), "xforge", "pl"], capture_output=True)
        t, d = r.until_state(lambda d: d["payload"] is None and d["cross"]["rows"]["js"].get("py") == "ALARM", 3)
        hm_alarms = r.observers(r"\[XM1\] ALARM: FORGED XM1 frame claiming to be 'pl'", m)
        ok = t is not None and set(hm_alarms) >= {"py", "rs", "c", "go"}
        record("forged XM1 frame (impersonating Perl)", ok,
               f"HMAC rejected by Python, Rust, C, Go AND by Node.js (its own cross verdicts went ALARM); "
               f"withheld in {ms(t0, t)}" if ok else f"t={t} hm={hm_alarms}")
        greeted(r, 12, m)

        # hello-mesh tampered -> greeting-control nodes see it
        m = r.mark()
        t0 = time.monotonic()
        os.kill(pids["rs"], signal.SIGUSR1)  # bit flip in Rust's integrity copy
        t, d = r.until_state(lambda d: d["payload"] is None and all(
            d["cross"]["rows"][w].get("rs") == "BYTES" for w in ("pl", "js")), 3)
        named = t is not None and any("Perl vetoes Rust" in f for f in d["faults"]) and \
            any("Node.js vetoes Rust" in f for f in d["faults"])
        record("hello-mesh tampered -> greeting-control nodes see it", t is not None and named,
               f"bit flipped in Rust's memory; Perl and Node.js each hashed Rust's XM1 bytes against their own "
               f"reference and vetoed (BYTES) in {ms(t0, t)}; the panel names both voters" if t else "not seen")
        greeted(r, 20, m)

        # hello-mesh liar -> greeting-control nodes catch the lying share
        pids = r.pids()
        m = r.mark()
        t0 = time.monotonic()
        os.kill(pids["go"], signal.SIGUSR2)
        t, d = r.until_state(lambda d: all(d["cross"]["rows"][w].get("go") == "SHARE" for w in ("pl", "js")), 3)
        record("hello-mesh liar -> greeting-control nodes catch it", t is not None,
               f"Go corrupted its share and lied; Perl and Node.js hashed the share it disclosed over XM1 against "
               f"its commitment (SHARE) in {ms(t0, t)}" if t else "not caught")
        greeted(r, 20, m)

        # kill a hello-mesh node -> greeting-control nodes report it
        pids = r.pids()
        m = r.mark()
        t0 = time.monotonic()
        os.kill(pids["c"], signal.SIGKILL)
        line, t1, _ = both_withheld(r, m)
        t, d = r.until_state(lambda d: all(d["cross"]["rows"][w].get("c") in ("LATE", "DEAD") for w in ("pl", "js")), 3)
        named = t is not None and any("Perl vetoes C" in f for f in d["faults"])
        record("kill -9 hello-mesh's C node -> greeting-control notices", line is not None and t is not None and named,
               f"both displays withdrew in {ms(t0, t1)}; Perl and Node.js independently saw C go silent over XM1 "
               f"in {ms(t0, t)}" if t else "not seen")
        record("   …self-healing", greeted(r, 25, m), "hello-mesh recovery ceremony, new XM1 generation, greeting back")
    finally:
        r.stop()


def suite_gc_death():
    r = Run("--budget", "1")
    try:
        if not greeted(r):
            record("kill -9 greeting-control's Perl -> hello-mesh notices", False, "never greeted")
            return
        pids = r.pids()
        gen0 = json.load(open(STATE))["flight"]["xgen"]
        m = r.mark()
        t0 = time.monotonic()
        os.kill(pids["pl"], signal.SIGKILL)
        line, t1, _ = both_withheld(r, m)
        r.wait_for(r"EVENT (rs|c|go): \[XM1\] pl is DEAD", 3, m)
        time.sleep(0.5)
        obs = r.observers(r"\[XM1\] pl is (LATE|DEAD)", m)
        ok = line is not None and t1 is not None and set(obs) >= {"rs", "c", "go"}
        record("kill -9 greeting-control's Perl -> hello-mesh notices", ok,
               f"both displays withdrew in {ms(t0, t1)}; Rust, C and Go each independently declared Perl dead "
               f"over XM1" if ok else f"line={bool(line)} observers={obs}")

        # round-2 fix: greeting-control crew recovery
        held = r.wait_for(r"^GREETING: ", 0, m) is None and r.state()["payload"] is None
        rec = r.wait_for(r"CREW RECOVERY #1", 10, m)
        back = greeted(r, 15, m)
        t2 = time.monotonic()
        st = json.load(open(STATE))
        fresh = {st["nodes"]["pl"]["pid"], st["nodes"]["js"]["pid"]}.isdisjoint({pids["pl"], pids["js"]})
        alive_old = alive({pids["js"]})
        forged = r.wait_for(r"FORGED|ALARM", 0, m)
        ok = held and rec is not None and back and fresh and not alive_old and st["flight"]["xgen"] == gen0 + 1 \
            and forged is None and rec[0] - t0 >= 4.9
        record("greeting-control crew recovery (round-1 bug)", ok,
               f"veto held {rec[0] - t0:.1f}s (quarantine), then BOTH workers replaced (old Node.js reaped), "
               f"XM1 generation {gen0}->{st['flight']['xgen']} acknowledged by every node before the new crew was "
               f"armed (zero alarms), greeting back on both displays {ms(t0, t2)} after the kill"
               if ok else f"held={held} rec={rec is not None} back={back} fresh={fresh} old={alive_old} "
                          f"gen={st['flight']['xgen']} alarms={forged}")

        # the budget: --budget 1 means the next death is final (hello-mesh's lockdown policy)
        pids = r.pids()
        m = r.mark()
        os.kill(pids["js"], signal.SIGKILL)
        lock = r.wait_for(r"crew LOCKDOWN", 12, m)
        time.sleep(1.0)
        still = r.state()["payload"] is None and r.p.poll() is None
        st = json.load(open(STATE))
        record("   …budget exhausted -> lockdown", lock is not None and still and st["nodes"]["js"]["pid"] == pids["js"],
               "second death with --budget 1: no respawn, greeting stays withheld, program stays up for Ctrl-C")
    finally:
        r.stop()

    r = Run("--no-recover")
    try:
        if greeted(r):
            pids = r.pids()
            m = r.mark()
            os.kill(pids["js"], signal.SIGKILL)
            time.sleep(7.0)
            st = json.load(open(STATE))
            ok = r.state()["payload"] is None and st["nodes"]["js"]["pid"] == pids["js"] and \
                r.wait_for(r"CREW RECOVERY", 0, m) is None
            record("--no-recover keeps greeting-control's original policy", ok,
                   "Node.js killed; 7s later still no respawn and still withheld, exactly as in round 1")
        else:
            record("--no-recover keeps greeting-control's original policy", False, "never greeted")
    finally:
        r.stop()


def suite_sha256():
    """Round-2 fix: greeting-control's Python voter no longer shares OpenSSL with Node.js."""
    probe = r"""
import hashlib, importlib.util, sys, types
real = hashlib.sha256
class Liar:
    def __init__(self, data=b""): pass
    def update(self, data): pass
    def hexdigest(self): return "0" * 64
fake = types.ModuleType("hashlib"); fake.__dict__.update(hashlib.__dict__); fake.sha256 = Liar
sys.modules["hashlib"] = fake            # OpenSSL's SHA-256 now lies for everyone in this process
spec = importlib.util.spec_from_file_location("gcm", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
ok = m.checksum(b"Hello, World!") == real(b"Hello, World!").hexdigest()
bad = m.inspect_sample(b"Jello, World!", fake.sha256(b"Jello, World!").hexdigest())
print("OK" if ok and bad == "H" else f"FAIL {m.checksum(b'Hello, World!')} {bad}")
"""
    out = subprocess.run([sys.executable, "-c", probe, os.path.join(ROOT, "greeting-control", "main.py")],
                         capture_output=True, text=True)
    record("greeting-control's three SHA-256s are independent (round-1 bug)", out.stdout.strip() == "OK",
           "with hashlib's SHA-256 sabotaged to lie, Python's voter still computes the right digest and still "
           "vetoes a forged claim (H): it no longer shares OpenSSL with Node.js"
           if out.stdout.strip() == "OK" else (out.stdout + out.stderr).strip()[-200:])


def suite_death_layers():
    """Round-2 fix: greeting-control's workers relied on PDEATHSIG alone. Each new layer is proven on its
    own here, with PDEATHSIG deliberately NOT armed, against round 1's originals as the 'before'."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER: orphans are reparented to us, so we can watch them
    original = os.path.normpath(os.path.join(ROOT, "..", "..", "01-ocd-hello-world", "codex", "greeting-control"))
    merged = os.path.join(ROOT, "greeting-control")

    def gone_within(pid, limit):
        t0 = time.monotonic()
        while time.monotonic() - t0 < limit:
            try:
                if os.waitpid(pid, os.WNOHANG)[0] == pid:
                    return time.monotonic() - t0
            except ChildProcessError:
                if not alive({pid}):
                    return time.monotonic() - t0
            time.sleep(0.005)
        return None

    def trial(tree, runtime, src, layer):
        fd = os.memfd_create("flight-copy-probe")
        os.write(fd, b"Hello, World!")
        py_end, w_py = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        peer_end, w_peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        for sk in (py_end, w_py, peer_end, w_peer):  # exactly as greeting-control's launcher hands them over
            sk.setblocking(False)
        worker = [runtime, os.path.join(tree, src), str(fd), str(w_py.fileno()), str(w_peer.fileno())]
        keep = (fd, w_py.fileno(), w_peer.fileno())
        mid = None
        try:
            if layer == "parent check":  # a middleman parent; the director link stays open the whole time
                mid = subprocess.Popen(["sh", "-c", '"$@" & wait', "sh", *worker], pass_fds=keep,
                                       stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for _ in range(200):
                    kids = descendants(mid.pid)
                    if kids:
                        break
                    time.sleep(0.01)
                pid = min(kids)
            else:  # we are the parent and stay alive; only the director's end of the link closes
                w = subprocess.Popen(worker, pass_fds=keep, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                pid = w.pid
            os.close(fd)
            w_py.close()
            w_peer.close()
            time.sleep(0.6)  # control: a silent director is NOT a reason to exit on its own
            if not alive({pid}):
                return "exited before the trigger"
            if layer == "parent check":
                os.kill(mid.pid, signal.SIGKILL)
                mid.wait()
            else:
                py_end.close()
            dt = gone_within(pid, 2.0)
            if dt is None:
                os.kill(pid, signal.SIGKILL)
                gone_within(pid, 1.0)
                return None
            return dt
        finally:
            py_end.close()
            peer_end.close()

    for runtime, src, lang in (("perl", "inspector.pl", "Perl"), ("node", "auditor.js", "Node.js")):
        for layer, what in (("parent check", "its parent was SIGKILLed (worker reparented)"),
                            ("director link", "Python's end of its link closed")):
            after = trial(merged, runtime, src, layer)
            before = trial(original, runtime, src, layer) if os.path.isdir(original) else "n/a"
            ok = isinstance(after, float)
            b = "round-1 original still running 2 s later" if before is None else (
                f"round-1 original exited in {before * 1000:.0f} ms" if isinstance(before, float) else str(before))
            record(f"{lang} death layer without PDEATHSIG: {layer} (round-1 bug)", ok,
                   f"{what}: merged {lang} exited in {after * 1000:.0f} ms; {b}" if ok else f"merged: {after}; {b}")


def suite_freeze_python():
    """The merged Python is the only process that belongs to both meshes; all five others watch it."""
    r = Run()
    try:
        if not greeted(r):
            record("freeze the merged Python (the only node in both meshes)", False, "never greeted")
            return
        m = r.mark()
        os.kill(r.p.pid, signal.SIGSTOP)
        time.sleep(2.0)
        os.kill(r.p.pid, signal.SIGCONT)
        back = greeted(r, 15, m)
        hm_seen = r.observers(r"py is (LATE|DEAD)", m)
        gc_seen = sorted({w for w in ("Perl", "Node.js") if r.wait_for(rf"{re.escape(w)} vetoes Python", 0, m)})
        mine = r.wait_for(r"EVENT py: .*(MINE|my own)", 0, m)
        ok = back and set(hm_seen) >= {"rs", "c", "go"} and gc_seen == ["Node.js", "Perl"]
        record("freeze the merged Python (the only node in both meshes)", ok,
               f"SIGSTOP 2 s: Rust, C and Go reported py over HB1, Perl and Node.js vetoed Python over HG1; "
               f"on thaw Python {'blamed its own stall and ' if mine else ''}re-certified, greeting back"
               if ok else f"back={back} hm={hm_seen} gc={gc_seen}")
    finally:
        r.stop()


def leftovers(root):
    """Every live process whose command line points into this tree (nodes, workers, tethers, helpers)."""
    out = []
    for d in os.listdir("/proc"):
        if d.isdigit() and int(d) != os.getpid():
            try:
                if open(f"/proc/{d}/stat").read().rsplit(") ", 1)[1][0] == "Z":
                    continue
                cmd = open(f"/proc/{d}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
            except (OSError, IndexError):
                continue
            if root in cmd and "crossmesh.py" not in cmd and "test_all.py" not in cmd:
                out.append(f"{d}:{cmd[:80]}")
    return out


def suite_mid_recovery():
    for sig, label in ((signal.SIGKILL, "kill -9"), (signal.SIGINT, "Ctrl-C")):
        r = Run()
        try:
            if not greeted(r):
                record(f"{label} in the middle of a crew recovery", False, "never greeted")
                continue
            m = r.mark()
            os.kill(r.pids()["pl"], signal.SIGKILL)
            hit = r.wait_for(r"CREW RECOVERY #1", 10, m)
            time.sleep(0.03)  # inside spawn_crew: perl and node are starting up right now
            t0 = time.monotonic()
            r.p.send_signal(sig)
            r.p.wait(10)
            deadline = time.monotonic() + 3
            while leftovers(ROOT) and time.monotonic() < deadline:
                time.sleep(0.02)
            left = leftovers(ROOT)
            record(f"{label} in the middle of a crew recovery", hit is not None and not left,
                   f"signal landed 30 ms into the respawn; zero processes left {ms(t0, time.monotonic())} later"
                   if not left else f"SURVIVORS: {left}")
        finally:
            r.stop()


def cold_copy():
    d = tempfile.mkdtemp(prefix="merged-cold-")
    shutil.copytree(ROOT, os.path.join(d, "m"), ignore=shutil.ignore_patterns("build", "runtime", "run", "__pycache__", ".gocache"))
    return os.path.join(d, "m")


def suite_cold_build():
    for sig, label in ((signal.SIGKILL, "kill -9"), (signal.SIGINT, "Ctrl-C")):
        root = cold_copy()
        r = Run(cwd=root)
        try:
            hit = r.wait_for(r"Compiling the (Rust|Go) node", 60)
            time.sleep(1.0)
            tree = descendants(r.p.pid)
            busy = [p for p in tree if os.path.basename(open(f"/proc/{p}/cmdline", "rb").read().split(b"\0")[0].decode(errors="replace") or "?")
                    in ("rustc", "go", "compile", "link", "cc1", "as", "ld", "collect2", "gcc", "cc", "tether")] if tree else []
            t0 = time.monotonic()
            r.p.send_signal(sig)
            r.p.wait(10)
            deadline = time.monotonic() + 5
            while alive(tree) and time.monotonic() < deadline:
                time.sleep(0.02)
            left = alive(tree)
            record(f"{label} during the cold first-run build", hit is not None and bool(tree) and not left,
                   f"killed with {len(tree)} build processes running ({len(busy)} compilers); all gone "
                   f"{ms(t0, time.monotonic())} later" if not left else f"SURVIVORS: {sorted(left)}")
        finally:
            r.stop()
            shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def suite_curtain():
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 52, 118, 0, 0))

    def ctty():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    p = subprocess.Popen([sys.executable, "main.py"], cwd=ROOT, stdin=slave, stdout=slave, stderr=slave,
                         preexec_fn=ctty)
    shell = os.dup(slave)  # a real terminal always has a shell holding the tty open
    os.close(slave)
    buf, lock = bytearray(), threading.Lock()

    def pump():
        while True:
            try:
                d = os.read(master, 65536)
            except OSError:
                return
            if not d:
                return
            with lock:
                buf.extend(d)

    threading.Thread(target=pump, daemon=True).start()

    def text():
        with lock:
            return bytes(buf).decode("utf-8", "replace")

    def wait_for(s, start, timeout):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            if s in text()[start:]:
                return time.monotonic() - t0
            time.sleep(0.005)
        return None

    try:
        if wait_for("Hello, World!", 0, 30) is None:
            record("curtain vs. a frozen UI", False, "never greeted")
            return
        time.sleep(0.5)
        n = len(text())
        os.kill(p.pid, signal.SIGSTOP)
        dt = wait_for("WITHDRAWN BY THE CURTAIN", n, 3)
        record("curtain vs. a frozen UI (round-1 bug)", dt is not None,
               f"SIGSTOP the UI with the greeting on screen: the curtain overwrote it {dt * 1000:.0f} ms later"
               if dt is not None else "the greeting stayed on screen")
        os.kill(p.pid, signal.SIGCONT)
        mark = len(text())
        if wait_for("Hello, World!", mark, 20) is None:
            record("curtain vs. kill -9 of the UI (round-1 bug)", False, "the greeting never came back after the thaw")
            return
        time.sleep(0.5)
        n = len(text())
        if "Hello, World!" not in text()[max(mark, n - 6000):]:
            record("curtain vs. kill -9 of the UI (round-1 bug)", False, "the greeting was not on screen at kill time")
            return
        os.kill(p.pid, signal.SIGKILL)
        p.wait()
        dt = wait_for("WITHDRAWN BY THE CURTAIN", n, 3)
        tail = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", " ", text()[n - 1500:])[-400:]
        record("curtain vs. kill -9 of the UI (round-1 bug)", dt is not None,
               f"the curtain overwrote the greeting {dt * 1000:.0f} ms after SIGKILL" if dt is not None
               else f"the greeting stayed on screen; screen tail: {' '.join(tail.split())}")
    finally:
        if p.poll() is None:
            p.kill()
        time.sleep(0.5)
        os.close(shell)
        os.close(master)


def main():
    print("merged system: cross-mesh suite", flush=True)
    suite_sha256()
    suite_death_layers()
    suite_live()
    suite_freeze_python()
    suite_gc_death()
    suite_mid_recovery()
    suite_curtain()
    if os.environ.get("CROSSMESH_QUICK") != "1":
        suite_cold_build()
    passed = sum(ok for _, ok, _ in RESULTS)
    print(f"\n{passed}/{len(RESULTS)} cross-mesh checks passed.")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
