#!/usr/bin/env python3
"""
gauntlet.py — run every judge test (and several nastier ones) against a live
hello-mesh, automatically, and report PASS/FAIL with timings.

    python3 gauntlet.py            # full gauntlet, ~3 minutes
    python3 gauntlet.py --quick    # just the five judge tests

Each test drives a real `main.py --plain` subprocess, injects a real fault with
real signals or real forged packets, and checks the real output and the real
process table. Orphan checks scan /proc for ANY process running a hello-mesh
node binary, not just the pids we expected, so nothing can hide.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")
STATE = os.path.join(HERE, "run", "state.json")
NODE_BINS = ("guardian", "sentry", "warden")
# Merged system: launch the ONE merged program (only HOW the system starts changed),
# and widen the orphan scan to greeting-control's workers and the merge helpers.
MERGED_MAIN = os.path.join(HERE, "..", "main.py")
MERGED_BUILD = os.path.normpath(os.path.join(HERE, "..", "build"))
GC_WORKERS = ("inspector.pl", "auditor.js")


class Run:
    def __init__(self, *extra, preexec_fn=None):
        self.p = subprocess.Popen(
            [sys.executable, "-u", MERGED_MAIN, "--plain", *extra],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, cwd=HERE,
            preexec_fn=preexec_fn,
        )
        self.lines = []
        self.cv = threading.Condition()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for raw in self.p.stdout:
            with self.cv:
                self.lines.append((time.monotonic(), raw.rstrip("\n")))
                self.cv.notify_all()
        with self.cv:
            self.cv.notify_all()

    def mark(self):
        with self.cv:
            return len(self.lines)

    def wait_for(self, pattern, timeout, since=0):
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout
        i = since
        with self.cv:
            while True:
                while i < len(self.lines):
                    t, line = self.lines[i]
                    if rx.search(line):
                        return i, t, line
                    i += 1
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                self.cv.wait(min(left, 0.1))

    def find_all(self, pattern, since=0, until=None):
        rx = re.compile(pattern)
        with self.cv:
            return [ln for _, ln in self.lines[since:until] if rx.search(ln)]

    def state(self):
        for _ in range(50):
            try:
                with open(STATE) as f:
                    st = json.load(f)
                if st.get("main_pid") == self.p.pid and st.get("running"):
                    return st
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        raise RuntimeError("state.json never appeared for this run")

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGINT)
            try:
                self.p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()


def mesh_processes():
    """Every live process on this machine running a hello-mesh node binary."""
    found = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/cmdline", "rb") as f:
                argv = [a.decode(errors="replace") for a in f.read().split(b"\0")]
                cmd = argv[0]
            with open(f"/proc/{d}/stat") as f:
                zombie = f.read().split(") ", 1)[1].split()[0] == "Z"
        except (OSError, IndexError):
            continue
        if not zombie and cmd.startswith(BUILD) and os.path.basename(cmd) in NODE_BINS:
            found.append((int(d), os.path.basename(cmd)))
        elif not zombie and len(argv) > 1 and os.path.basename(argv[1]) in GC_WORKERS:
            found.append((int(d), os.path.basename(argv[1])))
        elif not zombie and cmd.startswith(MERGED_BUILD):
            found.append((int(d), os.path.basename(cmd)))
    return found


def wait_no_orphans(timeout):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if not mesh_processes():
            return True, time.monotonic() - t0
        time.sleep(0.01)
    return False, timeout


RESULTS = []


def record(name, ok, detail):
    RESULTS.append((name, ok, detail))
    mark = "\x1b[32mPASS\x1b[0m" if ok and sys.stdout.isatty() else ("PASS" if ok else "FAIL")
    if not ok and sys.stdout.isatty():
        mark = "\x1b[31mFAIL\x1b[0m"
    print(f"  [{mark}] {name}: {detail}", flush=True)


def ms(a, b):
    return f"{(b - a) * 1000:.0f} ms"


def ceremonies(run):
    return len(run.find_all(r"CERTIFICATION CEREMONY #"))


def observers(run, pattern, since):
    """Distinct mesh nodes that independently logged an event matching pattern."""
    return sorted({m.group(1) for ln in run.find_all(pattern, since)
                   for m in [re.match(r"^\[\s*[\d.]+\] EVENT (\w+):", ln)] if m})


# ---------------------------------------------------------------------------
def t_happy(run):
    r = run.wait_for(r"^GREETING: Hello, World!$", 180)
    record("1. happy path", bool(r), "greeting shown only after unanimous consent"
           if r and run.find_all(r"UNANIMOUS CONSENT", 0, r[0]) else "never greeted")
    return bool(r)


def t_kill_node(run, node="c"):
    st = run.state()
    before = ceremonies(run)
    m = run.mark()
    t0 = time.monotonic()
    os.kill(st["nodes"][node]["pid"], signal.SIGKILL)
    r = run.wait_for(rf"^WITHHELD: .*(^|\s){node}\[process exited", 3, m)
    leaked = run.find_all(r"^GREETING", m, r[0] if r else None)
    ok = bool(r) and not leaked
    record(f"2. kill -9 '{node}' mid-run", ok,
           f"greeting withheld in {ms(t0, r[1])}, Python named '{node}': {r[2][:90]}…" if ok else "no veto / greeting leaked")
    rec = run.wait_for(r"^GREETING: Hello, World!$", 30, r[0] if r else m)
    record("   …self-healing", bool(rec) and ceremonies(run) == before + 1,
           f"one recovery ceremony, greeting back {ms(t0, rec[1])} after the kill" if rec else "never recovered")


def t_tamper(run, node="rs"):
    st = run.state()
    m = run.mark()
    t0 = time.monotonic()
    os.kill(st["nodes"][node]["pid"], signal.SIGUSR1)
    r = run.wait_for(r"^WITHHELD: ", 3, m)
    time.sleep(0.6)
    obs = observers(run, rf"EVENT \w+: {node} is TAMPERED", m)
    selfaudit = run.find_all(rf"EVENT {node}: CONSENT WITHDRAWN: SELF", m)
    ok = bool(r) and len(obs) >= 3
    record(f"3. tamper '{node}' (bit flip in its memory)", ok,
           f"withheld in {ms(t0, r[1])}; independently flagged TAMPERED by {obs}; "
           f"{node}'s own self-audit {'ALSO caught it' if selfaudit else 'did not report'}" if r else "no veto")
    rec = run.wait_for(r"^GREETING: Hello, World!$", 30, r[0] if r else m)
    record("   …self-healing", bool(rec), f"greeting back {ms(t0, rec[1])} after the tamper" if rec else "never recovered")


def t_liar(run, node="go"):
    st = run.state()
    m = run.mark()
    t0 = time.monotonic()
    os.kill(st["nodes"][node]["pid"], signal.SIGUSR2)
    r = run.wait_for(r"^WITHHELD: ", 3, m)
    time.sleep(0.6)
    obs = observers(run, rf"EVENT \w+: {node} is TAMPERED \(share-bytes\)", m)
    confessed = run.find_all(rf"EVENT {node}: CONSENT WITHDRAWN", m)
    ok = bool(r) and len(obs) >= 3 and not confessed
    record(f"+  compromised liar '{node}' (corrupt + lies about it)", ok,
           f"withheld in {ms(t0, r[1])}; liar never confessed; peers {obs} caught it by hashing the bytes it sent"
           if r else "no veto")
    rec = run.wait_for(r"^GREETING: Hello, World!$", 30, r[0] if r else m)
    record("   …self-healing", bool(rec), f"greeting back {ms(t0, rec[1])}" if rec else "never recovered")


def t_tamper_py(run):
    m = run.mark()
    t0 = time.monotonic()
    os.kill(run.p.pid, signal.SIGUSR1)
    r = run.wait_for(r"^WITHHELD: ", 3, m)
    time.sleep(0.6)
    obs = observers(run, r"EVENT \w+: py is TAMPERED", m)
    ok = bool(r) and len(obs) >= 2
    record("+  tamper the Python UI's own share", ok,
           f"withheld in {ms(t0, r[1])}; the OTHER languages {obs} flagged Python itself" if r else "no veto")
    rec = run.wait_for(r"^GREETING: Hello, World!$", 30, r[0] if r else m)
    record("   …self-healing", bool(rec), f"greeting back {ms(t0, rec[1])}" if rec else "never recovered")


def t_freeze(run, node="rs"):
    st = run.state()
    before = ceremonies(run)
    m = run.mark()
    t0 = time.monotonic()
    os.kill(st["nodes"][node]["pid"], signal.SIGSTOP)
    r = run.wait_for(rf"^WITHHELD: .*(^|\s){node}\[silent", 3, m)
    time.sleep(max(0, 3.0 - (time.monotonic() - t0)))
    os.kill(st["nodes"][node]["pid"], signal.SIGCONT)
    blk = run.wait_for(rf"EVENT {node}: I blacked out", 5, m)
    rec = run.wait_for(r"^GREETING: Hello, World!$", 12, r[0] if r else m)
    ok = bool(r) and bool(blk) and bool(rec) and ceremonies(run) == before
    record(f"+  freeze '{node}' 3s (SIGSTOP), then thaw", ok,
           f"withheld in {ms(t0, r[1])}; on thaw {node} realised the blackout was its own; "
           f"mesh re-certified WITHOUT a ceremony, greeting back {ms(t0, rec[1])}" if ok else
           f"veto={bool(r)} blackout={bool(blk)} recovered={bool(rec)} ceremonies {before}->{ceremonies(run)}")


def t_forge(run):
    st = run.state()
    before = ceremonies(run)
    m = run.mark()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    body = "|".join(["HB1", str(st["epoch"]), "rs", str(10 ** 12), "1", "0" * 64, "0" * 64, "1", "00" * 13, "py=OK", "OK"])
    t0 = time.monotonic()
    for name, node in st["nodes"].items():
        if name != "rs":
            s.sendto((body + "|" + secrets.token_hex(32)).encode(), ("127.0.0.1", node["port"]))
    r = run.wait_for(r"^WITHHELD: ", 3, m)
    time.sleep(0.5)
    obs = observers(run, r"FORGED packet claiming to be 'rs'", m)
    rec = run.wait_for(r"^GREETING: Hello, World!$", 12, r[0] if r else m)
    ok = bool(r) and len(obs) >= 3 and bool(rec) and ceremonies(run) == before
    record("+  forged heartbeat impersonating 'rs'", ok,
           f"withheld in {ms(t0, r[1])}; HMAC rejected by {obs}; alarm expired, greeting back {ms(t0, rec[1])}, no ceremony"
           if ok else f"veto={bool(r)} observers={obs} recovered={bool(rec)}")


def t_ctrlc(run, label="5. Ctrl-C"):
    t0 = time.monotonic()
    run.p.send_signal(signal.SIGINT)
    try:
        rc = run.p.wait(timeout=8)
    except subprocess.TimeoutExpired:
        rc = None
    t1 = time.monotonic()
    clean, _ = wait_no_orphans(2)
    ok = rc is not None and clean
    record(label, ok, f"UI exited (code {rc}) in {ms(t0, t1)}; /proc scan: zero hello-mesh processes remain"
           if ok else f"rc={rc} orphans={mesh_processes()}")


def t_killpy():
    run = Run()
    if not run.wait_for(r"^GREETING: Hello, World!$", 60):
        record("4. kill -9 the Python UI", False, "never greeted")
        run.stop()
        return
    n = len(run.state()["nodes"]) - 1
    t0 = time.monotonic()
    run.p.send_signal(signal.SIGKILL)
    run.p.wait()
    clean, dt = wait_no_orphans(5)
    record("4. kill -9 the Python UI", clean,
           f"all {n} child nodes gone {dt * 1000:.0f} ms after SIGKILL (kernel PDEATHSIG); /proc scan clean"
           if clean else f"ORPHANS: {mesh_processes()}")


def t_double_ctrlc():
    run = Run()
    if not run.wait_for(r"^GREETING: Hello, World!$", 60):
        record("+  double Ctrl-C vs. frozen nodes", False, "never greeted")
        run.stop()
        return
    st = run.state()
    for name, node in st["nodes"].items():
        if name != "py":
            os.kill(node["pid"], signal.SIGSTOP)  # they can't even hear SHUTDOWN now
    t0 = time.monotonic()
    run.p.send_signal(signal.SIGINT)
    time.sleep(0.15)
    run.p.send_signal(signal.SIGINT)
    try:
        rc = run.p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        rc = None
    t1 = time.monotonic()
    clean, _ = wait_no_orphans(2)
    record("+  double Ctrl-C with every node frozen", rc is not None and clean and t1 - t0 < 1.5,
           f"second Ctrl-C skipped the orderly wait; exited in {ms(t0, t1)}, frozen nodes SIGKILLed, zero orphans"
           if clean else f"rc={rc} orphans={mesh_processes()}")


def t_ctrlc_mid_ceremony():
    run = Run()
    if not run.wait_for(r"^GREETING: Hello, World!$", 60):
        record("+  Ctrl-C in the middle of a recovery ceremony", False, "never greeted")
        run.stop()
        return
    m = run.mark()
    os.kill(run.state()["nodes"]["rs"]["pid"], signal.SIGKILL)
    r = run.wait_for(r"CERTIFICATION CEREMONY #2", 15, m)
    t0 = time.monotonic()
    run.p.send_signal(signal.SIGINT)
    try:
        rc = run.p.wait(timeout=8)
    except subprocess.TimeoutExpired:
        rc = None
    clean, _ = wait_no_orphans(2)
    record("+  Ctrl-C in the middle of a recovery ceremony", bool(r) and rc is not None and clean,
           f"interrupted ceremony #2, exited in {ms(t0, time.monotonic())}, zero orphans (old or new epoch)"
           if clean else f"rc={rc} orphans={mesh_processes()}")


def t_ctrlc_inherited_ignore():
    """Shells start background jobs with SIGINT ignored. Ctrl-C must still work."""
    run = Run(preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))
    if not run.wait_for(r"^GREETING: Hello, World!$", 60):
        record("+  Ctrl-C when launched with SIGINT ignored", False, "never greeted")
        run.stop()
        return
    t0 = time.monotonic()
    run.p.send_signal(signal.SIGINT)
    try:
        rc = run.p.wait(timeout=8)
    except subprocess.TimeoutExpired:
        rc = None
        run.p.kill()
        run.p.wait()
    clean, _ = wait_no_orphans(3)
    record("+  Ctrl-C when launched with SIGINT ignored", rc == 130 and clean,
           f"handler installed regardless of inherited SIG_IGN; exited {rc} in {ms(t0, time.monotonic())}, zero orphans"
           if rc == 130 and clean else f"rc={rc} orphans={mesh_processes()}")


def t_lockdown():
    run = Run("--budget", "1")
    if not run.wait_for(r"^GREETING: Hello, World!$", 60):
        record("+  recovery budget exhaustion", False, "never greeted")
        run.stop()
        return
    os.kill(run.state()["nodes"]["c"]["pid"], signal.SIGKILL)
    m = run.mark()
    rec = run.wait_for(r"^GREETING: Hello, World!$", 30, m)
    time.sleep(0.5)
    m2 = run.mark()
    os.kill(run.state()["nodes"]["c"]["pid"], signal.SIGKILL)
    lock = run.wait_for(r"LOCKDOWN", 15, m2)
    time.sleep(6)
    no_more = ceremonies(run) == 2 and not run.find_all(r"^GREETING", m2)
    alive = run.p.poll() is None
    t0 = time.monotonic()
    run.p.send_signal(signal.SIGINT)
    try:
        rc = run.p.wait(timeout=8)
    except subprocess.TimeoutExpired:
        rc = None
    clean, _ = wait_no_orphans(2)
    ok = bool(rec) and bool(lock) and no_more and alive and rc is not None and clean
    record("+  recovery budget exhaustion (--budget 1)", ok,
           f"1st kill recovered; 2nd kill → LOCKDOWN, no further respawns, still responsive, "
           f"Ctrl-C exited in {ms(t0, time.monotonic())}, zero orphans" if ok else
           f"recovered={bool(rec)} lockdown={bool(lock)} no_more={no_more} alive={alive} rc={rc} clean={clean}")


def main():
    quick = "--quick" in sys.argv
    print("hello-mesh gauntlet" + (" (quick)" if quick else ""), flush=True)
    stray = mesh_processes()
    if stray:
        print(f"refusing to start: stray mesh processes already running: {stray}")
        return 2

    run = Run("--budget", "10")  # this run deliberately triggers 4 recovery ceremonies
    try:
        if not t_happy(run):
            print("".join(ln + "\n" for _, ln in run.lines[-40:]))
            return 1
        time.sleep(1)
        t_kill_node(run, "c")
        time.sleep(1)
        t_tamper(run, "rs")
        if not quick:
            time.sleep(1)
            t_liar(run, "go" if "go" in run.state()["nodes"] else "c")
            time.sleep(1)
            t_tamper_py(run)
            time.sleep(1)
            t_freeze(run, "rs")
            time.sleep(1)
            t_forge(run)
        time.sleep(1)
        t_ctrlc(run, "5. Ctrl-C (orderly)")
    finally:
        run.stop()

    t_killpy()
    if not quick:
        t_double_ctrlc()
        t_ctrlc_mid_ceremony()
        t_ctrlc_inherited_ignore()
        t_lockdown()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} checks passed.", flush=True)
    os.makedirs(os.path.join(HERE, "run"), exist_ok=True)
    with open(os.path.join(HERE, "run", "gauntlet-report.txt"), "w") as f:
        for name, ok, detail in RESULTS:
            f.write(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}\n")
        f.write(f"\n{passed}/{len(RESULTS)} checks passed.\n")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
