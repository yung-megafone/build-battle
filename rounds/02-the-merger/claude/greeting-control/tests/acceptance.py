#!/usr/bin/env python3
"""End-to-end drills against real Linux processes. Uses only Python's standard library."""
import contextlib
import ctypes
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import signal
import subprocess
import tempfile
import termios
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
# Merged system: launch the ONE merged program through greeting-control's launcher
# contract (flight log, exit status 0 on signals). Only HOW the system starts changed.
LAUNCHER = ROOT.parent / "run"
ORIGINAL = b"Hello, World!"
NAMES = ("Python", "Perl", "Node.js")
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def until(check, label, timeout=4):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        result = check()
        if result:
            return result
        time.sleep(0.01)
    raise AssertionError(f"Timed out waiting for {label}")


def pid_gone(pid):
    # When Python is killed, this harness adopts its workers as a test init.
    # WNOHANG can reap only an already-exited process.
    with contextlib.suppress(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)
    return not Path(f"/proc/{pid}").exists()


def children_of(parent):
    found = set()
    for entry in Path("/proc").glob("[0-9]*/stat"):
        try:
            tail = entry.read_text().rpartition(") ")[2]
            if int(tail.split()[1]) == parent:
                found.add(int(entry.parent.name))
        except (OSError, IndexError, ValueError):
            continue
    return found


class Flight:
    def __init__(self, tty=False):
        self.output = tempfile.TemporaryFile()
        self.handles = []
        setup = {}
        if tty:
            master, slave = pty.openpty()
            self.handles = [master, slave]

            def controlling_tty():
                os.setsid()
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)

            setup.update(stdin=slave, preexec_fn=controlling_tty)
        self.proc = subprocess.Popen([str(LAUNCHER)], stdout=self.output,
                                     stderr=subprocess.STDOUT, **setup)
        self.workers = []
        self.url = None

    def log(self):
        return os.pread(self.output.fileno(), 1000000, 0).decode(errors="replace")

    def ready(self):
        match = until(lambda: re.search(r"DISPLAY (http://[^ ]+)/", self.log()), "launch manifest")
        self.url = match[1]
        items = re.findall(r"MANIFEST (\S+)\s+PID=(\d+)  payload=(\S+)", self.log())
        assert [i[0] for i in items] == list(NAMES), items
        self.pids = [int(i[1]) for i in items]
        self.paths = [Path(i[2]) for i in items]
        self.workers = self.pids[1:]
        assert self.proc.pid == self.pids[0], "launcher failed to preserve entry PID"
        return self

    def state(self):
        with HTTP.open(self.url + "/state", timeout=1) as r:
            assert r.headers["Cache-Control"] == "no-store"
            return json.load(r)

    def expect(self, predicate, label):
        def check():
            d = self.state()
            if d["payload"] is not None:
                assert d["payload"] == ORIGINAL.decode() and d["rounds"] == 3
                assert d["rows"] == ["GGG"] * 3 and d["lease_ms"] > 0
            return d if predicate(d) else None
        return until(check, label)

    def clear(self):
        return self.expect(lambda d: d["payload"] == ORIGINAL.decode(), "three unanimous rounds")

    def stop(self, sig):
        self.proc.send_signal(sig)
        self.proc.wait(timeout=2)
        for pid in self.workers:
            until(lambda: pid_gone(pid), f"PID {pid} to disappear", 2)
        assert "Traceback" not in self.log(), self.log()

    def __enter__(self):
        return self

    def __exit__(self, typ, error, tb):
        if self.proc.poll() is None:
            self.stop(signal.SIGTERM)
        for fd in self.handles:
            os.close(fd)
        if typ:
            print(self.log())
        self.output.close()


def drill_mutations():
    with Flight() as f:
        f.ready().clear()
        with HTTP.open(f.url) as r:
            assert ORIGINAL not in r.read(), "page source leaks the payload"
        for i, path in enumerate(f.paths):
            path.write_bytes(b"Jello, World!")
            def all_reject(d):
                return d["payload"] is None and all(row and row[i] == "B" for row in d["rows"])
            d = f.expect(all_reject, "all three independent byte verdicts")
            assert all(any(voter + " vetoes " + NAMES[i] in fault for fault in d["faults"])
                       for voter in NAMES)
            path.write_bytes(ORIGINAL)
            f.clear()
            print(f"PASS  {NAMES[i]} specimen altered, three vetoes, restored")
        for sample in (b"", b"\x00\xff", b"x" * 65):
            f.paths[1].write_bytes(sample)
            code = "R" if len(sample) > 64 else "B"
            f.expect(lambda d: d["payload"] is None and all(r and r[1] == code for r in d["rows"]),
                     "binary/size fault")
            f.paths[1].write_bytes(ORIGINAL)
            f.clear()
        print("PASS  empty, binary, and oversized samples")
        os.kill(f.pids[2], signal.SIGUSR2)
        f.expect(lambda d: d["rows"] == ["GGH", "GGH", "GGG"] and d["payload"] is None,
                 "two independent checksum vetoes with an intact local sample")
        os.kill(f.pids[2], signal.SIGUSR2)
        f.clear()
        print("PASS  false wire digest caught by both other languages")
        for code in ("F", "S", "S"):
            os.kill(f.pids[2], signal.SIGHUP)
            f.expect(lambda d: d["rows"][0][2] == code and d["rows"][1][2] == code
                     and d["payload"] is None, "corrupt frame, replay or future clock")
            time.sleep(0.16)
        os.kill(f.pids[2], signal.SIGHUP)
        f.clear()
        print("PASS  bad protocol version, replay, and future clock")
        os.kill(f.pids[1], signal.SIGUSR1)
        f.expect(lambda d: d["rows"] == ["GGG", "GGA", "GLG"] and d["payload"] is None,
                 "one-way heartbeat failure and reverse receipt failure")
        os.kill(f.pids[1], signal.SIGUSR1)
        f.clear()
        print("PASS  worker-only link failure vetoes a green Python row")
        for i in (1, 2):
            os.kill(f.pids[i], signal.SIGSTOP)
            other = 3 - i
            f.expect(lambda d: d["rows"][0][i] == "L" and d["rows"][other][i] == "L"
                     and d["payload"] is None, "two independent deadline vetoes")
            os.kill(f.pids[i], signal.SIGCONT)
            f.clear()
        print("PASS  both workers frozen and resumed independently")
        assert ORIGINAL.decode() not in f.log()


def drill_deaths():
    for i in (1, 2):
        with Flight() as f:
            f.ready().clear()
            # Merged system: Python also parents the hello-mesh nodes. The original check
            # "Python's children are exactly the surviving worker" becomes "exactly what it
            # was before the kill, minus the killed worker": still no respawn, no extras.
            before = children_of(f.pids[0])
            assert set(f.workers) <= before, before
            os.kill(f.pids[i], signal.SIGKILL)
            other = 3 - i
            f.expect(lambda d: d["rows"][0][i] == "X" and d["rows"][other][i] == "X"
                         and d["payload"] is None and any("signal 9" in s for s in d["faults"]),
                         "two independent exit vetoes")
            time.sleep(0.65)
            assert f.state()["payload"] is None and f.proc.poll() is None
            assert children_of(f.pids[0]) == before - {f.pids[i]}
            assert "Python vetoes " + NAMES[i] in f.log()
            print(f"PASS  {NAMES[i]} killed, named by both survivors, no respawn")

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGKILL):
        with Flight() as f:
            f.ready().clear()
            if sig == signal.SIGKILL:
                for pid in f.workers:
                    os.kill(pid, signal.SIGSTOP)
            f.stop(sig)
            assert f.proc.returncode == (-signal.SIGKILL if sig == signal.SIGKILL else 0)
            print(f"PASS  {sig.name} to Python, both worker PIDs gone")

    for early in (True, False):
        with Flight(tty=True) as f:
            if early:
                # Stop at launch, possibly before the shell execs Python.
                until(lambda: Path(f"/proc/{f.proc.pid}/stat").exists(), "launcher")
            else:
                f.ready().clear()
            os.write(f.handles[0], b"\x03")  # Terminal line discipline delivers SIGINT.
            f.proc.wait(timeout=3)
            for pid in f.workers:
                until(lambda: pid_gone(pid), "Ctrl-C cleanup", 2)
            assert "Traceback" not in f.log()
            print("PASS  terminal Ctrl-C " + ("during bootstrap" if early else "during display"))


if __name__ == "__main__":
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise SystemExit("Tests require Linux child-subreaper support.")
    drill_mutations()
    drill_deaths()
    print("All flight drills passed.")
