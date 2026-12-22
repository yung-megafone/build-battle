#!/usr/bin/env python3
"""Flight director for a three-voter, continuously leased greeting."""
import signal

RUNNING = True


def stop(_signum, _frame):
    global RUNNING
    RUNNING = False


# Record shutdown even during imports, before there is an event loop.
if __name__ == "__main__":
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)

import argparse
import asyncio
import collections
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
NAMES = ("Python", "Perl", "Node.js")
SPECIMEN = b"Hello, World!"
PIN = "dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f"
PERIOD, DEADLINE, DISPLAY_LEASE = 120, 600, 260  # monotonic milliseconds
REASON = {
    "G": "verified", "W": "awaiting first heartbeat", "L": "heartbeat deadline exceeded",
    "X": "peer socket closed", "F": "invalid heartbeat frame", "S": "invalid sequence or clock",
    "B": "payload bytes differ from flight copy", "H": "SHA-256 claim failed independent check",
    "R": "payload missing, unreadable or oversized", "A": "return receipt missing or expired",
}
# Merged system only: a live protocol tap, TAP(proto, direction, link, frame). None = off.
TAP = None
FRAME = re.compile(rb"HG1 ([012]) ([1-9][0-9]{0,14}) ([0-9]{1,15}) (!|-|(?:[0-9a-f]{2}){1,64}) ([0-9a-f]{64}) ([GWLXFSBHRA]{3}) ([0-9]{1,15}) ([0-9]{1,15}) ([0-9]{1,15})")


def now():
    return time.monotonic_ns() // 1_000_000


def read_sample(fd):
    try:
        raw = os.pread(fd, 65, 0)
        if len(raw) <= 64:
            return raw
    except OSError:
        pass
    return None


def checksum(raw):
    return hashlib.sha256(raw if raw is not None else b"").hexdigest()


def inspect_sample(raw, claim):
    if raw is None:
        return "R"
    actual = checksum(raw)
    if claim != actual:
        return "H"
    if raw != SPECIMEN:
        return "B"
    return "G" if actual == PIN else "H"


class Peer:
    def __init__(self, index, sock):
        self.index, self.sock = index, sock
        self.born = now()
        self.seq = self.stamp = 0
        self.raw = self.claim = self.votes = self.acks = None
        self.fault = "W"

    def receive(self):
        if self.fault == "X":
            return
        try:
            frame = self.sock.recv(1024)
        except BlockingIOError:
            return
        except OSError:
            frame = b""
        if not frame:
            self.fault = "X"
            return
        if TAP is not None:
            TAP("HG1", "in", NAMES[self.index], frame)
        match = FRAME.fullmatch(frame)
        if not match or int(match[1]) != self.index:
            self.fault = "F"
            return
        seq, stamp = int(match[2]), int(match[3])
        if seq <= self.seq or stamp < self.stamp or stamp > now():
            self.fault = "S"
            return
        token = match[4].decode()
        self.raw = None if token == "!" else bytes.fromhex("" if token == "-" else token)
        self.claim, self.votes = match[5].decode(), match[6].decode()
        self.acks = [int(x) for x in match.groups()[6:]]
        self.seq, self.stamp, self.fault = seq, stamp, None

    def verdict(self, stamp, issued):
        if self.fault == "W" and stamp - self.born >= DEADLINE:
            return "L"
        if self.fault:
            return self.fault
        if stamp - self.stamp >= DEADLINE:
            return "L"
        status = inspect_sample(self.raw, self.claim)
        if status != "G":
            return status
        echo = issued.get(self.acks[0])
        return "G" if echo is not None and stamp - echo < DEADLINE else "A"


class Mission:
    def __init__(self, own_fd, links, children, printer=None, gate=None):
        # Merged system only: `printer` routes the flight recorder into the shared event feed;
        # `gate` adds the other mesh's consent, so the greeting needs BOTH meshes.
        self.printer = printer
        self.gate = gate
        self.display_open = False
        self.fd = own_fd
        self.peers = {i: Peer(i, s) for i, s in links.items()}
        self.children = children
        self.issued = collections.OrderedDict()
        self.seq = self.last_send = 0
        self.signature = None
        self.baseline = [0, 0, 0]
        self.rounds = 0
        self.open = False
        self.log = collections.deque(maxlen=60)
        self.log_id = 0
        self.started = now()
        self.last_report = self.started
        self.faults = {}
        self.revision = 0
        self.changed = asyncio.Event()
        self.data = {}
        self.exit_status = {}
        self.audit_count = 0
        self.hold_start = self.started

    def note(self, level, message):
        self.log_id += 1
        age = (now() - self.started) / 1000
        self.log.append([self.log_id, round(age, 2), level, message])
        if self.printer is not None:
            self.printer(level, message, age)
        else:
            print(f"[T+{age:07.2f}] {level:8s} {message}", flush=True)

    def step(self):
        self.audit_count += 1
        for peer in self.peers.values():
            peer.receive()
        stamp = now()
        raw = read_sample(self.fd)
        claim = checksum(raw)
        local = inspect_sample(raw, claim)
        votes = [local] + [p.verdict(stamp, self.issued) for p in self.peers.values()]
        acks = [0] + [p.seq for p in self.peers.values()]
        for i, child in self.children.items():
            code = child.poll()
            if code is not None:
                votes[i] = "X"
                self.exit_status[i] = code
        signature = (raw, tuple(votes))
        if signature != self.signature or stamp - self.last_send >= PERIOD:
            self.seq += 1
            self.issued[self.seq] = stamp
            while self.issued and stamp - next(iter(self.issued.values())) >= DEADLINE:
                self.issued.popitem(last=False)
            token = "!" if raw is None else raw.hex() or "-"
            frame = f"HG1 0 {self.seq} {stamp} {token} {claim} {''.join(votes)} 0 {acks[1]} {acks[2]}".encode()
            for peer in self.peers.values():
                try:
                    peer.sock.send(frame)
                    if TAP is not None:
                        TAP("HG1", "out", NAMES[peer.index], frame)
                except BlockingIOError:
                    pass  # Bounded queues. The outstanding receipt will expire.
                except OSError:
                    peer.fault = "X"
                    votes[peer.index] = "X"
            self.signature, self.last_send = signature, stamp

        rows = ["".join(votes)] + [
            p.votes if not p.fault and stamp - p.stamp < DEADLINE else None
            for p in self.peers.values()
        ]
        faults = {}
        for voter, row in enumerate(rows):
            if row is None:
                continue
            for subject, code in enumerate(row):
                if code != "G":
                    reason = REASON[code]
                    if voter == 0 and subject in self.exit_status:
                        rc = self.exit_status[subject]
                        reason += f" (signal {-rc})" if rc < 0 else f" (exit {rc})"
                    faults[voter, subject] = reason

        sequences = [self.seq, *acks[1:]]
        previous_rounds, was_open = self.rounds, self.open
        if faults or any(row is None for row in rows):
            self.rounds = 0
            self.baseline = sequences
        elif all(a > b for a, b in zip(sequences, self.baseline)):
            self.rounds = min(self.rounds + 1, 3)
            self.baseline = sequences
        self.open = self.rounds == 3
        if was_open and not self.open:
            self.hold_start = stamp
            self.note("HOLD", "Display interlock tripped. Returning the exclamation mark to custody.")
        for edge, reason in faults.items():
            if self.faults.get(edge) != reason:
                voter, subject = edge
                self.note("VETO", f"{NAMES[voter]} vetoes {NAMES[subject]}: {reason}.")
        if self.rounds > previous_rounds:
            self.note("ROLLCALL", f"Unanimous round {self.rounds}/3. All six return paths accounted for.")
        if self.open and not was_open:
            self.note("GRANTED", "Thirteen bytes cleared for public appearance. Start checking again.")
        if stamp - self.last_report >= 2500:
            if self.open:
                phrases = ("Comma present. Comma also present in the independent comma inventory.",
                           "The checksum of the evidence agrees with the evidence about the checksum.",
                           "All six receipts arrived. I have retained the receipts for the receipts.")
                phrase = phrases[(int((stamp - self.started) / 2500) - 1) % len(phrases)]
                self.note("AUDIT", f"{'/'.join(map(str, sequences))} pulses. {phrase}")
            else:
                seconds = (stamp - self.hold_start) // 1000
                holds = ("Please put the comma back in its tray.",
                         "Open the binder marked WHAT IF SOMEONE SAYS SOMETHING.",
                         "Emergency silence committee in session. Minutes will be taken quietly.")
                self.note("HOLD", f"{seconds}s on hold. {holds[min(seconds // 4, 2)]}")
            self.last_report = stamp

        self.faults = faults
        self.valid_until = min([stamp + DISPLAY_LEASE] + [
            min(p.stamp, self.issued.get(p.acks[0], 0)) + DEADLINE
            for p in self.peers.values() if p.acks
        ])
        old = self.data
        self.data = dict(
            phase="CLEARED" if self.open else "HOLD" if faults else "ROLL CALL",
            rounds=self.rounds, rows=rows, seq=sequences, checks=self.audit_count,
            pids=[os.getpid(), *(c.pid for c in self.children.values())],
            payload=raw.decode("ascii") if self.open else None,
            faults=[f"{NAMES[a]} vetoes {NAMES[b]}: {reason}" for (a, b), reason in faults.items()],
        )
        if self.gate is not None:
            extra = self.gate(raw, self.open, stamp)
            self.data["payload"] = extra["payload"]
            self.data["faults"] = self.data["faults"] + extra["faults"]
            self.data["cross"], self.data["mesh"] = extra["cross"], extra["mesh"]
            if self.data["payload"] is None:
                self.data["phase"] = "HOLD" if self.data["faults"] or self.open else "ROLL CALL"
            self.valid_until = min(self.valid_until, extra["lease_until"])
        self.display_open = self.data["payload"] is not None
        if any(old.get(k) != self.data[k] for k in ("phase", "rounds", "rows", "seq", "faults")):
            self.revision += 1
            self.changed.set()
            self.changed = asyncio.Event()

    def snapshot(self):
        data = dict(self.data)
        remaining = max(0, self.valid_until - now()) if self.display_open else 0
        if remaining == 0:
            data["payload"] = None
            if self.display_open:
                data["phase"] = "HOLD"
        return dict(data, revision=self.revision, lease_ms=remaining, logs=list(self.log))


async def serve_client(reader, writer, mission, page):
    try:
        header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
        method, target, _ = header.split(b"\r\n", 1)[0].decode("ascii").split()
        url = urlsplit(target)
        status, kind = "200 OK", "text/plain"
        if method != "GET":
            status, body = "405 Method Not Allowed", b"GET only"
        elif url.path == "/":
            body, kind = page, "text/html; charset=utf-8"
        elif url.path == "/state":
            # Park until a new report or 85 ms. The browser anchors its lease
            # at request *start*, so time spent in transit cannot extend a grant.
            if url.query == f"after={mission.revision}":
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(mission.changed.wait(), 0.085)
            body = json.dumps(mission.snapshot(), separators=(",", ":")).encode()
            kind = "application/json"
        else:
            status, body = "404 Not Found", b"No such instrument"
        writer.write((f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n"
                      f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n"
                      "X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n").encode() + body)
        await asyncio.wait_for(writer.drain(), 0.5)
    except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        writer.close()


def spawn_workers(sockets, fds, children):
    # Single-threaded launcher. Arm the kernel before exec, then close the
    # fork/prctl race by checking the parent's identity after prctl succeeds.
    parent = os.getpid()
    prctl = ctypes.CDLL(None, use_errno=True).prctl

    def tether():
        if prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(125)

    for i, (runtime, source) in enumerate((("perl", "inspector.pl"), ("node", "auditor.js")), 1):
        if not RUNNING:
            return
        links = [sock.fileno() for sock in sockets[i].values()]
        args = [runtime, str(HERE / source), str(fds[i]), *map(str, links)]
        children[i] = subprocess.Popen(args, pass_fds=(*links, fds[i]), preexec_fn=tether,
                                       stdin=subprocess.DEVNULL, start_new_session=True)


async def run(port):
    page = (HERE / "panel.html").read_bytes()
    sockets = [dict() for _ in NAMES]
    fds, children = [], {}
    server = None
    try:
        for i, name in enumerate(NAMES):
            fd = os.memfd_create("flight-copy-" + name, os.MFD_CLOEXEC)
            fds.append(fd)
            os.write(fd, SPECIMEN)
            for j in range(i):
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                a.setblocking(False)
                b.setblocking(False)
                sockets[j][i], sockets[i][j] = a, b
        spawn_workers(sockets, fds, children)
        if not RUNNING:
            return
        pids = [os.getpid(), *(c.pid for c in children.values())]
        paths = [f"/proc/{pid}/fd/{fd}" for pid, fd in zip(pids, fds)]
        for fd in fds[1:]:
            os.close(fd)
        del fds[1:]
        for row in sockets[1:]:
            for sock in row.values():
                sock.close()
        mission = Mission(fds[0], sockets[0], children)
        mission.note("PREFLIGHT", "One comma. Two words. Three independent reasons to lose sleep.")
        for name, pid, path in zip(NAMES, pids, paths):
            mission.note("MANIFEST", f"{name:<7} PID={pid}  payload={path}")
        print("Drill variables for a second shell:", flush=True)
        print(" ".join(f"{label}_PID={pid} {label}_COPY={path}"
                       for label, pid, path in zip(("PY", "PERL", "NODE"), pids, paths)), flush=True)
        mission.step()
        server = await asyncio.start_server(lambda r, w: serve_client(r, w, mission, page),
                                            "127.0.0.1", port, limit=4096)
        actual_port = server.sockets[0].getsockname()[1]
        print(f"DISPLAY http://127.0.0.1:{actual_port}/  |  Ctrl-C ends the mission.", flush=True)
        next_tick = time.monotonic()
        while RUNNING:
            mission.step()
            next_tick = max(next_tick + 0.015, time.monotonic())
            await asyncio.sleep(max(0, next_tick - time.monotonic()))
    finally:
        if server:
            server.close()
            await server.wait_closed()
        for row in sockets:
            for s in row.values():
                s.close()
        for fd in fds:
            os.close(fd)
        for c in children.values():
            if c.poll() is None:
                c.terminate()
        for c in children.values():
            try:
                c.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                c.kill()
                c.wait()
        if children:
            print("STAND DOWN  Workers reaped. Punctuation secured.", flush=True)


def main():
    if not RUNNING:
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0, help="loopback HTTP port (default: an unused port)")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("port must be 0..65535")
    if sys.platform != "linux" or not hasattr(os, "memfd_create"):
        sys.exit("Launch hold: Linux and Python 3.8+ with memfd support are required. Run ./run.")
    if not shutil.which("node") or not shutil.which("perl"):
        sys.exit("Launch hold: a flight runtime is missing. Run ./run for installation commands.")
    try:
        asyncio.run(run(args.port))
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        sys.exit(f"Launch hold: {exc}")


if __name__ == "__main__":
    main()
