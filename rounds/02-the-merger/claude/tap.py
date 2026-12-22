#!/usr/bin/env python3
"""
tap.py: watch the merged system's three protocols live on the wire.

    python3 tap.py                  every frame the merged Python node sends or receives (HB1, HG1, XM1)
    python3 tap.py --proto XM1      one protocol only (HB1, HG1 or XM1)
    python3 tap.py --count 20       stop after N frames
    python3 tap.py --summary 3      listen 3 seconds, then print per-protocol, per-link counts (the proof);
                                    exits 0 only if all three protocols were seen in both directions
    python3 tap.py --strace NODE    the raw wire of ANY node (py rs c go pl js), e.g. `--strace pl` shows the
                                    Perl<->Node.js HG1 link and Perl's XM1 frames, which never touch Python.
                                    Needs strace and ptrace permission (sudo, or kernel.yama.ptrace_scope=0).

The built-in tap needs no privileges: the merged Python process serves its own traffic on
runtime/tap.sock while it runs.
"""
import argparse
import collections
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SOCK = os.path.join(HERE, "runtime", "tap.sock")
STATE = os.path.join(HERE, "hello-mesh", "run", "state.json")
COLOR = {"HB1": "33", "HG1": "36", "XM1": "35"}


def paint(proto, line):
    return f"\x1b[{COLOR.get(proto, '0')}m{line}\x1b[0m" if sys.stdout.isatty() else line


def stream():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(SOCK)
    except OSError:
        sys.exit("No tap at runtime/tap.sock. Is the merged system running? (python3 main.py)")
    buf = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            return
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield line.decode("latin1")


def strace(node):
    if not shutil.which("strace"):
        sys.exit("strace is not installed. (apt-get install strace)")
    try:
        st = json.load(open(STATE))
        pid = st["nodes"][node]["pid"]
    except (OSError, KeyError, ValueError):
        sys.exit(f"No running node {node!r} in {STATE}")
    print(f"strace on {node} (pid {pid}): every protocol frame it writes. Ctrl-C to stop.", flush=True)
    p = subprocess.Popen(["strace", "-f", "-qq", "-s", "600", "-e", "trace=sendto,sendmsg,write", "-p", str(pid)],
                         stderr=subprocess.PIPE, text=True, errors="replace")
    rx = re.compile(r'"((?:HB1\||XM1\||HG1 )[^"]*)"')
    try:
        for line in p.stderr:
            m = rx.search(line)
            if m:
                frame = m.group(1).encode().decode("unicode_escape")
                proto = frame[:3]
                print(paint(proto, f"{proto} {node}-> {frame}"), flush=True)
            elif "Operation not permitted" in line:
                print(line.strip(), file=sys.stderr)
    except KeyboardInterrupt:
        p.terminate()


def main():
    ap = argparse.ArgumentParser(description="Live tap of HB1, HG1 and XM1 in the merged system.")
    ap.add_argument("--proto", choices=("HB1", "HG1", "XM1"))
    ap.add_argument("--count", type=int, default=0)
    ap.add_argument("--summary", type=float, default=0)
    ap.add_argument("--strace", metavar="NODE")
    a = ap.parse_args()
    if a.strace:
        return strace(a.strace)
    seen = collections.Counter()
    t0, n = time.monotonic(), 0
    try:
        for line in stream():
            parts = line.split(" ", 3)
            if len(parts) < 4:
                continue
            _, proto, link, frame = parts
            if a.proto and proto != a.proto:
                continue
            if a.summary:
                seen[(proto, link)] += 1
                if time.monotonic() - t0 >= a.summary:
                    break
                continue
            print(paint(proto, f"{proto} {link:<10} {frame}"), flush=True)
            n += 1
            if a.count and n >= a.count:
                break
    except KeyboardInterrupt:
        pass
    if a.summary:
        print(f"frames seen by the merged Python node in {a.summary:g}s:")
        for (proto, link), c in sorted(seen.items()):
            print(f"  {proto}  {link:<12} {c:5d}")
        live = {p: any(k[0] == p and "<-" in k[1] for k in seen) and any(k[0] == p and "->" in k[1] for k in seen)
                for p in ("HB1", "HG1", "XM1")}
        print("protocols live in both directions: " + "  ".join(f"{p} {'yes' if ok else 'NO'}" for p, ok in live.items()))
        return 0 if all(live.values()) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
