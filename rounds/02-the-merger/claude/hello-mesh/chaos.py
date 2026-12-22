#!/usr/bin/env python3
"""
chaos.py — break hello-mesh on purpose, from a second terminal.

    python3 chaos.py status            who's alive, pids, ports
    python3 chaos.py kill   <node>     SIGKILL a node (rs, c, go)            -> veto, then recovery ceremony
    python3 chaos.py term   <node>     SIGTERM a node                        -> veto, then recovery ceremony
    python3 chaos.py tamper <node>     SIGUSR1: flip a bit in its memory     -> self-audit AND peers catch it
    python3 chaos.py lie    <node>     SIGUSR2: corrupt it AND make it lie   -> only its peers can catch it
    python3 chaos.py freeze <node>     SIGSTOP: freeze it                    -> LATE, DEAD, veto
    python3 chaos.py thaw   <node>     SIGCONT: unfreeze it                  -> it notices its own blackout, re-certifies
    python3 chaos.py forge  [as-node]  inject a forged heartbeat (bad HMAC) into every node
    python3 chaos.py ctrlc             SIGINT the UI, then verify every node is gone
    python3 chaos.py killpy            SIGKILL the UI, then verify every node is gone

<node> may also be "py" for tamper/lie/freeze/thaw (the Python UI process is a mesh node too).
"""
from __future__ import annotations

import json
import os
import secrets
import signal
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(HERE, "run", "state.json")


def load_state():
    try:
        with open(STATE_FILE) as f:
            st = json.load(f)
    except (OSError, ValueError):
        sys.exit("No run/state.json. Is hello-mesh running? (python3 main.py)")
    if not st.get("running"):
        sys.exit("run/state.json says hello-mesh is not running.")
    return st


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A zombie still answers kill -0; treat zombies as dead.
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().split(") ", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return True


def same_process(pid, exe):
    """Paranoia: make sure the pid wasn't recycled by some unrelated process."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmd = f.read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return True  # no /proc (macOS); trust the state file
    return os.path.basename(exe) in cmd


def target(st, name):
    node = st["nodes"].get(name)
    if node is None:
        sys.exit(f"No node named {name!r}. Nodes: {', '.join(st['nodes'])}")
    if not alive(node["pid"]):
        sys.exit(f"{name} (pid {node['pid']}) is already gone.")
    if not same_process(node["pid"], node["exe"]):
        sys.exit(f"pid {node['pid']} no longer looks like the {name} node. Refusing to signal a stranger.")
    return node


def send(name, sig, what):
    st = load_state()
    node = target(st, name)
    os.kill(node["pid"], sig)
    print(f"{what}: sent {signal.Signals(sig).name} to {name} ({node['lang']}, pid {node['pid']})")


def forge(as_node="rs"):
    st = load_state()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    body = "|".join(["HB1", str(st["epoch"]), as_node, str(10 ** 12), "1", "0" * 64, "0" * 64, "1", "00" * 13,
                     "py=OK", "OK"])
    pkt = (body + "|" + secrets.token_hex(32)).encode()
    hit = []
    for name, node in st["nodes"].items():
        if name != as_node and node.get("port"):
            s.sendto(pkt, ("127.0.0.1", node["port"]))
            hit.append(name)
    print(f"forge: sent a heartbeat claiming to be {as_node!r} with a garbage HMAC, "
          f"from port {s.getsockname()[1]}, to: {', '.join(hit)}")


def watch_death(st, deadline_s):
    kids = {n: v for n, v in st["nodes"].items() if n != "py"}
    t0 = time.monotonic()
    gone = {}
    while time.monotonic() - t0 < deadline_s and len(gone) < len(kids):
        for n, v in kids.items():
            if n not in gone and not alive(v["pid"]):
                gone[n] = time.monotonic() - t0
        time.sleep(0.02)
    for n, v in kids.items():
        if n in gone:
            print(f"  {n:<3} ({v['lang']}, pid {v['pid']}) gone after {gone[n] * 1000:.0f} ms")
        else:
            print(f"  {n:<3} ({v['lang']}, pid {v['pid']}) STILL ALIVE after {deadline_s}s  <-- orphan!")
    return len(gone) == len(kids)


def kill_ui(sig):
    st = load_state()
    ui = target(st, "py")
    os.kill(ui["pid"], sig)
    print(f"sent {signal.Signals(sig).name} to the Python UI (pid {ui['pid']}). Watching its children...")
    ok = watch_death(st, 8.0 if sig == signal.SIGINT else 5.0)
    print("PASS: no orphans." if ok else "FAIL: orphans remain.")
    return 0 if ok else 1


def status():
    st = load_state()
    print(f"hello-mesh epoch {st['epoch']}, UI pid {st['main_pid']}")
    for name, node in st["nodes"].items():
        state = "alive" if alive(node["pid"]) else "GONE"
        try:
            with open(f"/proc/{node['pid']}/stat") as f:
                if f.read().split(") ", 1)[1].split()[0] == "T":
                    state = "FROZEN"
        except (OSError, IndexError):
            pass
        print(f"  {name:<3} {node['lang']:<7} pid {node['pid']:<7} port {node['port']:<6} {state}")


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    need = lambda: rest[0] if rest else sys.exit(f"usage: chaos.py {cmd} <node>")  # noqa: E731
    if cmd == "status":
        status()
    elif cmd == "kill":
        send(need(), signal.SIGKILL, "kill")
    elif cmd == "term":
        send(need(), signal.SIGTERM, "term")
    elif cmd == "tamper":
        send(need(), signal.SIGUSR1, "tamper")
    elif cmd == "lie":
        send(need(), signal.SIGUSR2, "lie")
    elif cmd == "freeze":
        send(need(), signal.SIGSTOP, "freeze")
    elif cmd == "thaw":
        send(need(), signal.SIGCONT, "thaw")
    elif cmd == "forge":
        forge(rest[0] if rest else "rs")
    elif cmd == "ctrlc":
        return kill_ui(signal.SIGINT)
    elif cmd == "killpy":
        return kill_ui(signal.SIGKILL)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
