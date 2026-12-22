#!/usr/bin/env python3
"""
conformance.py — prove that the Rust, C, and Go nodes enforce IDENTICAL rules.

The gauntlet tests the whole mesh. This tests each compiled node in isolation:
the harness plays the UI ("py") and a second fake peer ("f1") with a known
session key, so it can do things no outsider can — replay a genuinely signed
packet, sign a heartbeat from the wrong epoch, send a correctly-signed but
lying share — and check that every language reacts the same way.

    python3 conformance.py          (builds via main.py first if needed)
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import main as hm  # noqa: E402

G = bytes([72, 101, 108, 108, 111, 44, 32, 87, 111, 114, 108, 100, 33])


def sha(b):
    return hashlib.sha256(b).digest()


class Harness:
    def __init__(self, spec, orphan_ms=60000):
        self.spec = spec
        self.name = spec["name"]
        self.key = secrets.token_bytes(32)
        self.epoch = 7
        names = ["py", "f1", self.name]
        self.shares = {n: secrets.token_bytes(13) for n in names[:2]}
        self.shares[self.name] = bytes(a ^ b ^ c for a, b, c in zip(G, self.shares["py"], self.shares["f1"]))
        self.commit = {n: sha(s) for n, s in self.shares.items()}
        self.socks = {}
        for n in ("py", "f1"):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            s.settimeout(0.1)
            self.socks[n] = s
        self.seq = {"py": 0, "f1": 0}
        self.sending = {"py": True, "f1": True}
        self.lie_f1 = False
        self.beats = []
        self.logs = []
        self.bye = None
        self.lock = threading.Lock()
        self.tx_lock = threading.Lock()
        self.stop = threading.Event()
        self.p = subprocess.Popen([os.path.join(hm.BUILD_DIR, spec["bin"]), "--name", self.name, "--ppid", str(os.getpid())],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, bufsize=1)
        self.ctl = []
        self.ctl_cv = threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()
        hello = self._ctl("HELLO")
        assert hello.split()[4] == "kat=ok", hello
        nodes = ",".join(f"{n}:{self.commit[n].hex()}" for n in names)
        self.p.stdin.write(f"CONFIG name={self.name} epoch={self.epoch} key={self.key.hex()} pexp={sha(G).hex()} "
                           f"share={self.shares[self.name].hex()} ui=py nodes={nodes} beat=200 late=700 dead=1500 "
                           f"ttl=800 cert=3 orphan={orphan_ms} alarm=1000 challenge={secrets.token_hex(16)}\n")
        self.p.stdin.flush()
        self.port = int(self._ctl("READY").split()[1].split("=")[1])
        self.p.stdin.write(f"ROSTER py={self.socks['py'].getsockname()[1]},f1={self.socks['f1'].getsockname()[1]},"
                           f"{self.name}={self.port}\n")
        self.p.stdin.flush()
        threading.Thread(target=self._rx, daemon=True).start()
        threading.Thread(target=self._tx, daemon=True).start()

    def _read(self):
        for raw in self.p.stdout:
            line = raw.rstrip("\n")
            with self.ctl_cv:
                if line.startswith("LOG "):
                    self.logs.append(line[4:])
                elif line.startswith("BYE "):
                    self.bye = line[4:]
                else:
                    self.ctl.append(line)
                self.ctl_cv.notify_all()

    def _ctl(self, prefix, timeout=5):
        deadline = time.monotonic() + timeout
        with self.ctl_cv:
            while True:
                for i, l in enumerate(self.ctl):
                    if l.startswith(prefix):
                        return self.ctl.pop(i)
                if time.monotonic() > deadline:
                    raise RuntimeError(f"{self.name}: no {prefix}")
                self.ctl_cv.wait(0.1)

    def _rx(self):
        while not self.stop.is_set():
            try:
                raw, _ = self.socks["py"].recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            body, _, mac = raw.decode().rpartition("|")
            f = body.split("|")
            ok_mac = hmac.compare_digest(hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest(), mac)
            with self.lock:
                self.beats.append({"t": time.monotonic(), "mac_ok": ok_mac, "pdig": f[5], "sdig": f[6],
                                   "consent": f[7] == "1", "share": f[8], "verd": f[9], "reason": f[10]})

    def beat(self, sender, **kw):
        with self.tx_lock:  # sequence numbers must be issued AND sent in order, or we'd fake a replay
            return self._beat(sender, **kw)

    def _beat(self, sender, *, seq=None, epoch=None, bad_mac=False, from_sock=None, share_bytes=None,
              sdig=None, pdig=None, consent=True):
        if seq is None:
            self.seq[sender] += 1
            seq = self.seq[sender]
        sh = share_bytes if share_bytes is not None else self.shares[sender]
        body = "|".join(["HB1", str(self.epoch if epoch is None else epoch), sender, str(seq), "1",
                         pdig if pdig is not None else ("-" if sender == "py" else sha(G).hex()),
                         sdig if sdig is not None else self.commit[sender].hex(),
                         "1" if consent else "0", sh.hex() if consent else "-", f"{self.name}=OK", "OK"])
        mac = secrets.token_hex(32) if bad_mac else hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest()
        pkt = (body + "|" + mac).encode()
        (from_sock or self.socks[sender]).sendto(pkt, ("127.0.0.1", self.port))
        return pkt

    def _tx(self):
        while not self.stop.is_set():
            for n in ("py", "f1"):
                if self.sending[n]:
                    if n == "f1" and self.lie_f1:
                        bad = bytearray(self.shares["f1"])
                        bad[0] ^= 1
                        self.beat("f1", share_bytes=bytes(bad))  # claims the right digest, sends wrong bytes
                    else:
                        self.beat(n)
            time.sleep(0.1)

    def latest(self):
        with self.lock:
            return self.beats[-1] if self.beats else None

    def until(self, pred, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            b = self.latest()
            if b and pred(b):
                return b
            time.sleep(0.02)
        return None

    def settle(self):
        """After an alarm: wait for the veto to actually land, then for consent to return."""
        self.until(lambda b: not b["consent"], 1.0)
        return self.until(lambda b: b["consent"], 4.0)

    def log_has(self, text, timeout=2.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.ctl_cv:
                if any(text in l for l in self.logs):
                    return True
            time.sleep(0.02)
        return False

    def wait_bye(self, timeout=1.0):
        deadline = time.monotonic() + timeout
        while self.bye is None and time.monotonic() < deadline:
            time.sleep(0.02)
        return self.bye

    def close(self):
        self.stop.set()
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        for s in self.socks.values():
            s.close()


RESULTS = []


def check(lang, name, ok, detail=""):
    RESULTS.append((lang, name, ok))
    print(f"  [{'PASS' if ok else 'FAIL'}] {lang:<4} {name}{(' — ' + detail) if detail and not ok else ''}", flush=True)


def suite(spec):
    L = spec["lang"]
    h = Harness(spec)
    try:
        b = h.until(lambda b: b["consent"], 4)
        check(L, "grants consent only after certifying every peer", bool(b) and all(x["mac_ok"] for x in h.beats))
        check(L, "releases exactly its dealt share, HMAC-signed",
              bool(b) and bytes.fromhex(b["share"]) == h.shares[h.name] and b["pdig"] == sha(G).hex())
        time.sleep(0.6)
        check(L, "independently reconstructs the greeting (no RECON alarm)",
              not any("do not reconstruct" in l for l in h.logs) and h.latest()["consent"])

        old = h.beat("f1")
        time.sleep(0.05)
        h.socks["f1"].sendto(old, ("127.0.0.1", h.port))  # a genuinely signed packet, replayed
        check(L, "rejects a replayed (validly signed) packet", h.log_has("REPLAYED"))
        check(L, "  …and withholds consent during the alarm", bool(h.until(lambda b: not b["consent"] and "REPLAYED" in b["reason"], 1)))
        check(L, "  …then re-certifies and consents again", bool(h.until(lambda b: b["consent"], 4)))

        h.beat("f1", bad_mac=True)
        check(L, "rejects a forged packet (bad HMAC)", h.log_has("FORGED packet claiming to be 'f1'"))
        h.settle()

        h.beat("f1", from_sock=h.socks["py"])  # correctly signed, but sent from py's port
        check(L, "rejects a signed packet from the wrong source port", h.log_has("wrong port"))
        h.settle()

        n_logs = len(h.logs)
        h.beat("f1", epoch=h.epoch - 1, seq=10 ** 9)
        time.sleep(0.5)
        check(L, "silently ignores a signed ghost from a previous epoch",
              not any(l.startswith("ALARM") for l in h.logs[n_logs:]) and h.latest()["consent"],
              f"logs={h.logs[n_logs:]} consent={h.latest()['consent']}")

        h.sending["f1"] = False
        late = h.until(lambda b: "f1=LATE" in b["verd"] and not b["consent"], 2)
        dead = h.until(lambda b: "f1=DEAD" in b["verd"], 2)
        check(L, "reports a silent peer LATE then DEAD, and vetoes", bool(late) and bool(dead))
        h.sending["f1"] = True
        check(L, "re-certifies when the peer comes back", bool(h.until(lambda b: b["consent"], 4)))

        h.lie_f1 = True
        check(L, "catches a peer whose share bytes contradict its claimed digest",
              h.log_has("f1 is TAMPERED (share-bytes)"))
        time.sleep(1.5)
        h.lie_f1 = False
        time.sleep(1.0)
        check(L, "  …and never trusts it again this epoch (sticky)",
              not h.latest()["consent"] and "TAMPER" in h.latest()["reason"])
    finally:
        h.close()

    h = Harness(spec)
    try:
        h.until(lambda b: b["consent"], 4)
        os.kill(h.p.pid, signal.SIGUSR1)
        b = h.until(lambda b: not b["consent"] and b["reason"].startswith("SELF"), 2)
        check(L, "SIGUSR1 bit flip: self-audit vetoes AND its reported digest exposes it",
              bool(b) and b["pdig"] != sha(G).hex())
    finally:
        h.close()

    h = Harness(spec)
    try:
        h.until(lambda b: b["consent"], 4)
        os.kill(h.p.pid, signal.SIGUSR2)
        time.sleep(0.6)
        b = h.latest()
        lied = b["consent"] and b["sdig"] == h.commit[h.name].hex() and sha(bytes.fromhex(b["share"])) != h.commit[h.name]
        check(L, "SIGUSR2 liar: claims the right digest but sends corrupt bytes (detectable)", lied)
    finally:
        h.close()

    h = Harness(spec, orphan_ms=2000)
    try:
        h.until(lambda b: b["consent"], 4)
        h.sending["py"] = False
        t0 = time.monotonic()
        h.p.wait(timeout=6)
        dt = time.monotonic() - t0
        check(L, "exits on its own when the UI goes silent (orphan rule)",
              h.wait_bye() == "orphaned" and 1.8 < dt < 4, f"bye={h.bye} after {dt:.2f}s")
    except subprocess.TimeoutExpired:
        check(L, "exits on its own when the UI goes silent (orphan rule)", False, "still running")
    finally:
        h.close()

    h = Harness(spec)
    try:
        h.p.stdin.close()
        h.p.wait(timeout=2)
        check(L, "exits immediately when its stdin closes", h.wait_bye() == "stdin-closed", f"bye={h.bye}")
    except subprocess.TimeoutExpired:
        check(L, "exits immediately when its stdin closes", False, "still running")
    finally:
        h.close()

    h = Harness(spec)
    try:
        os.kill(h.p.pid, signal.SIGINT)
        time.sleep(0.4)
        survived = h.p.poll() is None
        os.kill(h.p.pid, signal.SIGTERM)
        h.p.wait(timeout=2)
        check(L, "ignores SIGINT (the UI owns Ctrl-C) but obeys SIGTERM", survived and h.wait_bye() == "sigterm",
              f"survived={survived} bye={h.bye}")
    except subprocess.TimeoutExpired:
        check(L, "ignores SIGINT (the UI owns Ctrl-C) but obeys SIGTERM", False)
    finally:
        h.close()


def python_suite():
    """The Python node's mesh logic, driven in-process with a synthetic clock and the same attacks."""
    L = "Py"
    logs = []
    m = hm.Mesh(lambda _src, text: logs.append(text))
    key, epoch = secrets.token_bytes(32), 7
    shares = {"f1": secrets.token_bytes(13), "f2": secrets.token_bytes(13)}
    shares["py"] = bytes(a ^ b ^ c for a, b, c in zip(G, shares["f1"], shares["f2"]))
    commit = {n: sha(s) for n, s in shares.items()}
    m.reset(epoch, key, sha(G).hex(), [{"name": "f1", "lang": "X"}, {"name": "f2", "lang": "Y"}], commit, shares["py"])
    port = {"f1": 40001, "f2": 40002}
    for n, p in port.items():
        m.peers[n].port = p
    seq = {"f1": 0, "f2": 0}
    clock = [100.0]

    def pkt(sender, *, ep=epoch, bad_mac=False, share=None, s=None):
        if s is None:
            seq[sender] += 1
            s = seq[sender]
        sh = share if share is not None else shares[sender]
        body = "|".join(["HB1", str(ep), sender, str(s), "1", sha(G).hex(), commit[sender].hex(), "1", sh.hex(), "py=OK", "OK"])
        mac = secrets.token_hex(32) if bad_mac else hmac.new(key, body.encode(), hashlib.sha256).hexdigest()
        return (body + "|" + mac).encode()

    def step(n=1, senders=("f1", "f2"), **kw):
        for _ in range(n):
            clock[0] += 0.2
            for s in senders:
                m.handle_packet(pkt(s, **kw), ("127.0.0.1", port[s]), clock[0])
            m.evaluate(clock[0])

    def logged(text, since):
        return any(text in l for l in logs[since:])

    step(6)
    msg, _ = m.build_beat(clock[0])
    body, _, mac = msg.decode().rpartition("|")
    f = body.split("|")
    check(L, "grants consent only after certifying every peer", m.consent)
    check(L, "releases exactly its dealt share, HMAC-signed",
          bytes.fromhex(f[8]) == shares["py"] and f[5] == "-" and
          hmac.compare_digest(hmac.new(key, body.encode(), hashlib.sha256).hexdigest(), mac))
    text, _ = m.try_reconstruct(clock[0])
    check(L, "independently reconstructs the greeting (no RECON alarm)", text is not None and text.encode() == G)

    k = len(logs)
    old = pkt("f1")
    m.handle_packet(old, ("127.0.0.1", port["f1"]), clock[0])
    m.handle_packet(old, ("127.0.0.1", port["f1"]), clock[0])
    m.evaluate(clock[0])
    check(L, "rejects a replayed (validly signed) packet", logged("REPLAYED", k))
    check(L, "  …and withholds consent during the alarm", not m.consent and "REPLAYED" in m.reason)
    step(25)
    check(L, "  …then re-certifies and consents again", m.consent)

    k = len(logs)
    m.handle_packet(pkt("f1", bad_mac=True), ("127.0.0.1", port["f1"]), clock[0])
    check(L, "rejects a forged packet (bad HMAC)", logged("FORGED packet claiming to be 'f1'", k))
    step(25)

    k = len(logs)
    m.handle_packet(pkt("f1"), ("127.0.0.1", port["f2"]), clock[0])
    check(L, "rejects a signed packet from the wrong source port", logged("wrong port", k))
    step(25)

    k = len(logs)
    m.handle_packet(pkt("f1", ep=epoch - 1, s=10 ** 9), ("127.0.0.1", port["f1"]), clock[0])
    m.evaluate(clock[0])
    check(L, "silently ignores a signed ghost from a previous epoch",
          not any(l.startswith("ALARM") for l in logs[k:]) and m.consent)

    step(4, senders=("f2",))
    late = m.my_status_cache.get("f1") == "LATE" and not m.consent
    step(4, senders=("f2",))
    dead = m.my_status_cache.get("f1") == "DEAD"
    check(L, "reports a silent peer LATE then DEAD, and vetoes", late and dead)
    step(8)
    check(L, "re-certifies when the peer comes back", m.consent)

    bad = bytearray(shares["f1"])
    bad[0] ^= 1
    k = len(logs)
    step(1, senders=("f1",), share=bytes(bad))
    check(L, "catches a peer whose share bytes contradict its claimed digest", logged("f1 is TAMPERED (share-bytes)", k))
    step(15)
    check(L, "  …and never trusts it again this epoch (sticky)", not m.consent and "TAMPER" in m.reason)

    m2_logs = []
    m2 = hm.Mesh(lambda _s, t: m2_logs.append(t))
    m2.reset(epoch, key, sha(G).hex(), [{"name": "f1", "lang": "X"}, {"name": "f2", "lang": "Y"}], commit, shares["py"])
    for n, p in port.items():
        m2.peers[n].port = p
    m, seq["f1"], seq["f2"] = m2, 0, 0
    step(6)
    m.my_share[2] ^= 0x10
    step(1)
    msg, _ = m.build_beat(clock[0])
    f = msg.decode().split("|")
    check(L, "bit flip in its share: self-audit vetoes AND its reported digest exposes it",
          not m.consent and m.reason.startswith("SELF") and f[6] != commit["py"].hex())
    m.my_share[2] ^= 0x10
    m.liar = True
    m.my_share[9] ^= 0x04
    step(6)
    msg, _ = m.build_beat(clock[0])
    f = msg.decode().split("|")
    check(L, "liar mode: claims the right digest but sends corrupt bytes (detectable)",
          f[7] == "1" and f[6] == commit["py"].hex() and sha(bytes.fromhex(f[8])) != commit["py"])
    for mm in (m, m2):
        mm.sock.close()


def main():
    found, req_missing, _ = hm.check_toolchains()
    if req_missing:
        hm.print_toolchain_report(found, req_missing, [])
        return 2
    tools = {"rustc": found["rustc"], "cc": found["cc"], "go": found["go"]}
    specs = [s for s in hm.NODE_SPECS if found[s["tool"]]]
    for s in specs:
        hm.ensure_built(s, tools, False, lambda *_: None)
    print("hello-mesh cross-language conformance")
    python_suite()
    for s in specs:
        suite(s)
    langs = sorted({r[0] for r in RESULTS})
    passed = sum(1 for r in RESULTS if r[2])
    print(f"\n{passed}/{len(RESULTS)} checks passed across {', '.join(langs)}.")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
