"""
merge/xmesh.py: XM1, the cross-mesh link, as spoken by hello-mesh's Python node ("py").

XM1 joins the two meshes without a bridge. Every hello-mesh node (py, rs, c, go)
talks directly to every greeting-control worker (pl = Perl, js = Node.js).
Each frame carries elements of BOTH original protocols:

  from HB1 (hello-mesh):      HMAC-SHA256 over the frame with a per-generation key,
                              a generation number (ghost frames are ignored),
                              share disclosure checked against dealt commitments,
                              loopback-only UDP from the sender's registered port
  from HG1 (greeting-control): the sender's ACTUAL payload bytes plus a SHA-256 claim
                              the receiver re-checks itself, a CLOCK_MONOTONIC stamp
                              (no backward or future clocks), the sender's native vote
                              row, and return receipts proving both directions work

  XM1|gen|sender|seq|stamp_ms|bytes|claim|share|native|cross|receipts|hmac

The Python node holds no copy of the greeting (it forgets it after dealing), so it
checks greeting-control bytes against the pinned digest instead of against a copy.
"""
from __future__ import annotations

import hashlib
import hmac
import time

PIN = "dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f"
XLATE, XDEAD, XHOLD = 0.7, 1.5, 3.0
VOTE_CODES = frozenset("GWLXFSBHRA")


def mono_ms():
    """CLOCK_MONOTONIC in milliseconds: the clock every process on this machine shares."""
    return time.monotonic_ns() // 1_000_000


class XPeer:
    def __init__(self, name, lang, port):
        self.name, self.lang, self.port = name, lang, port
        self.heard = False
        self.last_seen = 0.0
        self.last_seq = 0
        self.last_stamp = 0
        self.fault = "OK"
        self.rcpt = 0
        self.native = ""
        self.cross = {}
        self.last_status = None
        self.frames = 0


class XmPy:
    """The Python node's half of XM1. Called under the hello-mesh Mesh lock."""

    def __init__(self, say, flight_reason=None):
        self.say = say
        self.flight_reason = flight_reason  # Python also carries greeting-control's own gate
        self.gen = 0
        self.key = b""
        self.peers = {}
        self.order = []
        self.seq = 0
        self.issued = {}
        self.alarm_until = 0.0
        self.alarm_why = ""

    def configure(self, gen, key, peers):
        """peers: [(name, lang, port)]. A new generation: fresh key, fresh state."""
        self.gen, self.key = gen, key
        self.peers = {n: XPeer(n, lang, port) for n, lang, port in peers}
        self.order = [n for n, _, _ in peers]
        self.alarm_until = 0.0

    def alarm(self, now, why):
        self.say(f"[XM1] ALARM: {why}. Withholding my share until the cross-mesh link is clean again.")
        self.alarm_why, self.alarm_until = why, now + XHOLD

    def status(self, p, now):
        if not p.heard:
            return "WAIT"
        age = now - p.last_seen
        if age > XDEAD:
            return "DEAD"
        if age > XLATE:
            return "LATE"
        if p.fault != "OK":
            return p.fault
        t = self.issued.get(p.rcpt)  # HG1's return receipt: my outbound path must work too
        return "OK" if t is not None and now - t <= XLATE else "RCPT"

    def handle(self, raw, addr, now, mesh):
        if not self.key:
            return
        if addr[0] != "127.0.0.1":
            return self.alarm(now, "XM1 frame from a non-loopback address")
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            return self.alarm(now, "non-ASCII XM1 frame")
        body, sep, mac = text.rpartition("|")
        f = body.split("|")
        claimed = f[2][:15] if len(f) > 2 else "?"
        want = hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest()
        if not sep or not hmac.compare_digest(want, mac):
            return self.alarm(now, f"FORGED XM1 frame claiming to be '{claimed}' (bad HMAC)")
        if len(f) != 11:
            return self.alarm(now, "authenticated but malformed XM1 frame")
        if f[1] != str(self.gen):
            return  # a ghost from an older cross generation
        p = self.peers.get(f[2])
        if p is None:
            return self.alarm(now, f"XM1 frame from unknown sender '{claimed}'")
        if addr[1] != p.port:
            return self.alarm(now, f"'{p.name}' spoke XM1 from the wrong port ({addr[1]}, expected {p.port})")
        try:
            seq, stamp = int(f[3]), int(f[4])
        except ValueError:
            seq, stamp = 0, 1 << 62
        if p.heard and seq <= p.last_seq:
            return self.alarm(now, f"REPLAYED XM1 frame from '{p.name}' (seq {seq} <= {p.last_seq})")
        p.heard, p.last_seen, p.last_seq = True, now, seq
        p.frames += 1
        if stamp > mono_ms() or stamp < p.last_stamp:
            p.fault = "SEQ"
            return
        p.last_stamp = stamp
        token, claim, native, cross, rcpt = f[5], f[6], f[8], f[9], f[10]
        if token == "!" or len(token) > 128:
            p.fault = "BYTES"
            return
        try:
            data = b"" if token == "-" else bytes.fromhex(token)
        except ValueError:
            p.fault = "FRAME"
            return
        digest = hashlib.sha256(data).hexdigest()
        if digest != claim:
            p.fault = "CLAIM"
            return
        if digest != PIN:
            p.fault = "BYTES"
            return
        if len(native) != 3 or not set(native) <= VOTE_CODES:
            p.fault = "FRAME"
            return
        p.native = native
        p.cross = dict(kv.split("=", 1) for kv in cross.split(";") if "=" in kv)
        p.rcpt = 0
        for ent in rcpt.split(","):
            n, _, s = ent.partition(":")
            if n == mesh.me and s.isdigit():
                p.rcpt = int(s)
        p.fault = "OK"

    def evaluate(self, now, mesh):
        for name in self.order:
            p = self.peers[name]
            st = self.status(p, now)
            if st != p.last_status:
                if st == "OK" and p.last_status == "WAIT":
                    self.say(f"[XM1] First authenticated cross-mesh frame from {name} ({p.lang}), receipt verified. "
                             "Two meshes, one nervous system.")
                elif st == "OK" and p.last_status is not None:
                    self.say(f"[XM1] {name} ({p.lang}) is back to OK across the mesh boundary. I'll allow it.")
                elif st not in ("OK", "WAIT"):
                    self.say(f"[XM1] {name} ({p.lang}) is {st} (cross-mesh evidence).")
                p.last_status = st
        if now < self.alarm_until:
            return f"xALARM {self.alarm_why}"
        for name in self.order:
            p = self.peers[name]
            st = self.status(p, now)
            if st in ("LATE", "DEAD"):
                return f"xsees {name}:{st} {now - p.last_seen:.1f}s"
            if st != "OK":
                return f"xsees {name}:{st}"
        for name in self.order:
            if self.peers[name].native != "GGG":
                return f"xflight {name} reports {self.peers[name].native}"
        if self.flight_reason is not None:
            return self.flight_reason(now) or ""
        return ""

    def verdicts(self, now):
        return "".join(f";{n}={self.status(self.peers[n], now)}" for n in self.order)

    def build(self, now, mesh):
        if not self.key or not self.order:
            return b"", []
        share = bytes(mesh.my_share).hex() if mesh.consent else "-"
        native = ";".join(
            f"{n}={'DEAD' if mesh.status(mesh.peers[n], now) == 'EXITED' else mesh.status(mesh.peers[n], now)}"
            for n in mesh.order[1:])
        cross = ";".join(f"{n}={self.status(self.peers[n], now)}" for n in self.order)
        rcpt = ",".join(f"{n}:{self.peers[n].last_seq}" for n in self.order)
        self.seq += 1
        self.issued[self.seq] = now
        for s in [s for s, t in self.issued.items() if now - t > 5.0]:
            del self.issued[s]
        body = "|".join(["XM1", str(self.gen), mesh.me, str(self.seq), str(mono_ms()), "-", "-", share,
                         native, cross, rcpt])
        mac = hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest()
        return (body + "|" + mac).encode(), [self.peers[n].port for n in self.order]
