"""
merge/fused.py: one Python process, two meshes, three protocols.

This process is, at the same time:
  * hello-mesh's "py" node: the dealer and the UI, speaking HB1 to Rust, C and Go,
    validated by hello-mesh's own Mesh code;
  * greeting-control's "Python" voter: the flight director, speaking HG1 to Perl
    and Node.js, validated by greeting-control's own Peer/Mission code;
  * an XM1 endpoint (merge/xmesh.py), the cross-mesh protocol that every
    hello-mesh node and every greeting-control worker now also speaks directly.

Both original test suites require their Python node to be the launched process,
so the two Pythons are one process here, running BOTH original validators.

The greeting appears (terminal dashboard or browser panel) only under UNIFIED
consent: hello-mesh's XOR shares reconstruct it, greeting-control's nine cells
are green for three rounds, every cross-mesh link is clean, and the
reconstruction matches greeting-control's flight copy byte for byte.
"""
from __future__ import annotations

import argparse
import asyncio
import ctypes
import hashlib
import importlib.util
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

MERGE = Path(__file__).resolve().parent
ROOT = MERGE.parent
HM_DIR = ROOT / "hello-mesh"
GC_DIR = ROOT / "greeting-control"
BUILD = ROOT / "build"
RUN = ROOT / "runtime"
TAP_SOCK = RUN / "tap.sock"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


hm = _load("hello_mesh_main", HM_DIR / "main.py")  # hello-mesh, as delivered + inert hooks
gc = _load("greeting_control_main", GC_DIR / "main.py")  # greeting-control, as delivered + inert hooks
from merge.xmesh import PIN, XmPy  # noqa: E402

NAME = {"py": "Python", "rs": "Rust", "c": "C", "go": "Go", "pl": "Perl", "js": "Node.js"}
GC_KEY = {0: "py", 1: "pl", 2: "js"}
HG1_CODE = {"G": "OK", "W": "WAIT", "L": "LATE", "X": "DEAD", "F": "FRAME", "S": "SEQ",
            "B": "BYTES", "H": "CLAIM", "R": "BYTES", "A": "RCPT"}
XREASON = {"WAIT": "no authenticated XM1 frame yet", "LATE": "XM1 heartbeat late", "DEAD": "XM1 heartbeat dead",
           "BYTES": "payload bytes differ from my reference", "CLAIM": "SHA-256 claim failed my own check",
           "SHARE": "released share contradicts its commitment", "FRAME": "malformed XM1 evidence",
           "SEQ": "invalid XM1 sequence or clock", "RCPT": "XM1 return receipt missing or expired",
           "ALARM": "cross-mesh alarm (forged or replayed XM1 traffic)", "?": "no cross-mesh verdict reported"}


class Shutdown(Exception):
    pass


# ===========================================================================
#  Toolchains: the union of both codebases' requirements
# ===========================================================================
PKGS = {
    "apt-get": {"cc": "build-essential", "rustc": "rustc", "go": "golang-go", "perl": "perl", "node": "nodejs"},
    "dnf": {"cc": "gcc", "rustc": "rust", "go": "golang", "node": "nodejs",
            "perl": "perl-interpreter perl-Digest-SHA perl-Time-HiRes perl-Socket"},
    "yum": {"cc": "gcc", "rustc": "rust", "go": "golang", "perl": "perl perl-Digest-SHA perl-Time-HiRes", "node": "nodejs"},
    "pacman": {"cc": "gcc", "rustc": "rust", "go": "go", "perl": "perl", "node": "nodejs"},
    "zypper": {"cc": "gcc", "rustc": "rust", "go": "go", "perl": "perl", "node": "nodejs"},
    "apk": {"cc": "build-base", "rustc": "rust", "go": "go", "perl": "perl", "node": "nodejs"},
    "brew": {"cc": "gcc", "rustc": "rust", "go": "go", "perl": "perl", "node": "node"},
}


def check_toolchains():
    found, req, opt = hm.check_toolchains()
    found = dict(found)
    found["perl"], found["node"] = shutil.which("perl"), shutil.which("node")
    perl_ok = found["perl"] and subprocess.run(
        [found["perl"], "-M5.016", "-MDigest::SHA", "-MTime::HiRes=CLOCK_MONOTONIC", "-MFcntl", "-MErrno",
         "-MSocket", "-e", "1"], capture_output=True).returncode == 0
    node_ok = found["node"] and subprocess.run(
        [found["node"], "-e", "process.exit(Number(process.versions.node.split('.')[0]) < 12 ? 1 : 0)"],
        capture_output=True).returncode == 0
    if not perl_ok:
        req.append("perl")
    if not node_ok:
        req.append("node")
    return found, req, opt


def install_commands(missing):
    pm = hm.detect_package_manager()
    if pm is None:
        return None, ["# install: " + ", ".join(missing) + " (see README: Requirements)"]
    sudo = "" if os.geteuid() == 0 or pm == "brew" else "sudo "
    names = " ".join(PKGS[pm][m] for m in missing)
    if pm == "apt-get":
        return pm, [f"{sudo}apt-get update && {sudo}apt-get install -y {names}"]
    if pm == "pacman":
        return pm, [f"{sudo}pacman -S --needed --noconfirm {names}"]
    if pm == "apk":
        return pm, [f"{sudo}apk add {names}"]
    if pm == "brew":
        return pm, [f"brew install {names}"]
    return pm, [f"{sudo}{pm} install -y {names}"]


def report(found, req, opt):
    print("merged mesh toolchain audit (hello-mesh + greeting-control)")
    print(f"  python : {sys.version.split()[0]}  [required, present]")
    rows = (("cc", "C compiler", True), ("rustc", "Rust", True), ("perl", "Perl 5.16+ with core modules", True),
            ("node", "Node.js 12+", True), ("go", "Go (optional 4th hello-mesh language)", False))
    for k, label, needed in rows:
        state = "MISSING" if k in req or (not needed and k in opt) else "present"
        print(f"  {k:<6} : {label}  [{'required' if needed else 'optional'}, {state}]")
    if sys.platform != "linux" or not hasattr(os, "memfd_create"):
        print("\n  Linux with memfd support is required (greeting-control's flight copies are memfds).")
    if req or opt:
        pm, cmds = install_commands(req + opt)
        print(f"\nTo install what's missing{f' (via {pm})' if pm else ''}, run:")
        for c in cmds:
            print(f"  {c}")
        print("\nOr let me do it:  python3 main.py --install-deps")


def install_deps(assume_yes):
    found, req, opt = check_toolchains()
    if not req + opt:
        print("Every toolchain for both meshes is present. I checked. Twice.")
        return 0
    pm, cmds = install_commands(req + opt)
    print("I will run:\n  " + "\n  ".join(cmds))
    if not assume_yes:
        try:
            if input("Proceed? [y/N] ").strip().lower() not in ("y", "yes"):
                return 1
        except EOFError:
            return 1
    for c in cmds:
        if not c.startswith("#") and subprocess.call(c, shell=True) != 0:
            return 1
    return 0 if not check_toolchains()[1] else 1


# ===========================================================================
#  Builds: every compiler runs under the warden (round-1 fix: build tools
#  are now inside the death cascade)
# ===========================================================================
def _pdeathsig():
    ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0)


class Builder:
    def __init__(self, cc, say):
        self.cc, self.say = cc, say
        self.tether = BUILD / "tether"

    def guarded_run(self, cmd, capture_output=True, text=True, env=None, cwd=None):
        """subprocess.run, but the compiler runs under the warden: if this process dies, so does the build."""
        p = subprocess.Popen([str(self.tether), "warden", str(os.getpid()), *map(str, cmd)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=cwd)
        try:
            out, err = p.communicate()
        except BaseException:
            p.terminate()  # SIGTERM: the warden SIGKILLs the whole build process group
            try:
                p.wait(2)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
            raise
        return subprocess.CompletedProcess(cmd, p.returncode, out, err)

    def helper(self, name, force=False):
        BUILD.mkdir(exist_ok=True)
        src, out, man = MERGE / f"{name}.c", BUILD / name, BUILD / "manifest.json"
        try:
            manifest = json.loads(man.read_text())
        except (OSError, ValueError):
            manifest = {}
        src_sha = hm.sha256_file(src)
        entry = manifest.get(name, {})
        if (not force and out.exists() and entry.get("src_sha") == src_sha
                and entry.get("bin_sha") == hm.sha256_file(out)):
            self.say("py", f"{name}: cached binary matches its manifest. Reusing it.")
            return out
        cmd = [self.cc, "-O2", "-std=c11", "-Wall", "-Wextra", "-o", str(out), str(src)]
        if name == "tether":
            # Nothing guards the guard's own compile yet, so arm PDEATHSIG on the compiler directly.
            # Safe here: builds run before this process starts any thread.
            r = subprocess.run(cmd, capture_output=True, text=True, preexec_fn=_pdeathsig)
        else:
            r = self.guarded_run(cmd)
        if r.returncode != 0 or not out.exists():
            raise hm.BuildError(f"{name} failed to compile:\n{(r.stderr or r.stdout)[-2000:]}")
        manifest[name] = {"src_sha": src_sha, "bin_sha": hm.sha256_file(out)}
        man.write_text(json.dumps(manifest, indent=2))
        self.say("py", f"{name} compiled under {'a PDEATHSIG-armed compiler' if name == 'tether' else 'the build warden'}.")
        return out


# ===========================================================================
#  The flight crew: greeting-control's Perl + Node.js voters and its
#  flight-director loop (asyncio + HTTP panel) on a thread of this process
# ===========================================================================
class Flight:
    def __init__(self, port, note_sink, emit):
        self.port_req = port
        self.note_sink = note_sink  # (level, message, age): the flight recorder
        self.emit = emit  # raw line output (manifest / drill / display lines)
        self.mission = None
        self.children, self.ctl, self.xports, self.paths, self.pids = {}, {}, {}, {}, {}
        self.fds, self.links = [], {}
        self.tether = None
        self.pending = None
        self.thread = None
        self.stop_evt, self.ready = threading.Event(), threading.Event()
        self.url = None
        self.gate = None
        self.error = None
        self.last_step = 0.0
        self.down = False

    def launch(self, tether):
        """Main thread, before any other thread exists: Python's flight copy, then the crew."""
        self.tether = tether
        fd = os.memfd_create("flight-copy-" + gc.NAMES[0], os.MFD_CLOEXEC)
        os.write(fd, gc.SPECIMEN)
        self.fds = [fd]
        self.paths = {"py": f"/proc/{os.getpid()}/fd/{fd}"}
        self.adopt(self.spawn_crew())

    def spawn_crew(self):
        """Fresh flight copies, all three SEQPACKET links and both workers, tethered. Used at launch
        and by crew recovery. On any failure or interrupt, nothing it started survives."""
        fds, socks, ctl, kids, xports = {}, [dict() for _ in gc.NAMES], {}, {}, {}
        child_side = []
        try:
            for i in (1, 2):
                fds[i] = os.memfd_create("flight-copy-" + gc.NAMES[i], os.MFD_CLOEXEC)
                os.write(fds[i], gc.SPECIMEN)
            for i in range(len(gc.NAMES)):
                for j in range(i):
                    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    a.setblocking(False)
                    b.setblocking(False)
                    socks[j][i], socks[i][j] = a, b
            child_side = [*socks[1].values(), *socks[2].values()]
            RUN.mkdir(exist_ok=True)
            for i, (runtime, source) in enumerate((("perl", "inspector.pl"), ("node", "auditor.js")), 1):
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                a.setblocking(False)
                b.setblocking(False)
                ctl[i] = a
                child_side.append(b)
                links = [s.fileno() for s in socks[i].values()]
                with open(RUN / f"{source}.stderr.log", "a") as err:
                    # greeting-control spawned workers with a preexec_fn tether; this process has
                    # threads, so the same tether (PDEATHSIG + parent check before the interpreter
                    # starts) is a tiny exec shim instead. Same guarantee, thread-safe.
                    args = [str(self.tether), "exec", str(os.getpid()), runtime, str(GC_DIR / source), str(fds[i]),
                            *map(str, links), str(b.fileno())]
                    kids[i] = subprocess.Popen(args, pass_fds=(*links, fds[i], b.fileno()),
                                               stdin=subprocess.DEVNULL, stdout=err, stderr=err,
                                               start_new_session=True)
            fdnum = dict(fds)
            while fds:  # pop before close: never close an fd number twice in a threaded process
                os.close(fds.popitem()[1])
            for s in child_side:
                s.close()
            deadline = time.monotonic() + 8
            while len(xports) < 2 and time.monotonic() < deadline:
                for i, a in ctl.items():
                    try:
                        rec = a.recv(256).decode("ascii", "replace")
                    except BlockingIOError:
                        continue
                    m = re.fullmatch(r"XPORT (\d+)", rec)
                    if m:
                        xports[i] = int(m.group(1))
                if any(c.poll() is not None for c in kids.values()):
                    raise RuntimeError("a greeting-control worker died before reporting its XM1 port")
                time.sleep(0.01)
            if len(xports) < 2:
                raise RuntimeError("greeting-control workers never reported their XM1 ports")
        except BaseException:
            self.discard({"children": kids, "ctl": ctl, "links": socks[0]})
            while fds:
                os.close(fds.popitem()[1])
            for s in child_side:
                s.close()
            raise
        return {"children": kids, "ctl": ctl, "links": socks[0], "xports": xports,
                "pids": {"pl": kids[1].pid, "js": kids[2].pid},
                "paths": {k: f"/proc/{kids[i].pid}/fd/{fdnum[i]}" for i, k in ((1, "pl"), (2, "js"))}}

    @staticmethod
    def discard(crew):
        """Kill and reap a crew that never went live (or is being retired); close Python's ends."""
        for c in crew["children"].values():
            if c.poll() is None:
                c.kill()
            try:
                c.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        for s in (*crew["ctl"].values(), *crew["links"].values()):
            s.close()

    def adopt(self, crew):
        self.children, self.ctl, self.links = crew["children"], crew["ctl"], crew["links"]
        self.xports = crew["xports"]
        self.pids = {"py": os.getpid(), **crew["pids"]}
        self.paths = {"py": self.paths["py"], **crew["paths"]}

    def swap(self, crew, timeout=2.0):
        """Main thread: hand a freshly spawned crew to the director, which adopts it between two
        steps and builds a fresh greeting-control Mission around it."""
        done = threading.Event()
        self.pending = (crew, done)
        if not done.wait(timeout):
            self.pending = None
            raise RuntimeError("the flight director did not adopt the new crew")

    def configure(self, gen, key, hm_ports, commits):
        """Hand both workers the current cross-mesh generation (new key, roster, commitments)."""
        rec = (f"XCFG gen={gen} key={key.hex()} peers={','.join(f'{n}:{p}' for n, p in hm_ports)} "
               f"commits={','.join(f'{n}:{c.hex()}' for n, c in commits.items())}").encode()
        for a in self.ctl.values():
            try:
                a.send(rec)
            except OSError:
                pass

    def sample_python(self):
        try:
            raw = os.pread(self.fds[0], 65, 0)
            return raw if len(raw) <= 64 else None
        except (OSError, IndexError):
            return None

    def start(self):
        self.thread = threading.Thread(target=self._run, name="flight-director", daemon=True)
        self.thread.start()
        self.ready.wait(10)
        if self.error:
            raise RuntimeError(f"flight director failed to start: {self.error}")

    def _run(self):
        try:
            asyncio.run(self._main())
        except BaseException as e:  # noqa: BLE001
            self.error = repr(e)
            (RUN / "flight-director.crash.log").write_text(traceback.format_exc())
            self.ready.set()

    def new_mission(self, old=None):
        # Built inside the director's loop: greeting-control's Mission owns asyncio Events.
        m = gc.Mission(self.fds[0], self.links, self.children, printer=self.note_sink, gate=self.gate)
        if old is not None:  # crew recovery: one continuous flight log, clock and revision counter
            m.log.extend(old.log)
            m.log_id, m.revision, m.started = old.log_id, old.revision + 1, old.started
            old.changed.set()
            m.note("RECOVERY", "Fresh crew aboard. Every vote starts red again; three unanimous rounds or nothing.")
        else:
            m.note("PREFLIGHT", "One comma. Two words. Three independent reasons to lose sleep. Four more languages next door.")
        for name, key in zip(gc.NAMES, ("py", "pl", "js")):
            m.note("MANIFEST", f"{name:<7} PID={self.pids[key]}  payload={self.paths[key]}")
        self.emit("Drill variables for a second shell:")
        self.emit(" ".join(f"{label}_PID={self.pids[k]} {label}_COPY={self.paths[k]}"
                           for label, k in (("PY", "py"), ("PERL", "pl"), ("NODE", "js"))))
        return m

    def take_pending(self):
        crew, done = self.pending
        self.pending = None
        old_links, old_ctl, old = self.links, self.ctl, self.mission
        self.adopt(crew)
        self.mission = self.new_mission(old)
        for s in (*old_links.values(), *old_ctl.values()):
            s.close()
        done.set()

    async def _main(self):
        m = self.mission = self.new_mission()
        m.step()
        self.last_step = time.monotonic()
        page = (GC_DIR / "panel.html").read_bytes()
        server = await asyncio.start_server(lambda r, w: gc.serve_client(r, w, self.mission, page),
                                            "127.0.0.1", self.port_req, limit=4096)
        self.url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        self.ready.set()
        next_tick = time.monotonic()
        try:
            while not self.stop_evt.is_set():
                if self.pending is not None:
                    self.take_pending()
                self.mission.step()
                self.last_step = time.monotonic()
                next_tick = max(next_tick + 0.015, time.monotonic())
                await asyncio.sleep(max(0, next_tick - time.monotonic()))
        finally:
            server.close()
            await server.wait_closed()

    def stop(self, force=False):
        if self.down:
            return
        self.down = True
        self.stop_evt.set()
        if self.thread is not None:
            self.thread.join(timeout=0.2 if force else 1.0)
        # Closing the director's sockets is itself a death signal for both workers (round-1 fix).
        for s in (*self.links.values(), *self.ctl.values()):
            s.close()
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass
        for c in self.children.values():
            if c.poll() is None:
                (c.kill if force else c.terminate)()
        for c in self.children.values():
            try:
                c.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                c.kill()
                c.wait()
        if self.children:
            self.emit("STAND DOWN  Workers reaped. Punctuation secured.")


# ===========================================================================
#  The curtain client (terminal dead-man switch; see merge/curtain.c)
# ===========================================================================
class Curtain:
    def __init__(self, binary):
        self.tty_fd = os.dup(sys.stdout.fileno())
        self.proc = subprocess.Popen([str(binary), str(os.getpid()), str(self.tty_fd)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, pass_fds=(self.tty_fd,), text=True, bufsize=1,
                                     start_new_session=True)
        os.close(self.tty_fd)
        self.last_ack = time.monotonic()
        self.last_lease = 0.0
        self.armed = False
        threading.Thread(target=self._acks, daemon=True, name="curtain-acks").start()

    def _acks(self):
        for line in self.proc.stdout:
            if line.startswith(("ARMED", "DISARMED")):
                self.last_ack = time.monotonic()

    def _send(self, line):
        try:
            self.proc.stdin.write(line + "\n")
            self.proc.stdin.flush()
            return True
        except (OSError, ValueError):
            return False

    def ok(self):
        if self.proc.poll() is not None:
            return False
        return not self.armed or time.monotonic() - self.last_ack < 0.6

    def lease(self, r1, r2):
        self.armed = True
        self.last_lease = time.monotonic()
        self._send(f"LEASE 350 {r1} {r2}")

    def disarm(self):
        if self.armed:
            self.armed = False
            self._send("DISARM")

    def stop(self):
        self._send("BYE")
        try:
            self.proc.wait(1)
        except subprocess.TimeoutExpired:
            self.proc.kill()


# ===========================================================================
#  The protocol tap: proof that all three protocols are on the wire
# ===========================================================================
class Tap:
    def __init__(self, sup):
        self.sup = sup
        self.clients = []
        self.lock = threading.Lock()
        RUN.mkdir(exist_ok=True)
        try:
            TAP_SOCK.unlink()
        except FileNotFoundError:
            pass
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(str(TAP_SOCK))
        os.chmod(TAP_SOCK, 0o600)
        self.srv.listen(4)
        self.srv.settimeout(0.5)
        threading.Thread(target=self._accept, daemon=True, name="tap").start()
        hm.TAP = self.frame
        gc.TAP = self.frame

    def _accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            c.setblocking(False)
            with self.lock:
                self.clients.append(c)

    def _name(self, link):
        if isinstance(link, str):
            return link
        ports = self.sup.port_names()
        if isinstance(link, tuple):
            return ports.get(link[1], str(link[1]))
        return ",".join(ports.get(p, str(p)) for p in link)

    def frame(self, proto, direction, link, frame):
        if not self.clients:
            return
        text = frame.decode("latin1", "replace") if isinstance(frame, bytes) else str(frame)
        arrow = "<-" if direction == "in" else "->"
        line = f"{time.monotonic():.3f} {proto} py{arrow}{self._name(link)} {text}\n".encode()
        with self.lock:
            for c in list(self.clients):
                try:
                    c.send(line)
                except BlockingIOError:
                    pass
                except OSError:
                    self.clients.remove(c)

    def close(self):
        hm.TAP = gc.TAP = None
        try:
            self.srv.close()
            TAP_SOCK.unlink()
        except OSError:
            pass


# ===========================================================================
#  hello-mesh's Mesh, extended: the displayed greeting needs BOTH meshes
# ===========================================================================
class MergedMesh(hm.Mesh):
    sup = None

    def try_reconstruct(self, now):
        if self.sup is None:
            return super().try_reconstruct(now)
        text, reasons = self.sup.unified(now)
        if text is None:
            return None, [kind for kind, _ in reasons] or ["unified"]
        return text, []

    def veto_report(self, now):
        out = super().veto_report(now)
        return out + self.sup.extra_vetoes(now) if self.sup is not None else out


# ===========================================================================
#  hello-mesh's Supervisor, extended: it also runs greeting-control's crew
# ===========================================================================
ROSTER_ACK = re.compile(r"\[XM1\] New cross-mesh generation (\d+):")
CREW_QUARANTINE_S = hm.RECOVER_COOLDOWN_S  # hello-mesh's own hold before any recovery


class MergedSupervisor(hm.Supervisor):
    mesh_class = MergedMesh

    def __init__(self, args, specs, tools, profile):
        super().__init__(args, specs, tools)
        self.profile = profile
        if profile == "flight":  # greeting-control's terminal contract: a log, never the greeting
            self.tty = False
            self.style = hm.Style(False)
            self.events.plain_out = None
        self.flight = None
        self.curtain = None
        self.tap = None
        self.mesh.sup = self
        self.mesh.xm = XmPy(lambda t: self.say("py", t), flight_reason=self.flight_reason)
        self.xgen, self.xkey, self.commits = 0, b"", {}
        self.ceremony_t0 = 0.0
        self.announced = False
        self.shutting_down = False
        self.crew_notes = set()
        # greeting-control crew recovery (round-2 fix): same policy as hello-mesh's own recovery
        self.crew_budget = args.budget
        self.crew_dead_at = None
        self.crew_lockdown = False
        self.crew_healthy_since = None
        self.crew_recoveries = 0
        self.roster_acks = {}
        self.roster_cv = threading.Condition()

    # --- output -------------------------------------------------------------------
    def say(self, src, text):
        m = ROSTER_ACK.match(text) if src in ("rs", "c", "go") else None
        if m:
            with self.roster_cv:
                self.roster_acks[src] = int(m.group(1))
                self.roster_cv.notify_all()
        if self.profile == "flight":
            age = time.monotonic() - self.events.t0
            self.plain_print(f"[T+{age:07.2f}] {'MESH':8s} {src}: {text}")
            with self.events.lock:
                self.events.items.append((age, src, text))
            return
        super().say(src, text)

    def flight_note(self, level, message, age):
        if self.profile == "flight":
            self.plain_print(f"[T+{age:07.2f}] {level:8s} {message}")
        else:
            self.say("gc", f"{level:<8} {message}")

    def emit(self, line):
        if self.profile == "flight":
            self.plain_print(line)
        else:
            self.say("gc", line)

    def render_plain(self, text, now):
        if self.profile != "flight":
            super().render_plain(text, now)

    # --- the unified gate -----------------------------------------------------------
    def flight_summary(self):
        m = self.flight.mission if self.flight else None
        if m is None:
            return "flight director not started"
        faults = [f"{gc.NAMES[a]} vetoes {gc.NAMES[b]}: {r}" for (a, b), r in list(m.faults.items())[:1]]
        return f"unanimous round {m.rounds}/3" + (f"; {faults[0]}" if faults else "")

    def cross_faults(self, now):
        """Every non-OK verdict any node holds about a node of the OTHER mesh: (voter, subject, status)."""
        out = []
        mesh, xm = self.mesh, self.mesh.xm
        with mesh.lock:
            if not xm.peers:
                return [("py", "pl", "WAIT"), ("py", "js", "WAIT")]
            for n, p in xm.peers.items():
                st = xm.status(p, now)
                if st != "OK":
                    out.append(("py", n, st))
            for n in mesh.order[1:]:
                peer = mesh.peers[n]
                if peer.heard and not peer.exited and now - peer.last_seen <= hm.LATE_MS / 1000:
                    for x in xm.order:
                        st = peer.verdicts.get(x)
                        if st != "OK":
                            out.append((n, x, st or "?"))
            for n, p in xm.peers.items():
                if xm.status(p, now) == "OK":
                    for h in mesh.order:
                        st = p.cross.get(h)
                        if st != "OK":
                            out.append((n, h, st or "?"))
        return out

    def flight_reason(self, now):
        """Python's own share also carries greeting-control's gate (called under the mesh lock)."""
        f = self.flight
        m = f.mission if f else None
        if m is None or now - f.last_step > 0.25:
            return "xflight director not stepping"
        if not m.open:
            return f"xflight greeting-control not cleared ({self.flight_summary()})"
        for n, p in self.mesh.xm.peers.items():
            for h, st in p.cross.items():
                if st != "OK":
                    return f"xflight {n} reports {h}:{st}"
        return ""

    def unified(self, now, raw=None):
        text, missing = hm.Mesh.try_reconstruct(self.mesh, now)  # hello-mesh: shares only
        reasons = []
        if text is None:
            reasons.append(("hello-mesh", "shares withheld by " + ", ".join(missing) if missing
                            else "shares do not reconstruct"))
        f = self.flight
        m = f.mission if f else None
        if m is None or now - f.last_step > 0.25:
            reasons.append(("greeting-control", "flight director not stepping"))
        elif not m.open:
            reasons.append(("greeting-control", self.flight_summary()))
        cf = self.cross_faults(now)
        if cf:
            reasons.append(("cross-mesh", "; ".join(f"{NAME.get(a, a)} sees {NAME.get(b, b)} {s}" for a, b, s in cf[:3])))
        if text is not None:
            spec = raw if raw is not None else f.sample_python()
            if spec is None or spec != text.encode() or hashlib.sha256(spec).hexdigest() != PIN:
                reasons.append(("cross-check", "the reconstructed greeting differs from greeting-control's flight copy"))
        if self.shutting_down:
            reasons.append(("py", "shutting down"))
        return (text if not reasons else None), reasons

    def hm_fault_text(self, name, why):
        m = re.match(r"x?sees (\w+):(\S+)\s*(.*)", why)
        if m:
            return f"{NAME.get(name, name)} vetoes {NAME.get(m.group(1), m.group(1))}: {m.group(2)} {m.group(3)}".rstrip() + " (hello-mesh)"
        if why.startswith(("process exited", "TAMPERED", "silent", "not yet heard", "share stale")):
            return f"Python vetoes {NAME.get(name, name)}: {why} (hello-mesh)"
        return f"{NAME.get(name, name)} withholds consent: {why} (hello-mesh)"

    def gc_gate(self, raw, gc_open, stamp):
        """greeting-control's /state, extended: the other mesh's consent and evidence (flight thread)."""
        now = time.monotonic()
        text, reasons = self.unified(now, raw=raw)
        faults = [self.hm_fault_text(n, w) for n, w in hm.Mesh.veto_report(self.mesh, now)]
        faults += [f"{NAME.get(a, a)} vetoes {NAME.get(b, b)}: {XREASON.get(s, s)} (cross-mesh)"
                   for a, b, s in self.cross_faults(now)]
        faults += [f"Python vetoes the display: {w} ({k})" for k, w in reasons if k in ("cross-check", "py")]
        with self.mesh.lock:
            share_times = [p.share_at for p in self.mesh.peers.values() if p.share is not None]
        lease = int((min(share_times) + hm.TTL_MS / 1000) * 1000) if text and share_times else 0
        return {"payload": text if gc_open else None, "faults": faults, "lease_until": lease,
                "cross": self.cross_matrix(now), "mesh": self.mesh_summary(now, reasons)}

    def cross_matrix(self, now):
        rows = {}
        names = self.mesh.order + ["pl", "js"]
        for r in names:
            stale = self.matrix_row_stale(r, now)
            rows[r] = {c: self.matrix_cell(r, c, now, stale) for c in names if c != r}
        return {"gen": self.mesh.xm.gen, "rows": rows}

    def mesh_summary(self, now, reasons):
        mesh = self.mesh
        with mesh.lock:
            nodes = {n: ("OK" if (mesh.consent if n == "py" else mesh.peers[n].consent) else "NO") for n in mesh.order}
        return {"epoch": self.epoch, "consent": nodes, "reasons": [f"{k}: {w}" for k, w in reasons][:6]}

    def extra_vetoes(self, now):
        out = []
        f = self.flight
        if f is not None:
            for i, key in ((1, "pl"), (2, "js")):
                c = f.children.get(i)
                if c is not None and c.poll() is not None:
                    out.append((key, f"{NAME[key]} process exited ({hm.describe_exit(c.returncode)})"))
            m = f.mission
            if m is not None:
                for (a, b), reason in list(m.faults.items())[:4]:
                    out.append(("gc", f"{gc.NAMES[a]} vetoes {gc.NAMES[b]}: {reason}"))
                if not m.open and not m.faults:
                    out.append(("gc", f"greeting-control certifying: unanimous round {m.rounds}/3"))
        seen = set()
        for a, b, s in self.cross_faults(now):
            if (a, b) not in seen and len(seen) < 4:
                seen.add((a, b))
                out.append((a, f"cross-mesh: {NAME.get(a, a)} sees {NAME.get(b, b)} {s}"))
        if self.crew_dead_at is not None and not self.args.no_recover and not self.crew_lockdown and self.crew_budget > 0:
            left = max(0.0, CREW_QUARANTINE_S - (now - self.crew_dead_at))
            out.append(("gc", f"crew down: fresh greeting-control crew in {left:.1f}s "
                              f"(crew budget {self.crew_budget}/{self.args.budget})"))
        elif self.crew_lockdown:
            out.append(("gc", "crew LOCKDOWN: crew recovery budget exhausted"))
        if self.shutting_down:
            out.append(("py", "shutting down: greeting withdrawn"))
        elif self.curtain is not None and not self.curtain.ok():
            out.append(("tty", "the curtain is not armed, so the terminal may not show the greeting (browser panel unaffected)"))
        return out

    # --- hello-mesh extension points ----------------------------------------------
    def on_dealt(self, names, commits):
        self.ceremony_t0 = time.monotonic()
        self.announced = False
        self.commits = dict(commits)
        self.xgen += 1
        self.xkey = secrets.token_bytes(32)
        xp = self.flight.xports
        self.mesh.xm.configure(self.xgen, self.xkey, [("pl", "Perl", xp.get(1, 0)), ("js", "Node.js", xp.get(2, 0))])
        self.say("py", f"[XM1] Cross-mesh generation {self.xgen}: fresh key dealt to all six non-Python nodes.")

    def extra_node_config(self, spec):
        xp = self.flight.xports
        return f" xgen={self.xgen} xkey={self.xkey.hex()} xpeers=pl:{xp.get(1, 0)},js:{xp.get(2, 0)}"

    def on_mesh_live(self):
        ports = [("py", self.mesh.port)] + [(s["name"], self.mesh.peers[s["name"]].port) for s in self.specs]
        self.flight.configure(self.xgen, self.xkey, ports, self.commits)
        self.say("py", f"[XM1] {len(ports) * 2} cross-mesh links armed: every hello-mesh node now speaks directly to Perl and Node.js.")

    def internally_certified(self, now):
        m = self.mesh
        with m.lock:
            if not (m.reason == "OK" or m.reason.startswith("x")):
                return False
            for n in m.order[1:]:
                p = m.peers[n]
                if p.exited or p.tampered or not p.heard or now - p.last_seen > hm.LATE_MS / 1000:
                    return False
                if not (p.consent or p.reason.startswith("x")):
                    return False
        return True

    def certified(self, now):
        text, _ = self.unified(now)
        if text is not None:
            self.announced = True
            return ("UNANIMOUS CONSENT across BOTH meshes: every hello-mesh share verified, all nine greeting-control "
                    "cells green for three rounds, every cross-mesh link authenticated, and the reconstruction matches "
                    "the flight copy byte for byte. I may now say it. Barely.")
        if now - self.ceremony_t0 > hm.CEREMONY_CERT_TIMEOUT_S - 5 and self.internally_certified(now):
            return ("hello-mesh certified internally. The greeting still waits on the other mesh: "
                    + "; ".join(w for _, w in self.unified(now)[1]))
        return None

    def extra_state(self, state):
        f = self.flight
        if f is None:
            return
        for i, key, src in ((1, "pl", "inspector.pl"), (2, "js", "auditor.js")):
            c = f.children.get(i)
            state["nodes"][key] = {"pid": c.pid if c else 0, "lang": NAME[key], "port": f.xports.get(i, 0),
                                   "exe": str(GC_DIR / src), "mesh": "greeting-control"}
        state["flight"] = {"panel": f.url, "xgen": self.xgen, "copies": f.paths, "pids": f.pids}

    def port_names(self):
        names = {self.mesh.port: "py"}
        for n, p in self.mesh.peers.items():
            names[p.port] = n
        for i, key in ((1, "pl"), (2, "js")):
            names[self.flight.xports.get(i, -1)] = key
        return names

    def tick_hook(self, now):
        f = self.flight
        if f.error and "director" not in self.crew_notes:
            self.crew_notes.add("director")
            self.say("py", f"The greeting-control flight director crashed: {f.error}. The greeting stays withheld.")
        dead = [(key, c) for i, key in ((1, "pl"), (2, "js")) for c in [f.children.get(i)]
                if c is not None and c.poll() is not None]
        for key, c in dead:
            if key not in self.crew_notes:
                self.crew_notes.add(key)
                self.say("py", f"{NAME[key]} (pid {c.pid}) EXITED: {hm.describe_exit(c.returncode)}. " + self.crew_plan())
        if dead and self.crew_dead_at is None:
            self.crew_dead_at = now
        if self.healthy_since is None:
            self.crew_healthy_since = None
        elif self.crew_healthy_since is None:
            self.crew_healthy_since = now
        elif now - self.crew_healthy_since >= hm.BUDGET_REFILL_S and self.crew_budget < self.args.budget:
            self.crew_budget += 1
            self.crew_healthy_since = now
            self.say("py", f"greeting-control crew: {hm.BUDGET_REFILL_S:.0f}s of continuous health. "
                           f"Restoring one crew recovery ({self.crew_budget}/{self.args.budget}).")
        if (self.crew_dead_at is None or self.args.no_recover or self.crew_lockdown
                or self.stopping or self.shutting_down or now - self.crew_dead_at < CREW_QUARANTINE_S):
            return
        if self.crew_budget <= 0:
            self.crew_lockdown = True
            self.say("py", "greeting-control crew LOCKDOWN. Crew recovery budget exhausted. I will not keep "
                           "resurrecting a crew that keeps dying. The greeting stays withheld. Ctrl-C to exit.")
            return
        self.recover_crew()

    def crew_plan(self):
        if self.args.no_recover:
            return "--no-recover: greeting-control's original policy, so the greeting stays withheld until you restart."
        if self.crew_lockdown or self.crew_budget <= 0:
            return "No crew recoveries left, so the greeting stays withheld until you restart."
        return (f"The veto holds for {CREW_QUARANTINE_S:.0f}s, then the whole crew is replaced "
                f"(crew recovery budget {self.crew_budget}/{self.args.budget}).")

    def recover_crew(self):
        """Replace BOTH greeting-control workers: fresh flight copies, fresh SEQPACKET links, a fresh
        Mission, and a fresh XM1 generation so every hello-mesh node re-rosters the new ports."""
        f = self.flight
        self.crew_budget -= 1
        self.crew_recoveries += 1
        self.say("py", f"greeting-control CREW RECOVERY #{self.crew_recoveries} (budget left {self.crew_budget}/"
                       f"{self.args.budget}): retiring the survivor, then a fresh Perl and Node.js.")
        # 1. Retire the old crew first, so no frame signed with the old key is still in flight.
        for c in f.children.values():
            if c.poll() is None:
                c.terminate()
        for c in f.children.values():
            try:
                c.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                c.kill()
                c.wait()
        # 2. Spawn and adopt the new crew (both steps leave nothing behind if interrupted).
        try:
            crew = f.spawn_crew()
            try:
                f.swap(crew)
            except BaseException:
                if f.children is not crew["children"]:
                    f.discard(crew)
                raise
        except (RuntimeError, OSError) as e:
            self.say("py", f"greeting-control crew recovery FAILED: {e}. Trying again after another quarantine.")
            self.crew_dead_at = time.monotonic()
            return
        # 3. New cross-mesh generation: Python, then every live hello-mesh node, acknowledged...
        self.xgen += 1
        self.xkey = secrets.token_bytes(32)
        xp = f.xports
        with self.mesh.lock:
            self.mesh.xm.configure(self.xgen, self.xkey, [("pl", "Perl", xp[1]), ("js", "Node.js", xp[2])])
        roster = f"XROSTER gen={self.xgen} key={self.xkey.hex()} peers=pl:{xp[1]},js:{xp[2]}"
        live = [n for n, c in self.children.items() if c.popen.poll() is None and c.send(roster)]
        deadline = time.monotonic() + 1.0
        with self.roster_cv:
            while any(self.roster_acks.get(n) != self.xgen for n in live) and time.monotonic() < deadline:
                self.roster_cv.wait(0.05)
            late = [n for n in live if self.roster_acks.get(n) != self.xgen]
        if late:
            self.say("py", f"[XM1] {', '.join(late)} did not confirm generation {self.xgen} within 1s; arming anyway.")
        # 4. ...and only then the new crew, so no node ever sees a new-key frame it cannot verify.
        self.on_mesh_live()
        self.crew_dead_at = None
        self.crew_notes -= {"pl", "js"}
        self.write_state()
        self.say("py", f"[XM1] Cross-mesh generation {self.xgen}: new crew rostered (Perl pid {f.pids['pl']}, "
                       f"Node.js pid {f.pids['js']}). Certifying from scratch.")

    def header_extra(self):
        return f" · panel {self.flight.url}" if self.flight and self.flight.url else ""

    def extra_node_rows(self, now, cols):
        S, rows, xm, f = self.style, [], self.mesh.xm, self.flight
        m = f.mission
        for i, key in ((1, "pl"), (2, "js")):
            c = f.children.get(i)
            p = xm.peers.get(key)
            dead = c is None or c.poll() is not None
            last = f"{now - p.last_seen:.2f}s" if p and p.heard else "-"
            vote = (m.data.get("rows") or [None, None, None])[i] if m else None
            if dead:
                cons, reason = S("31", "GONE"), S("31", f"process exited: {hm.describe_exit(c.returncode) if c else '?'}")
            else:
                cons = S("32", vote) if vote == "GGG" else S("31", vote or "----")
                st = xm.status(p, now) if p else "WAIT"
                reason = f"HG1 votes {vote or '?'} · XM1 {st}"
            rows.append(f" {key:<5} {NAME[key]:<7} {c.pid if c else '-'!s:<8} {f.xports.get(i, 0):<6} "
                        f"{p.frames if p else 0:<7} {last:<8} " + hm.pad(cons, 9) + reason[: cols - 62])
        return rows

    def matrix_names(self):
        return list(self.mesh.order) + ["pl", "js"]

    def matrix_row_stale(self, row, now):
        if row in ("pl", "js"):
            p = self.mesh.xm.peers.get(row)
            return p is None or self.mesh.xm.status(p, now) in ("WAIT", "LATE", "DEAD")
        return super().matrix_row_stale(row, now)

    def matrix_cell(self, row, col, now, stale):
        xm, m = self.mesh.xm, self.flight.mission if self.flight else None
        gc_side = ("pl", "js")
        if row not in gc_side and col not in gc_side:
            return super().matrix_cell(row, col, now, stale)
        if row in gc_side and col in gc_side:  # greeting-control's own HG1 verdicts
            rows = m.data.get("rows") if m else None
            idx = {"pl": 1, "js": 2}
            r = rows[idx[row]] if rows and rows[idx[row]] else None
            return HG1_CODE.get(r[idx[col]], "?") if r else "?"
        if stale:
            return "?"
        if row in gc_side:  # a greeting-control worker's XM1 verdict on a hello-mesh node
            return xm.peers[row].cross.get(col, "?") if row in xm.peers else "?"
        if row == "py":  # worst of Python's two views: XM1 and greeting-control's HG1 row
            p = xm.peers.get(col)
            x = xm.status(p, now) if p else "WAIT"
            rows = m.data.get("rows") if m else None
            h = HG1_CODE.get(rows[0][{"pl": 1, "js": 2}[col]], "?") if rows and rows[0] else "?"
            return x if x != "OK" else h
        return self.mesh.peers[row].verdicts.get(col, "?")

    def extra_panel(self, now, cols):
        S = self.style
        m = self.flight.mission
        out = [""]
        if m is not None:
            rows = m.data.get("rows") or []
            row_txt = "  ".join(f"{gc.NAMES[i]}:{r or '---'}" for i, r in enumerate(rows))
            out.append(S("1", " GREETING-CONTROL ") + S("90", "(its own 3×3 HG1 consensus, Python/Perl/Node.js order) ")
                       + f"{row_txt}  rounds {m.rounds}/3  phase {m.data.get('phase', '?')}")
        out.append(S("90", f" XM1 generation {self.mesh.xm.gen} · 8 cross-mesh links · browser panel {self.flight.url}"))
        return out

    def render(self, text=None, missing=None):
        if text is not None and not self.announced:
            self.announced = True
            self.say("py", "UNANIMOUS CONSENT across BOTH meshes. The greeting may be shown, re-verified every frame.")
        if self.tty and text is not None and self.curtain is not None and not self.curtain.ok():
            text = None
        super().render(text, missing)

    def before_frame_write(self, shown):
        if self.curtain is not None:
            if shown and not self.shutting_down:
                self.curtain.lease(*self.box_rows)
            else:
                self.curtain.disarm()

    # --- lifecycle ------------------------------------------------------------------
    def stop_children(self, orderly=True, quiet=False):
        if self.stopping and self.flight is not None:
            self.flight.stop(force=self.force or not orderly)
        super().stop_children(orderly=orderly, quiet=quiet)

    def sweep_untracked(self):
        n = super().sweep_untracked()
        if not os.path.isdir("/proc"):
            return n
        tracked = {c.pid for c in (self.flight.children.values() if self.flight else [])}
        for d in os.listdir("/proc"):
            if not d.isdigit() or int(d) in tracked:
                continue
            try:
                ppid = int(open(f"/proc/{d}/stat").read().rsplit(") ", 1)[1].split()[1])
                cmd = open(f"/proc/{d}/cmdline", "rb").read().decode(errors="replace")
            except (OSError, IndexError, ValueError):
                continue
            if ppid == os.getpid() and ("inspector.pl" in cmd or "auditor.js" in cmd or str(BUILD) in cmd):
                try:
                    os.kill(int(d), signal.SIGKILL)
                    os.waitpid(int(d), 0)
                    n += 1
                except (OSError, ChildProcessError):
                    pass
        return n

    def teardown(self, why):
        if self.stopping:
            return
        if self.tty and self.dashboard:
            self.shutting_down = True
            try:
                self.render(None, None)  # one last frame: the greeting withdrawn, on purpose
            except Exception:  # noqa: BLE001
                pass
        self.shutting_down = True
        if self.curtain is not None:
            self.curtain.disarm()
        super().teardown(why)
        if self.flight is not None:
            self.flight.stop(force=True)
            crew = [c for c in self.flight.children.values() if c.poll() is None]
            self.say("py", "greeting-control crew (Perl, Node.js) reaped too. Zero orphans across both meshes."
                     if not crew else f"WARNING: {len(crew)} greeting-control worker(s) may survive")
        if self.curtain is not None:
            self.curtain.stop()
        if self.tap is not None:
            self.tap.close()


# ===========================================================================
#  Entry point
# ===========================================================================
def main(argv=None):
    ap = argparse.ArgumentParser(description="hello-mesh × greeting-control: two paranoid meshes, one greeting.")
    ap.add_argument("--plain", action="store_true", help="line output instead of the live dashboard")
    ap.add_argument("--no-recover", action="store_true", help="never recover: no hello-mesh ceremony, no fresh greeting-control crew (round-1 behaviour of both)")
    ap.add_argument("--budget", type=int, default=3, help="max back-to-back recoveries, counted separately for hello-mesh ceremonies and greeting-control crews (default 3)")
    ap.add_argument("--nodes", default=None, help="hello-mesh node subset, e.g. rs,c (default: all available)")
    ap.add_argument("--rebuild", action="store_true", help="recompile every native component from source")
    ap.add_argument("--port", type=int, default=0, help="browser panel port (default: an unused port)")
    ap.add_argument("--profile", choices=("mesh", "flight"), default="mesh",
                    help="terminal contract: 'mesh' = hello-mesh's dashboard/plain lines; "
                         "'flight' = greeting-control's flight log (never prints the greeting)")
    ap.add_argument("--signal-exit", choices=("conventional", "zero"), default=None,
                    help="exit status after Ctrl-C/SIGTERM: 130/143 (hello-mesh) or 0 (greeting-control). "
                         "Default follows the profile")
    ap.add_argument("--check", action="store_true", help="audit toolchains and exit")
    ap.add_argument("--build-only", action="store_true", help="build every native component, then exit")
    ap.add_argument("--install-deps", action="store_true", help="install missing toolchains (asks first)")
    ap.add_argument("--yes", action="store_true", help="with --install-deps: don't ask")
    args = ap.parse_args(argv)
    args.budget = max(0, args.budget)
    zero = args.signal_exit == "zero" or (args.signal_exit is None and args.profile == "flight")
    if not 0 <= args.port <= 65535:
        ap.error("port must be 0..65535")

    if args.install_deps:
        return install_deps(args.yes)
    found, req, opt = check_toolchains()
    linux = sys.platform == "linux" and hasattr(os, "memfd_create")
    if args.check:
        report(found, req, opt)
        return 0 if not req and linux else 2
    if req or not linux:
        report(found, req, opt)
        print("\nBoth meshes need all of these. Refusing to greet.")
        return 2

    specs = [s for s in hm.NODE_SPECS if found[s["tool"]]]
    if args.nodes:
        wanted = {n.strip() for n in args.nodes.split(",")}
        specs = [s for s in specs if s["name"] in wanted]
    tools = {"rustc": found["rustc"], "cc": found["cc"], "go": found["go"]}
    sup = MergedSupervisor(args, specs, tools, args.profile)

    def on_term(signum, _frame):
        raise Shutdown(signal.Signals(signum).name)

    signal.signal(signal.SIGINT, signal.default_int_handler)  # Ctrl-C ALWAYS works (see README)
    signal.signal(signal.SIGTERM, on_term)
    if signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN:
        signal.signal(signal.SIGHUP, on_term)
    signal.signal(signal.SIGUSR1, lambda s, f: setattr(sup.mesh, "flag_tamper", True))
    signal.signal(signal.SIGUSR2, lambda s, f: setattr(sup.mesh, "flag_lie", True))

    code, reason = 0, "finished"
    try:
        sup.say("py", "hello-mesh × greeting-control: initiating the two-mesh greeting certification pipeline.")
        b = Builder(found["cc"], sup.say)
        tether = b.helper("tether", args.rebuild)
        curtain_bin = b.helper("curtain", args.rebuild)
        for spec in specs:
            hm.ensure_built(spec, tools, args.rebuild, sup.say, runner=b.guarded_run)
        if args.build_only:
            sup.say("py", "Everything built. --build-only: not greeting anyone today.")
            return 0
        flight = Flight(args.port, sup.flight_note, sup.emit)
        flight.gate = sup.gc_gate
        sup.flight = flight
        flight.launch(tether)
        flight.start()
        sup.emit(f"DISPLAY {flight.url}/  |  Ctrl-C ends the mission.")
        if sup.tty:
            sup.curtain = Curtain(curtain_bin)
        try:
            sup.tap = Tap(sup)
        except OSError as e:
            sup.say("py", f"protocol tap unavailable ({e}); everything else is unaffected")
        sup.run()
    except KeyboardInterrupt:
        reason, code = "Ctrl-C", 130
    except (Shutdown, hm.Shutdown) as e:
        reason, code = str(e), 143
    except (hm.BuildError, RuntimeError, OSError) as e:
        reason, code = "startup failure", 1
        sup.say("py", str(e))
    finally:
        sup.teardown(reason)
    return 0 if zero and code in (130, 143) else code
