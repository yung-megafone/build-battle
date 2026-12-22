# hello-mesh × greeting-control

Two paranoid "Hello, World!" programs, merged without losing a single phobia.

Seven processes in six languages now guard thirteen bytes: Python, Rust, C and Go
from **hello-mesh**, and Python, Perl and Node.js from **greeting-control**. The two
Pythons are one process. Both meshes run at full strength, each speaking its own
protocol between its own nodes, and a third protocol, **XM1**, lets every node of one
mesh audit every node of the other directly. No bridge sits in the middle to be
trusted. The greeting appears only when both meshes have certified themselves and
each other. It disappears from every display when any node anywhere objects.

---

## Run it, stop it

From this folder on Linux:

```sh
python3 main.py     # hello-mesh's terminal contract: the live dashboard (or --plain lines)
./run               # greeting-control's terminal contract: the flight log, never the greeting
```

Either command starts everything:

- the toolchain check
- the first-run build of the Rust, C and Go nodes and two small C helpers (cached after that)
- both meshes
- the dashboard (in a terminal) and the browser panel (always; its URL is printed as `DISPLAY http://127.0.0.1:…`)

**Stop:** Ctrl-C, at any moment. A second Ctrl-C skips the orderly wait. `kill -TERM`
works too. `kill -9` of the Python process takes every other process with it.

| Flag | Effect |
|---|---|
| `--plain` | line output instead of the dashboard (`GREETING: …` / `WITHHELD: …`) |
| `--profile mesh\|flight` | terminal contract; `./run` passes `flight` |
| `--signal-exit conventional\|zero` | exit status after Ctrl-C/SIGTERM: 130/143 (hello-mesh) or 0 (greeting-control); follows the profile |
| `--port N` | fixed browser-panel port (greeting-control's flag) |
| `--budget N` | recoveries allowed back to back, counted separately for hello-mesh ceremonies and greeting-control crews (default 3) |
| `--no-recover` | round-1 behaviour of both: no ceremonies, no fresh crews |
| `--nodes rs,c` | hello-mesh node subset |
| `--rebuild` | recompile every native component |
| `--check` / `--install-deps [--yes]` | audit toolchains / install the missing ones |
| `--build-only` | build everything, then exit |

### Bootstrap

`python3 main.py --check` (and `./run`, on every launch) checks both codebases'
toolchains: CPython 3.8+, a C compiler, rustc, Go (optional, as in round 1),
Perl 5.16+ with Digest::SHA, Time::HiRes, Fcntl, Errno and Socket, and Node.js 12+.
For each missing one it prints the exact install command for the detected package
manager (APT, DNF, APK, Pacman, Zypper, XBPS, Portage, with a Nix fallback).
`--install-deps` runs those commands after asking first. There are no pip, npm or CPAN
dependencies.

---

## Topology

```
  hello-mesh: HB1 full mesh                     greeting-control: HG1 full mesh
  HMAC-signed UDP · 4 nodes · 12 directed links  SEQPACKET + return receipts · 3 nodes · 6 directed links

        rs (Rust) ─────── c (C)                         pl (Perl) ─────── js (Node.js)
            │    ╲      ╱    │                                 ╲           ╱
            │      ╲  ╱      │   every pair                      ╲       ╱
            │      ╱  ╲      │   (rs─go too)                       ╲   ╱
         go (Go) ─────── py ─┼──────────── the same process ─────── Python
                             │
           ╔═════════════════╧═════════════════════════════════════════════╗
           ║ python3 main.py: hello-mesh node "py" + greeting-control voter  ║
           ║ "Python": dashboard · browser panel · unified gate · tap        ║
           ╚═════════════════════════════════════════════════════════════════╝

  XM1 (HMAC-signed UDP, per-generation key) links every hello-mesh node to every greeting-control worker:
        py ⇄ pl    rs ⇄ pl    c ⇄ pl    go ⇄ pl
        py ⇄ js    rs ⇄ js    c ⇄ js    go ⇄ js            8 links · 16 directed
```

### Protocol map

| from ↓ / to → | py | rs | c | go | pl | js |
|---|---|---|---|---|---|---|
| **py** | | HB1 | HB1 | HB1 | HG1 + XM1 | HG1 + XM1 |
| **rs** | HB1 | | HB1 | HB1 | XM1 | XM1 |
| **c** | HB1 | HB1 | | HB1 | XM1 | XM1 |
| **go** | HB1 | HB1 | HB1 | | XM1 | XM1 |
| **pl** | HG1 + XM1 | XM1 | XM1 | XM1 | | HG1 |
| **js** | HG1 + XM1 | XM1 | XM1 | XM1 | HG1 | |

HB1 is still validated by hello-mesh's four validators (Python, Rust, C, Go), and HG1
by greeting-control's three (Python, Perl, Node.js). Neither protocol was changed.
**XM1** is spoken in addition to them, and is validated independently in all six
languages.

### Prove it on the wire

```sh
python3 tap.py --summary 2       # counts every HB1, HG1 and XM1 frame in both directions; exits 0 only if all three are live
python3 tap.py                   # live, colour-coded frame stream (--proto XM1 to filter, --count N to stop)
python3 tap.py --strace pl       # the raw wire of ANY node, e.g. the Perl⇄Node.js HG1 link that never touches Python
```

The built-in tap is served by the merged Python on `runtime/tap.sock` and needs no
privileges. `--strace` needs `strace` and ptrace permission.

---

## XM1: the cross-mesh protocol

```
XM1|gen|sender|seq|stamp_ms|bytes|claim|share|native|cross|rcpt|hmac
```

| Field | Borrowed from | Checked by the receiver |
|---|---|---|
| `hmac` = HMAC-SHA256(per-generation key, body) | HB1 | constant-time compare; failure is a forgery **alarm** (3 s hold) |
| `gen` | HB1 epochs | frames from an older generation are ghosts and are ignored; each ceremony or crew recovery deals a fresh key |
| sender + source port | HB1 | the name must match the rostered port, or the frame raises an alarm |
| `seq` | HB1 + HG1 | must advance. hello-mesh receivers treat a replay as an alarm (HB1 semantics); greeting-control receivers treat it as a `SEQ` fault on the sender (HG1 semantics) |
| `stamp_ms` (CLOCK_MONOTONIC) | HG1 | no backward or future clocks |
| `bytes` + `claim` | HG1 | the receiver recomputes SHA-256 of the bytes itself, compares them with its *own* reference, and checks the pinned digest (`py` sends `-`: in its hello-mesh role it holds no integrity copy, so its share is what gets checked) |
| `share` | HB1 | a hello-mesh node discloses its share while consenting; greeting-control receivers hash it against the ceremony's commitment |
| `native` | HG1 | the sender's own native vote row (greeting-control's `GGG`), so hello-mesh nodes see greeting-control's verdicts first-hand |
| `cross` | new | the sender's verdict on every node of the other mesh |
| `rcpt` | HG1 | return receipts for the receiver's recent frames. A one-way link is a fault (`RCPT`) |

Statuses: `OK WAIT LATE(0.7 s) DEAD(1.5 s) BYTES CLAIM SHARE FRAME SEQ RCPT ALARM`.

**Cross-monitoring is first-hand.** Rust, C and Go each hash Perl's and Node.js's bytes
themselves. Perl and Node.js each hash Rust's, C's and Go's bytes and shares
themselves. Nobody forwards "the other mesh is fine".

### How each mesh enforces the other's veto

- **greeting-control → hello-mesh, by math.** A hello-mesh node withholds its XOR share
  unless every greeting-control native row it receives over XM1 is `GGG` (`xflight`)
  and its own cross verdicts are all OK (`xsees`). Without every share, nobody can
  rebuild the greeting. Python withholds its own share unless greeting-control's
  Mission is open. Cross reasons carry an `x` prefix and are evaluated after
  hello-mesh's own checks, so hello-mesh's reasons always win the display line.
- **hello-mesh → greeting-control, by the gate.** greeting-control's Mission takes a
  `gate`. The browser payload is non-null only if the Mission is open (9 cells × 3
  rounds) **and** hello-mesh's shares reconstruct **and** no node holds a cross fault
  **and** the reconstruction equals the flight copy byte for byte and matches the pinned
  digest. Each of hello-mesh's faults is added to greeting-control's `faults` list with
  voter, subject and reason.

The displayed text always comes from the share reconstruction. greeting-control's copy
is only ever compared against it.

---

## Where the designs conflicted, and how each was resolved

| Conflict | hello-mesh says | greeting-control says | Resolution (both guarantees still hold) |
|---|---|---|---|
| Who the Python node is | `py`, launched by the user, holds one share | `Python`, launched by the user, one of three voters | **One process does both jobs and runs both validators.** Each original suite asserts that its Python is the launched process, so it can't be split. It is watched by all five other nodes, over HB1, HG1 and XM1. |
| Holding the greeting | the UI forgets it after dealing (0 literals in `main.py`) | Python samples its own memfd flight copy every 15 ms | The **display path** only ever uses the share reconstruction. The flight copy exists, as greeting-control requires, but is only compared byte for byte against the reconstruction. hello-mesh's `main.py` and every `merge/` file still contain 0 greeting literals. See Limitations. |
| Terminal output | dashboard showing the greeting | the terminal is a flight log; the greeting lives only in the browser | **Profiles.** `python3 main.py` keeps hello-mesh's contract; `./run` keeps greeting-control's (it never prints the greeting). The browser panel runs in both. |
| Exit status on signal | 130 / 143 | 0 | Follows the profile; `--signal-exit` overrides. |
| Spawning the workers | the supervisor runs threads (mesh rx/beat; now also the flight director) | `preexec_fn` arms PDEATHSIG, which is unsafe in a threaded parent | A 1-page C exec shim (`merge/tether.c`) arms PDEATHSIG and checks the parent PID **before** the interpreter starts. Same guarantee, thread-safe. |
| Replay | an alarm (forgery class) | a `SEQ` fault on the sender | On XM1, each receiver keeps its own mesh's semantics. |
| Silence thresholds | LATE 0.7 s, DEAD 1.5 s | veto at 600 ms | HB1 and HG1 keep their own values. XM1 uses hello-mesh's. |
| Recovery | ceremonies: 5 s hold, budget 3, LOCKDOWN | a dead worker's seat stays empty until restart | greeting-control gains **crew recovery** under hello-mesh's policy (fix 3 below). The death still vetoes and is still named by both survivors. `--no-recover` restores round 1 exactly, for both. |
| The HUP wire drill | n/a | cycles HG1 frame corruptions | It stays HG1 only. Corrupting XM1 too would trip hello-mesh's 3 s forgery alarm and change the drill's documented recovery. Forged XM1 has its own drill (`chaos.py xforge`). |

---

## Displays

**Terminal dashboard** (`python3 main.py` in a TTY). hello-mesh's dashboard, unchanged
in layout. It now shows six node rows (py, rs, c, go, pl, js), the full 6×6
surveillance matrix (every node's verdict on every other node, HB1 and XM1), a
greeting-control row line, the XM1 generation and the panel URL. The greeting is drawn
only while the **curtain** is armed (fix 1).

**Browser panel** (always on). greeting-control's panel, unchanged in behaviour,
including its self-expiring 260 ms lease. It gains a *Merged surveillance matrix*
section. The lease is additionally capped by the oldest hello-mesh share's TTL, so the
pixels can't outlive either mesh's evidence. `/state` keeps its original fields and
adds `cross` (6×6 verdicts, generation) and `mesh` (hello-mesh consent per node, reasons).

**Every fault reaches both views.** The dashboard's veto list names hello-mesh and
greeting-control faults alike. The panel's `faults` list carries
`"<voter> vetoes <subject>: <reason> (hello-mesh | cross-mesh)"` next to
greeting-control's own entries.

---

## Lifecycle

- **One command** builds what's needed and starts both meshes. Builds run inside
  `tether warden` (fix 2), so a compiler is inside the death cascade from its first
  instruction.
- **kill -9 of Python:** hello-mesh's four layers kill its nodes (PDEATHSIG,
  getppid, stdin EOF, UI silence). greeting-control's workers die by PDEATHSIG (armed by
  the tether before exec), a getppid check every audit, Python's link closing, and the
  XM1 control link closing (fix 4). The warden kills any compiler's whole process
  group. The curtain wipes the terminal (fix 1). Measured: zero processes left, 2–36 ms.
- **Ctrl-C at any moment** (bootstrap, build, ceremony, display, mid crew recovery)
  runs hello-mesh's orderly teardown. Workers are reaped too, and a `/proc` sweep
  catches anything mid-spawn (node binaries, perl/node workers, tethers). SIGINT is
  installed explicitly even if inherited as ignored.
- **No respawn loop can block shutdown.** Both recoveries are budgeted, and neither
  starts once teardown has begun.

---

## Fault drills

Run the system in one terminal and these in another. `chaos.py` lives in
`hello-mesh/`. It reads PIDs and paths from `hello-mesh/run/state.json` and checks
`/proc/<pid>/cmdline` before signalling.

### hello-mesh's drills (unchanged)

| Command | What you see now |
|---|---|
| `chaos.py kill c` | Greeting gone from both displays within ~120–200 ms. Python names `c`. rs/go report it LATE then DEAD over HB1, **and Perl and Node.js report C dead over XM1**. Recovery ceremony after 5 s, new XM1 generation, greeting back. |
| `chaos.py tamper rs` | Rust's self-audit vetoes, py/c/go flag `rs is TAMPERED`, **and Perl and Node.js veto Rust with `BYTES`** (they hash Rust's XM1 bytes themselves). |
| `chaos.py lie go` | Go never confesses. py/rs/c catch it by hashing its share, **and Perl and Node.js catch it with `SHARE`** (hash vs. commitment). |
| `chaos.py tamper py` | rs/c/go flag Python itself. |
| `chaos.py freeze rs` / `thaw rs` | LATE, DEAD, veto (Perl and Node.js see it over XM1 too); on thaw Rust blames its own stall and the mesh re-certifies without a ceremony. |
| `chaos.py forge` | HB1 forgery alarm at every recipient, 3 s hold, then re-certification. |
| `chaos.py killpy` / `ctrlc` | everything from both meshes gone; non-zero exit if anything survives |
| `chaos.py status` | PIDs, ports and state of all six nodes |

### greeting-control's drills (unchanged; paste the `PY_PID=…` line from the log first)

| Drill | Command | What you see now |
|---|---|---|
| Alter one byte | `printf %s 'Jello, World!' > "$PERL_COPY"` (or `chaos.py corrupt pl`) | All three voters name Perl, **and Rust, C, Go and py veto Perl with `BYTES`**. Restore with `printf %s 'Hello, World!' > "$PERL_COPY"` (or `chaos.py restore pl`). |
| Empty / oversize | `: > "$NODE_COPY"` / `printf '%065d' 0 > "$NODE_COPY"` | byte-comparison / read-limit veto, as in round 1 |
| False checksum | `kill -USR2 "$NODE_PID"` (`chaos.py falseclaim`) | Python and Perl veto Node's claim, **and Rust, C and Go report `CLAIM`**. Repeat to repair. |
| Break only Perl → Node | `kill -USR1 "$PERL_PID"` (`chaos.py isolate`) | Node vetoes Perl (late) and Perl vetoes Node (receipt), **so Rust, C and Go withhold their shares (`xflight`)**. Repeat to reconnect. |
| Freeze a worker | `kill -STOP "$NODE_PID"` / `-CONT` | Python and Perl veto Node, **and rs/c/go see it LATE over XM1**. Recovers on CONT, with no ceremony. |
| Corrupt a wire frame | `kill -HUP "$NODE_PID"` (`chaos.py wire`) | cycles bad version, replay, future clock, normal (HG1) |
| Kill a worker | `kill -KILL "$PERL_PID"` | Python reports the signal and Node its closed socket, **and rs/c/go declare Perl dead over XM1**. Now: 5 s quarantine, then a fresh crew (fix 3). |
| Freeze the director | `kill -STOP "$PY_PID"` | the browser lease expires, **the curtain wipes the terminal**, rs/c/go see py go silent, and Perl/Node veto Python. CONT: the roll call rebuilds. |
| Kill the director | `kill -KILL "$PY_PID"` | browser blanks, terminal curtained, every process of both meshes gone |
| Orderly shutdown | Ctrl-C / `kill -TERM "$PY_PID"` | both meshes reaped, display lease lost |

### New cross-mesh drills

| Command | What it proves |
|---|---|
| `chaos.py xforge [as-node]` | an XM1 frame impersonating Perl with a bad HMAC: py, rs, c and go raise forgery alarms, and Node.js flags it in its own cross verdicts |
| `chaos.py kill pl` / `freeze js` / `thaw js` | hello-mesh's chaos tool now reaches greeting-control's workers |
| `chaos.py corrupt py\|pl\|js` | overwrite a live flight copy, then `restore` |
| `chaos.py isolate` · `falseclaim` · `wire` | greeting-control's signal drills, named |
| `python3 tap.py --summary 2` | all three protocols live in both directions |

`chaos.py tamper pl` and `lie js` are refused with an explanation. Those are hello-mesh
drills; greeting-control's equivalents are `corrupt` and `falseclaim`.

---

## Proving it

```sh
python3 test_all.py          # build once, then every suite below (~4.5 min)
python3 test_all.py --quick  # skips the two cold-build checks
```

| Suite | Origin | Checks | Launches |
|---|---|---|---|
| `greeting-control/tests/acceptance.py` | Codex, round 1 | 15 drills | the merged `./run` |
| `hello-mesh/gauntlet.py` | Claude, round 1 | 17 | the merged `main.py` |
| `hello-mesh/conformance.py` | Claude, round 1 | 69 | the node binaries (file unchanged) |
| `tests/crossmesh.py` | round 2 | 29 | the merged `main.py`, real signals, a real pty |

The cross-mesh suite injects a fault into one mesh, then asks **the other** mesh's
nodes what they saw:

- Rust, C and Go answer through their own logs and HB1 verdicts.
- Perl and Node.js answer through their own XM1 verdicts, as served on `/state`.

Both displays must withdraw together. It covers:

- both meshes certifying;
- the tap;
- a greeting-control veto enforced by withheld shares;
- Perl's copy corrupted, Node's claim falsified and Node frozen, each seen by Rust, C and Go;
- forged XM1;
- Rust tampered and Go lying, each seen by Perl and Node.js;
- C killed, then self-healing;
- the merged Python frozen;
- Perl killed, crew recovery and lockdown;
- `--no-recover`;
- kill -9 and Ctrl-C mid crew recovery;
- the curtain against freeze and kill -9;
- kill -9 and Ctrl-C during a cold first-run build;
- every round-1 bug fix (each with its own proof, below).

---

## Preservation manifest

Every feature, check, drill and test from both codebases, and where it lives now.
"Unchanged" means the original code still runs. `hello-mesh/` and `greeting-control/`
are the originals plus the inert hooks listed in [What changed in the original files](#what-changed-in-the-original-files).

### hello-mesh

| Original feature | Where it lives now | Status / proof |
|---|---|---|
| Python, Rust, C, Go nodes; HB1 full mesh over HMAC-signed UDP | `hello-mesh/main.py` `Mesh`, `hello-mesh/nodes/*` | unchanged; `tap.py` shows HB1 live; conformance 69/69 |
| 200 ms beat, LATE 700 ms, DEAD 1.5 s, TTL 800 ms, cert 5 audits | constants in `hello-mesh/main.py`, sent to every node | unchanged |
| Jury of 7 witnesses, pinned SHA-256 | `Supervisor.ceremony` | unchanged |
| XOR shares, commitments, each node dealt only its own share | `Supervisor.ceremony` | unchanged |
| The UI forgets the greeting (0 literals in `main.py`) | `hello-mesh/main.py`, `merge/*.py` | unchanged: 0 literals in `hello-mesh/main.py`, `main.py`, `merge/*.py` (greeting-control's own `main.py` always had its specimen) |
| Consent-gated share release, 5 clean audits, hysteresis | every node | unchanged; cross reasons only ever **add** reasons to withhold |
| Per-frame reconstruction, re-hash vs. pin, zeroize | `Mesh.try_reconstruct` | unchanged; the merged gate calls it first, then adds conditions |
| Every node reconstructs and checks against its own derivation (RECON) | every node | unchanged |
| N-version crypto: KATs at startup, cross-language challenge per ceremony | nodes + `ceremony` | unchanged |
| Canary vaults, zeroization, self-stall detection | nodes | unchanged; the stall re-baseline also covers XM1 peers |
| Hardened builds, warning-free under strict gcc/clang, `-D warnings`, `go vet`/`gofmt` | `ensure_built` | unchanged; XM1 additions compile clean under the same flags |
| Pre-flight binary verification, build manifest, cache | `ensure_built` | unchanged; builds now run under the warden |
| Personalities in the event feed | nodes + `main.py` | unchanged |
| Death cascade (PDEATHSIG, getppid, stdin EOF, 15 s UI silence) | nodes | unchanged |
| Children ignore SIGINT; orderly teardown; double Ctrl-C; explicit SIGINT handler | `Supervisor.teardown` | unchanged |
| `/proc` sweep of untracked children | `sweep_untracked` | extended to perl/node workers and tethers |
| Budgeted recovery ceremonies, refill per 120 s, LOCKDOWN | `Supervisor.run` | unchanged; each ceremony also deals a new XM1 generation |
| Terminal dashboard, `--plain` | `Supervisor.render` | unchanged layout; extra rows through hooks; greeting shown only while the curtain is armed |
| Toolchain audit, `--install-deps` | `merge/fused.py check_toolchains` | extended to Perl (and its modules) and Node.js |
| `state.json` for chaos.py | `write_state` | unchanged keys; adds pl/js and `flight` |
| `chaos.py`: kill, tamper, lie, freeze, thaw, forge, killpy, ctrlc, status | `hello-mesh/chaos.py` | unchanged; new commands added |
| `gauntlet.py` (17 checks) | `hello-mesh/gauntlet.py` | assertions unchanged; launches the merged entry; the orphan scan is **wider** (also catches workers and anything under the merged `build/`) |
| `conformance.py` (69 checks) | `hello-mesh/conformance.py` | file unchanged |

### greeting-control

| Original feature | Where it lives now | Status / proof |
|---|---|---|
| Python, Perl, Node.js voters; three SEQPACKET socketpairs; the Perl⇄Node link independent of Python | `merge/fused.py Flight.spawn_crew` (same construction as `spawn_workers`) | unchanged; `tap.py --strace pl` shows the Perl⇄Node HG1 link |
| One writable memfd specimen per voter, exposed as `/proc/<pid>/fd/<n>` | `spawn_crew` / `launch` | unchanged; drill variables printed as before |
| 15 ms audit, 120 ms heartbeat, change-triggered sends | `Mission.step` (flight-director thread), worker loops | unchanged |
| HG1 frame: bytes, SHA-256 claim, seq, monotonic stamp, three votes, receipts | `greeting-control/*` | unchanged; `tap.py --proto HG1` |
| Receiver checks: own SHA-256, own reference, pinned digest, socket identity, seq, clocks, receipts | each voter | unchanged (Python's SHA-256 is now its own: fix 6) |
| Nine cells, three unanimous rounds, one veto resets | `Mission` | unchanged; the merged gate only adds conditions |
| Silence veto at 600 ms | `Mission` | unchanged |
| Browser panel; 260 ms lease, shortened by evidence lifetime and request time; blank on lost connection or hidden tab | `greeting-control/panel.html`, `serve_client` | unchanged; lease also capped by the hello-mesh share TTL; matrix section added |
| `/state` (`payload` null while withheld) | `serve_client` | unchanged fields; `cross`, `mesh` added |
| Flight log (PREFLIGHT, MANIFEST, VETO, ROLLCALL …) with voter, subject, reason | `Mission.note` | unchanged text; printed verbatim with `./run`, in the event feed with `main.py` |
| PDEATHSIG + parent check before exec | `merge/tether.c exec` | same guarantee via an exec shim (thread-safe) |
| Orderly shutdown: terminate, reap, SIGKILL a stuck worker | `Flight.stop` | unchanged sequence |
| `./run` + dependency check + one install command per package manager; `--check`; `--port` | merged `run`, `check_toolchains` | covers both codebases |
| A fresh mesh each launch | `launch` | unchanged |
| Exit 0 on Ctrl-C/SIGTERM | `--profile flight` | unchanged under `./run` |
| A killed voter's seat stays empty until restart | crew recovery (fix 3) | **improved** by default; `--no-recover` restores it exactly |
| Ten manual drills | see [Fault drills](#fault-drills) | all work as documented; `chaos.py` names for each |
| `tests/acceptance.py` (15 drills) | `greeting-control/tests/acceptance.py` | assertions unchanged; launches the merged `./run`. One assertion is re-expressed for a parent that also has hello-mesh children, and is just as strict (see the diff map) |

---

## Round-1 bug fixes (tiebreaker)

Each fix is documented on its own here: what was wrong, how it was fixed, and the check
that proves it (all in `tests/crossmesh.py`, all passing). None removes a feature.

### 1. hello-mesh: an approved greeting stayed on a frozen or dead terminal

**Wrong:** a terminal can't take pixels back once its writer stops. If the UI froze or
was killed, the last approved greeting stayed visible.

**Fix:** `merge/curtain.c`, a tiny dead-man switch in its own session holding a dup of
the terminal. The UI renews a lease (TTL and rows) every frame and draws the greeting
only after the curtain acknowledges it is armed. When the lease lapses (frozen UI) or
the UI dies (PDEATHSIG), the curtain overwrites the greeting rows with
`GREETING WITHDRAWN BY THE CURTAIN`, drains the terminal and exits.

**Proof:** *curtain vs. a frozen UI*: SIGSTOP with the greeting on screen, wiped in
~255 ms. *curtain vs. kill -9*: wiped 0 ms after SIGKILL. Both run on a real pty.

### 2. hello-mesh: first-run build tools were outside the death cascade

**Wrong:** killing Python during the first-run build left `go build` and its children
running.

**Fix:** `merge/tether.c warden`. Every build command runs under a warden that is a
child subreaper with PDEATHSIG, and runs the compiler in its own process group. When the
parent dies or a stop arrives, it kills the whole group plus anything reparented to it,
reaps everything, and passes the exit status through.

**Proof:** *kill -9 during the cold first-run build* and *Ctrl-C during the cold
first-run build*: a fresh copy is killed mid-compile, and every build process is gone
within 35 ms (kill -9) / 320 ms (Ctrl-C).

### 3. greeting-control: a killed worker withheld the greeting until a manual restart

**Wrong:** no recovery; the seat stayed empty forever.

**Fix:** crew recovery under hello-mesh's own policy. The death is a veto first: both
survivors name it and every display withdraws. It holds through a quarantine of
`RECOVER_COOLDOWN_S` (5 s, the same hold hello-mesh uses before a ceremony). Then:

1. The survivor is retired, so no frame signed with the old key is in flight.
2. Fresh memfds, all three SEQPACKET links and both workers are spawned through the
   tether; if interrupted, nothing survives.
3. The flight director swaps in a fresh Mission between two steps. The flight log,
   clock and revision carry over.
4. A new XM1 generation is dealt. Every live hello-mesh node gets `XROSTER`, and the
   supervisor **waits for each node's acknowledgement** before arming the new crew. A
   node still holding the old key would otherwise flag the new crew's first frame as a
   forgery.

There are 3 crew recoveries back to back (`--budget`), refilled per 120 s of health,
then LOCKDOWN. `--no-recover` keeps round 1's policy.

Codex's death drill asserts "no respawn" 0.65 s after the kill. That still holds: the
quarantine is 5 s, and nothing respawns quickly enough to hide a death.

**Proof:** *greeting-control crew recovery*:
- the veto held 5.1 s;
- both workers were replaced and the old one reaped;
- XM1 generation 1→2 was acknowledged by every node;
- zero alarms;
- the greeting was back on both displays ~6.4 s after the kill.

*…budget exhausted → lockdown*: no respawn, still withheld, still responsive.
*--no-recover keeps greeting-control's original policy*. *kill -9 / Ctrl-C in the middle
of a crew recovery*: zero processes left.

### 4. greeting-control: workers relied on a single death mechanism

**Wrong:** only the kernel's parent-death signal tied the workers to Python.

**Fix:** each worker now also exits when its parent PID changes (checked every 15 ms
audit), when Python's end of its HG1 link closes, and when its XM1 control link closes.
That matches hello-mesh's layered cascade.

**Proof:** *Perl/Node.js death layer without PDEATHSIG* (4 checks). The workers are
launched **without** PDEATHSIG, and each new layer is triggered on its own:
- parent SIGKILLed: merged workers exit in 5–16 ms;
- Python's link closed: merged workers exit in 5–21 ms;
- round 1's original workers, launched the same way, are still running 2 s later in
  both cases.

### 5. greeting-control: the veto relied on Python's honesty

**Wrong:** Python held the greeting and chose to respect the votes.

**Fix:** greeting-control's verdicts are now enforced by hello-mesh's share math. Rust,
C and Go read Perl's and Node.js's native vote rows first-hand over XM1 and withhold
their shares unless both are `GGG`. The displayed text exists only as a share
reconstruction, so a Python that ignored greeting-control's gate would have nothing to
display.

**Proof:** *a greeting-control veto is enforced by hello-mesh math*. Cutting only
Perl→Node.js (a link Python isn't on) withdrew both displays in ~520 ms, and Rust, C and
Go each withheld their XOR share. The honest limit of this fix is under Limitations.

### 6. greeting-control: two of its three SHA-256 implementations shared OpenSSL

**Wrong:** Python's `hashlib` and Node's `crypto` are both OpenSSL.

**Fix:** greeting-control's Python voter carries its own FIPS 180-4 SHA-256
(`sha256_hex`, ~40 lines) and checks the NIST FIPS 180-2 vectors at import, refusing to
vote if one fails. Perl keeps Digest::SHA and Node keeps OpenSSL, so all three are now
independent. A cache makes the 15 ms audit cost ~0.1 µs per digest (146 µs uncached).
The implementation agrees with OpenSSL on every length from 0 to 129 bytes.

**Proof:** *greeting-control's three SHA-256s are independent*. With `hashlib.sha256`
sabotaged to return zeros, Python's voter still computes the right digest and still
vetoes a forged claim.

---

## What changed in the original files

Diff against the untouched baseline commit (`962d6ce`):
`git diff 962d6ce -- hello-mesh greeting-control` shows +1561 / −31 across 11 files.
`hello-mesh/conformance.py`, both `README.md`s and `greeting-control/run` are
byte-identical. Every one of the 31 removed lines is a replacement, not a removal:

| File | Removed line(s) | Replaced by |
|---|---|---|
| `hello-mesh/main.py` | `ensure_built(spec, tools, force, say)` and its `subprocess.run` | the same function with an optional `runner` (the warden); default behaviour identical |
| | `self.mesh = Mesh(self.say)` | `self.mesh_class(self.say)` (class attribute defaulting to `Mesh`) |
| | the node CONFIG line's final `challenge=` field | the same line `+ self.extra_node_config(spec)` (empty in hello-mesh alone) |
| | the UNANIMOUS CONSENT message | `self.certified(now)`, whose base version returns that exact message |
| | the header meta line | the same line `+ self.header_extra()` |
| | the 4×4 matrix loop | the same loop over `matrix_names()` / `matrix_cell()` hooks, whose base versions are the original code |
| `hello-mesh/nodes/sentry.c`, `warden.go` | CONFIG-parser variable declarations | the same declarations plus the optional `xgen`/`xkey`/`xpeers` keys |
| `hello-mesh/gauntlet.py` | the launch line; the argv[0] parse in the orphan scan | launch of the merged entry; a full-argv parse that catches more (stricter) |
| `greeting-control/main.py` | `import hashlib`, `checksum()` body | the independent SHA-256 (fix 6) |
| | `Mission.__init__(own_fd, links, children)` | the same plus optional `printer`, `gate` (`None` = original behaviour) |
| | `print(...)` in `note()` | `printer` if given, else the same `print` |
| | `if self.open:` ×2 in `snapshot()` | `if self.display_open:`. Without a gate, `display_open` is exactly `open`; with one, it is `open` AND the other mesh's consent |
| `greeting-control/inspector.pl` | `use Digest::SHA qw(sha256_hex)`, `use Fcntl qw(SEEK_SET)` | the same imports, widened (`hmac_sha256_hex`, `F_GETFL`…) |
| `greeting-control/tests/acceptance.py` | `Popen([ROOT / "run"])` | `Popen([LAUNCHER])`, the merged `../run` |
| | `assert children_of(f.pids[0]) == {f.pids[other]}` | `assert children_of(f.pids[0]) == before - {f.pids[i]}`, where `before` is Python's full child set (asserted to contain both workers) just before the kill. Still "exactly the survivors, no respawn, no extras". |

Both originals still run on their own: `hello-mesh/main.py` and
`greeting-control/run` behave exactly as in round 1, because every hook defaults to the
original behaviour.

---

## Files

```
main.py                 the one entry point (python3 main.py)
run                     greeting-control-style launcher: dependency check, then main.py --profile=flight
merge/fused.py          the merged supervisor: toolchains, builds, Flight (crew + director thread), unified gate,
                        cross-mesh matrix, crew recovery, curtain client, protocol tap
merge/xmesh.py          XM1 for the merged Python node
merge/tether.c          exec shim (PDEATHSIG + parent check) and build warden (subreaper + process-group kill)
merge/curtain.c         the terminal dead-man switch
tap.py                  live proof of HB1 / HG1 / XM1 on the wire
tests/crossmesh.py      the cross-mesh suite (29 checks)
test_all.py             every suite, one command
hello-mesh/             round-1 hello-mesh + XM1 in each node + inert hooks (see the diff map)
greeting-control/       round-1 greeting-control + XM1 in each worker + inert hooks + fixes 4 and 6
build/  runtime/        generated: binaries, helper builds, tap socket, worker logs
```

---

## Honest limitations

- **Python's address space still contains the greeting bytes**, in greeting-control's
  memfd flight copy, which its protocol needs Python to sample and transmit. hello-mesh's
  "the UI never holds the greeting" now holds only for the display path. Everything that
  gets displayed is a share reconstruction, and the flight copy is compared, never shown.
  A *malicious* Python could read its own memfd. An honest one can't display anything
  without every share. Fix 5 closes the honesty gap for the display; it can't remove
  bytes that greeting-control's design puts there.
- **There's no separate bridge to kill.** The only process in both meshes is the
  merged Python. Freezing it is vetoed by all five others (tested). Killing it is the
  kill -9 test.
- **Terminal contract and exit status differ by launcher.** `./run` keeps
  greeting-control's (log only, exit 0) and `python3 main.py` keeps hello-mesh's
  (dashboard, exit 130/143). Both can't hold at once in one terminal.
- **Crew recovery blocks the dashboard briefly.** Spawning and acknowledging take ~60 ms
  (up to 1 s if a node is slow to acknowledge). The curtain may wipe the terminal during
  that time; the greeting is already withheld then.
- **The merged Python's XM1 uses `hashlib` (OpenSSL)**, as hello-mesh's Python did in
  round 1. greeting-control's Python voter (HG1) no longer does.
- **The built-in tap sees Python's traffic only.** Worker⇄worker and node⇄node links
  need `tap.py --strace NODE` (ptrace permission).
- **Timing is sampled.** Detection times above are from a 2-core VM. Under heavy
  overload the meshes veto rather than greet, by design. Constants are at the top of
  each original `main.py` and in `merge/xmesh.py`.
- **Linux only:** PDEATHSIG, memfd, SEQPACKET, subreapers. Still not a security
  boundary against a same-user process with ptrace.
