# hello-mesh

**A four-language, full-mesh, cryptographically consensus-gated Hello World.**

Python, Rust, C, and Go run as four separate processes that heartbeat to each
other five times a second, sign every packet, audit each other's memory, and
cannot show you the greeting unless all four of them agree, every frame, that
nothing is wrong. Any one of them can veto it, and that veto is enforced by
math, not good manners.

It is, by a wide margin, the most anxious way ever devised to print 13 bytes.

```
 HELLO-MESH   the most anxious hello world ever written    epoch 1 · ceremonies 1 · recovery budget 3/3 · up 00:00:08
 anxiety [████████████░░░░░░░░░░░░]  48   Greeting is up. Heart rate is not down.

 NODE  LANG    PID      PORT   BEATS   LAST     CONSENT  REASON
 py    Python  3694     46228  44      self     YES      OK
 rs    Rust    3707     34893  44      0.15s    YES      OK
 c     C       3710     49024  44      0.15s    YES      OK
 go    Go      3712     47509  44      0.15s    YES      OK

 SURVEILLANCE MATRIX (row = watcher, column = watched; every node audits every other node)
        py       rs       c        go
 py     ·        OK       OK       OK
 rs     OK       ·        OK       OK
 c      OK       OK       ·        OK
 go     OK       OK       OK       ·

 ╔══════════════════════════════════════════════════════════════════════════════════════╗
 ║                                    Hello, World!                                     ║
 ║  rebuilt this frame from 4/4 fresh, verified shares · sha256 ✓ · reconstruction #79  ║
 ╚══════════════════════════════════════════════════════════════════════════════════════╝
```

---

## Quick start

```bash
python3 main.py --check          # audit toolchains (Python 3.8+, a C compiler, Rust; Go optional)
python3 main.py --install-deps   # install anything missing (shows the exact command, asks first)
python3 main.py                  # run it
```

**To stop:** press **Ctrl-C** once for an orderly shutdown (every node zeroizes
its memory and stands down, usually in well under a second). If you don't want
to wait, press **Ctrl-C again** and every node is SIGKILLed immediately.
`kill <pid>` (SIGTERM) on the Python process works the same way as Ctrl-C.

Requirements: Linux, Python 3.8+, any C compiler (`cc`/`gcc`/`clang`),
Rust (`rustc` 1.56+; the distro package is fine, no crates or network needed).
Go 1.17+ is optional: with it you get a four-language mesh, and without it you
get three (Python, Rust, C). No pip packages. No cargo crates. No Go modules.
Everything is standard library, and two of the four SHA-256 implementations
are hand-written.

The first run compiles the three native nodes into `build/` (Go takes about 10
seconds). Later runs reuse the binaries, but only after checking that the
source hash, compiler version, *and* binary hash still match the build
manifest. If someone edits a compiled binary on disk, it gets rebuilt from
source.

Flags: `--plain` (line output instead of the dashboard; automatic when stdout
isn't a terminal), `--no-recover`, `--budget N`, `--nodes rs,c`, `--rebuild`.

---

## How it works

### 1. The mesh: everyone watches everyone

```
            ┌──────────── py (Python: UI + dealer + node) ────────────┐
            │  ▲                        ▲                        ▲    │
            ▼  │                        │                        │    ▼
           rs (Rust) ◄──────────────────┼────────────────────► c (C)
            ▲                           │                           ▲
            └──────────────────────► go (Go) ◄──────────────────────┘

   4 nodes · 12 directed links · every arrow is a signed heartbeat every 200 ms
```

There is no hub. Every node sends a UDP heartbeat on localhost directly to
every other node every 200 ms, and every node independently decides, from its
own observations only, whether every *other* node is healthy. Python is a
peer in the mesh. It is monitored by the other three exactly as closely as it
monitors them.

Each heartbeat carries:

```
HB1 | epoch | sender | seq | pid | integrity-digest | share-digest | consent | share | verdicts | reason | HMAC
```

Before a node acts on a heartbeat, it checks all of the following:

- **HMAC-SHA256** with a per-session key, compared in constant time. Forged
  packets raise an alarm.
- **Source address** is 127.0.0.1 and the **source port** matches the
  sender's registered port. Impersonation raises an alarm.
- **Sequence number** is strictly increasing. Replays raise an alarm.
- **Epoch** is current. Packets from a previous mesh generation are ignored.
- The sender's **integrity digest**, a fresh SHA-256 of the sender's *own*
  copy of the greeting, matches. A mismatch means the sender's memory is
  corrupt, so it is marked TAMPERED.
- The sender's **share digest** matches the commitment made at dealing time.
  A mismatch means TAMPERED.
- If the sender released its share, the receiver hashes the **actual bytes**
  and doesn't trust the claimed digest. A mismatch means the sender is
  lying, so it is marked TAMPERED.

A peer silent for 700 ms is **LATE**. At 1.5 s it is **DEAD**. TAMPERED is
sticky: once a node catches a peer lying, it never trusts that peer again
this epoch.

### 2. The veto is math, not manners

At each certification ceremony, Python:

1. Re-derives the greeting from scratch using a **jury of 7 independent
   witnesses** (code points, base64, hex, ROT13, reversal, an XOR mask,
   fragments). The verdict must be unanimous and match a pinned SHA-256.
2. Splits the greeting into **XOR secret shares**, one per node. Any 3 of the
   4 shares reveal nothing about the greeting. All 4 are needed.
3. Commits to each share's SHA-256 and deals each node *only its own share*.
4. **Forgets the greeting.** It zeroizes its buffers. `main.py` doesn't even
   contain the greeting as a literal (`grep -c "Hello, World" main.py` → `0`).

From then on, a node includes its share in its heartbeat **only while it
consents**, and it consents only after seeing 5 consecutive clean audits of
every other node. Every frame, the UI rebuilds the greeting from the fresh
shares (none older than 800 ms), re-hashes the result, checks it against the
pinned digest, displays it, and zeroizes the buffer.

**If any node withholds its share, the greeting cannot be reconstructed by
anyone.** The Python UI can't override a veto because it doesn't have the
greeting. Every node also reconstructs the greeting itself from the released
shares, and checks it byte for byte against its *own* derivation (Rust from a
byte literal, C from character codes, Go by decoding ROT13). If the math
ever stops adding up, that node vetoes permanently.

### 3. N-version crypto

C and Rust each hand-roll SHA-256 and HMAC-SHA256, independently of each
other. Go and Python use their standard libraries. On startup, every node
runs five published known-answer tests (FIPS 180 vectors, RFC 4231 HMAC
cases 2 and 6) against its own implementation and refuses to start if any
fail. At each ceremony, all four must also produce identical SHA-256 and
HMAC values for a fresh random challenge before the mesh is allowed to form.

### 4. The paranoia inventory (a partial list)

- **Canary-guarded vaults** in every native node, with random 16-byte canaries
  on both sides of both secrets, audited every 200 ms.
- **Every secret zeroized** after use with volatile writes, including scratch
  buffers that held nothing.
- **Self-stall detection.** A node that notices a gap in its *own* loop
  (SIGSTOP, laptop lid) concludes "the silence was MINE," re-baselines its
  peer timers, and re-certifies, instead of declaring everyone else dead.
- **Hysteresis.** After any fault, a node needs 5 consecutive clean audits
  before it trusts anyone again.
- **Hardened builds.** C uses `-D_FORTIFY_SOURCE=2 -fstack-protector-strong -pie
  -z relro -z now` and compiles warning-free under `-Wall -Wextra -Wpedantic
  -Wshadow -Wconversion` with gcc *and* clang. Rust runs with overflow checks
  on in release mode and compiles clean with `-D warnings`. Go passes `go vet`
  and `gofmt`.
- **Pre-flight binary verification** before every ceremony.
- **Each language gets a different anxious personality**, which it shares in
  the event feed.

### 5. The death cascade: kill Python and everything dies

Every child node is tied to the Python process by **four independent
mechanisms**, so the death of the UI always takes the mesh with it:

| Layer | Mechanism | Catches |
|---|---|---|
| 1 | `prctl(PR_SET_PDEATHSIG, SIGKILL)` | the kernel kills the child the instant its parent dies (measured: **2 ms**) |
| 2 | `getppid()` checked at startup and every loop | the race where the parent died before layer 1 was armed |
| 3 | stdin EOF | the parent's end of the pipe closed (works on any POSIX) |
| 4 | UI heartbeat silent for 15 s | the UI is alive but wedged |

### 6. Always stoppable (no runaway resurrection)

- Children **ignore SIGINT**. Ctrl-C belongs to the UI, which runs an orderly
  teardown: `SHUTDOWN` → wait 1.5 s → SIGTERM → wait 0.7 s → SIGKILL (which
  works even on frozen processes). The worst case is about 2.5 s.
- A **second Ctrl-C** skips all waiting and SIGKILLs everything at once.
- The Ctrl-C handler is installed **explicitly**, even if the process
  inherited SIGINT as ignored (which is what shells do to background jobs).
  This was a real bug the gauntlet caught.
- If Ctrl-C lands mid-spawn, teardown **sweeps `/proc`** for any untracked
  child running a node binary and kills it.
- **Recovery is budgeted.** After a hard fault (a node exited, was tampered
  with, or stayed silent 6 s with its process alive), the veto is shown for 5
  s and then a fresh ceremony runs, with new processes, a new key, and new
  shares. You get 3 back-to-back recoveries. One attempt is restored per 120 s
  of continuous health. When the budget runs out, the mesh goes into
  **LOCKDOWN**: no more respawns, the greeting stays withheld, and Ctrl-C
  still exits instantly. Transient faults (a brief freeze, a forged packet)
  heal on their own without spending budget.

---

## Breaking it on purpose

Run `python3 main.py` in one terminal and `python3 chaos.py <command>` in
another:

| Command | What it does | What you should see |
|---|---|---|
| `chaos.py kill c` | SIGKILL the C node | Greeting gone within 200 ms. Python names `c` (`process exited (SIGKILL)`). The others report it LATE, then DEAD. Recovery ceremony after 5 s. |
| `chaos.py tamper rs` | SIGUSR1: flip a bit in Rust's memory | Rust's own self-audit vetoes, *and* Python, C, and Go independently flag `rs is TAMPERED`. |
| `chaos.py lie go` | SIGUSR2: corrupt Go's share and make it **lie** about it | Go never confesses. Python, Rust, and C catch it anyway by hashing the bytes it sends. |
| `chaos.py tamper py` | Flip a bit in **Python's** share | The *other* three languages flag Python itself. |
| `chaos.py freeze rs` / `thaw rs` | SIGSTOP / SIGCONT | Rust goes LATE, then DEAD, and the greeting is vetoed. On thaw, Rust realises the blackout was its own and the mesh re-certifies **without** a ceremony. |
| `chaos.py forge` | Inject a heartbeat impersonating `rs` with a bad HMAC | Every recipient raises a forgery alarm and vetoes for 3 s, then re-certifies. |
| `chaos.py killpy` | SIGKILL the Python UI and watch the children | All children gone within milliseconds. Exits nonzero if any orphan survives. |
| `chaos.py ctrlc` | SIGINT the UI and watch the children | Orderly shutdown with no orphans. |
| `chaos.py status` | Show pids, ports, and alive/frozen/gone | |

`chaos.py` checks `/proc/<pid>/cmdline` before signalling anything, so it
won't hit a recycled pid.

## Proving it

```bash
python3 gauntlet.py       # 17 end-to-end checks against a live mesh (~75 s)
python3 conformance.py    # 69 checks: all four languages enforce identical rules (~40 s)
```

**`gauntlet.py`** runs the five judging tests plus the nastier cases (liar,
self-tamper of the UI, freeze/thaw, forgery, double Ctrl-C against frozen
nodes, Ctrl-C in the middle of a recovery ceremony, Ctrl-C with SIGINT
inherited as ignored, and budget exhaustion). Its orphan checks scan
**all of `/proc`** for anything running a node binary, not just the pids it
expected.

**`conformance.py`** plays fake peers *with the session key* against each
node binary, so it can do what no outsider can: replay a genuinely signed
packet, sign a heartbeat from a stale epoch, or send a correctly signed but
lying share. It runs the same 18 checks against Rust, C, and Go (15 against Python), and
drives Python's mesh logic in-process with a synthetic clock. All four
languages must react identically.

| Judging test | Result |
|---|---|
| 1. Happy path: greeting only after all agree | ✅ certifies in ~1.1 s |
| 2. Kill a non-Python node: greeting disappears, dead node named | ✅ withheld in ~200 ms |
| 3. Tamper with a node: peers detect and veto | ✅ withheld in ~200 ms, flagged by all 3 peers |
| 4. Kill Python: every other process gone | ✅ 2 ms (kernel PDEATHSIG) |
| 5. Ctrl-C: clean shutdown, no orphans, no respawn loop | ✅ ~65–115 ms |

It is also cheap. Under four busy-loop CPU hogs on a 2-core machine, the whole
mesh used **under 1.3% CPU and about 29 MiB RAM**, with zero false alarms.

---

## Files

```
main.py          entry point: toolchain audit/install, cached hardened builds, the jury,
                 dealing, the Python mesh node, the dashboard, recovery, teardown
nodes/guardian.rs   Rust node  (std only, hand-rolled SHA-256/HMAC)
nodes/sentry.c      C node     (libc only, hand-rolled SHA-256/HMAC)
nodes/warden.go     Go node    (stdlib crypto, on purpose: N-version diversity)
chaos.py         fault injection
gauntlet.py      automated end-to-end judge
conformance.py   cross-language protocol conformance suite
build/           compiled nodes + build manifest (generated)
run/             state.json for chaos.py, node stderr logs, gauntlet report (generated)
```

## Honest limitations

This is a paranoia *simulator*, not a security boundary. A process running as
your user with `ptrace` rights can read any node's memory, and the session key
along with it. The protocol defends against everything that *can't* do that
(other users' processes, forged or replayed packets, memory corruption,
crashes, hangs) and will catch a lot of what can.

- **Linux-first.** Kernel parent-death signals are Linux-only. On other
  systems, layers 2–4 still apply. The Go node uses `prctl` and builds only
  on Linux.
- **Python can't truly zeroize** immutable `str`/`bytes` objects, such as the
  config line that carries a node's share or the string shown on screen.
  Python's own comments admit this, and it's why Python is designed never to
  *hold* the greeting.
- **Timing thresholds** (200 ms beat, 700 ms LATE, 1.5 s DEAD) handled 2× CPU
  oversubscription with zero false alarms in testing. On a badly overloaded
  machine you might see a brief veto. That's the design working: when in
  doubt, it doesn't greet. The constants are at the top of `main.py` and are
  sent to every node at each ceremony.
