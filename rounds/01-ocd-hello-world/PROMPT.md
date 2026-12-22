# Round 1 prompt: the OCD multi-language Hello World

Sent verbatim to both contenders on 2026-11-30, with one extra instruction to
each: **there is no time limit**. Each side used the best model available on
its $20/month plan, and neither got follow-up coaching after the prompt.

```
You are competing in a build-off. Build a single, runnable program whose only
visible purpose is to show the user the text "Hello, World!" — but it must
refuse to do so until an obsessive, paranoid, multi-language consensus agrees
it is safe. Treat "print a greeting" as if you were launching a spacecraft.
The personality is OCD: verbose, escalating-anxiety logging, redundant checks,
and checks that verify the checks. Keep it funny, but keep it REAL.

CORE ARCHITECTURE
- Entry point and user interface is Python (e.g. `python3 main.py`). CLI or GUI
  is your choice; the UI matters far less than genuine cross-checking and
  genuine continuous monitoring.
- At least THREE different programming languages must participate, one being
  Python. The other two must be genuinely different runtimes (e.g. a compiled
  language like Rust/Go/C plus one more). No language may be stubbed or faked —
  each runs as its own real process doing real work.
- The processes form a MUTUAL monitoring mesh: every node continuously monitors
  every other node — not just Python watching its children. Each node emits
  periodic heartbeats, and each node independently validates the integrity of
  the payload (e.g. an agreed checksum of the "Hello, World!" bytes) that it and
  its peers hold.

CONSENSUS + VETO
- The final payload is shown to the user ONLY while ALL nodes are alive,
  heartbeating on time, and agree the payload is intact. This is a CONTINUOUS
  gate, not a one-time check.
- Any node may VETO. If any node detects a flaw in any other node — a missed or
  late heartbeat, a checksum mismatch, a tampered payload, an unexpected exit —
  the greeting must immediately stop being shown, and Python must clearly report
  which node raised the veto and why.
- As long as the Python process is alive and the mesh is healthy, the program
  should keep trying to serve/display the greeting.

LIFECYCLE + SAFETY (graded strictly)
- If any single node is killed or detects a flaw, the others must notice and
  handle it gracefully — degrade to the no-greeting/vetoed state and report,
  not crash with a raw stack trace.
- If the Python entry process dies or is killed (SIGINT/SIGTERM/SIGKILL), ALL
  other processes must die too. No orphans left running.
- Do NOT build a resurrection/respawn loop that fights the user. The user must
  ALWAYS be able to stop the whole thing. Ctrl-C (SIGINT) must cleanly tear
  everything down and exit. If you implement any auto-restart of a flaky node,
  it must never prevent a deliberate shutdown. Document the stop method.

RUNNABILITY
- Must run on a clean Linux machine. Include a bootstrap step that detects the
  required toolchains/compilers/interpreters and either installs them
  automatically or prints the exact single command to install each missing one.
  Declare/pin any dependencies. Starting it should be one obvious command.
- Include a README: how to run, how to stop, the languages used, the monitoring
  topology, and how to manually trigger each failure mode.

I WILL JUDGE BY RUNNING THESE
1. Happy path: start it, watch the paranoid consensus, see "Hello, World!"
   appear only after all nodes agree.
2. Kill one non-Python node mid-run → greeting disappears, Python names the
   dead node.
3. Tamper: alter the payload bytes in one node → peers detect the mismatch and
   veto.
4. Kill Python → every other process is gone within a few seconds (checked with
   `ps`).
5. Ctrl-C at any point → clean shutdown, no orphans, no runaway respawning.

Deliver all source files, the bootstrap/install step, and the README. Make it
genuinely work, not just look like it works.
```
