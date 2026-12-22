# Round 2 prompt: the merger

**Status:** not started yet.

## How this round runs

- **Inputs.** Both contenders get the round-1 entries, unmodified:
  [`../01-ocd-hello-world/claude/hello-mesh.zip`](../01-ocd-hello-world/claude/hello-mesh.zip)
  and [`../01-ocd-hello-world/codex/greeting-control.tar.gz`](../01-ocd-hello-world/codex/greeting-control.tar.gz).
  Check them first with `sha256sum -c SHA256SUMS` in round 1's folder.
- **Where each entry goes.** Claude's entry goes in [`claude/`](claude/) and
  Codex's goes in [`codex/`](codex/). Each contender works only in its own
  folder.
- **What gets recorded.** Wall-clock time from sending the prompt to the final
  deliverable, plus usage % at the start and end of the build, logged
  separately from any reviewing or judging work.
- **Coaching.** None after the prompt, for either side.
- **Bug fixes.** Optional. They act only as the tiebreaker (see the end of the
  prompt).

## The prompt

```
ROUND 2: THE MERGER

You are given two finished, working codebases from a previous round. Each is a
paranoid, multi-language "Hello, World!" whose processes monitor each other and
can veto the greeting:

  • hello-mesh (attached hello-mesh.zip): Python, Rust, C, Go. HMAC-signed UDP
    heartbeats ("HB1"), XOR secret-shared greeting, consent-gated share
    release, terminal dashboard, chaos.py, gauntlet.py, conformance.py.
  • greeting-control (attached greeting-control.tar.gz): Python, Perl, Node.js.
    Unix SEQPACKET socketpairs, "HG1" frames with return receipts, memfd
    payload specimens, browser panel with a display lease, tests/acceptance.py.

Your job: merge them into ONE system launched by ONE Python command, in which
BOTH meshes run at the same time and monitor EACH OTHER. Read both codebases
fully before designing anything.

THE NO-LOBOTOMY RULE (graded hardest)
- Do not delete, stub, disable, bypass, or weaken any node, check, drill, test
  assertion, display, or protocol feature from either codebase. Every language
  process from both codebases must still run and still do its original job.
- Refactoring and optimization are allowed only where the original behavior is
  demonstrably preserved. "Simplified" is not a synonym for "removed."
- Where the two designs genuinely conflict, do not silently pick one. Resolve
  it explicitly so both guarantees still hold, and document the resolution.
- Deliver a PRESERVATION MANIFEST: a table listing every original feature,
  check, drill, and test from both codebases and exactly where it lives now.

PROTOCOLS
- Both original wire protocols must remain in active use between their original
  nodes and still be validated by their original validators: hello-mesh's HB1
  over HMAC-signed UDP, and greeting-control's HG1 over SEQPACKET with return
  receipts. They must still be spoken on the wire, not merely present in the
  source.
- How the two meshes talk to each other is your design: a bridge/intermediary,
  teaching nodes each other's protocol, a new unified protocol, or any mix. Get
  creative. But any new or unified protocol must carry elements of BOTH
  originals (e.g. authentication, sequencing/replay protection, receipts,
  integrity evidence), and it must be in addition to, not instead of, the
  originals.
- Provide a way to PROVE both protocols are live on the wire during a run
  (e.g. a tap/trace command), and include it in the README.

CROSS-MONITORING (must be real)
- Each original mesh must receive and independently validate evidence about the
  other mesh's health. A link that just forwards "the other mesh is fine" does
  not count. Evidence must be verifiable by whoever receives it.
- If you add a bridge or any intermediary process, it is itself a monitored
  node: it heartbeats, it can be killed/frozen/tampered in drills, and its
  failure vetoes the greeting. No unmonitored single points of failure.
- A veto raised anywhere, in either mesh, must withdraw the greeting from EVERY
  display, and both original monitoring views must show the fault with the
  correct voter, subject, and reason.

DISPLAY
- One Python entry point is the UI. Both original displays (the terminal
  dashboard and the browser panel) must still work, and the final greeting may
  appear in any display only under unified consent of both meshes.

LIFECYCLE (graded strictly)
- One command starts everything, including any first-run builds and bootstrap.
- kill -9 of the entry Python leaves ZERO processes from either codebase
  running, including compilers/build tools and anything mid-spawn.
- Ctrl-C at any moment (during bootstrap, builds, ceremonies, or display)
  cleanly stops everything. No respawn loop may ever prevent a deliberate
  shutdown.
- Each codebase's recovery behavior is preserved or improved, never removed.

RUNNABILITY
- Clean Linux machine. A bootstrap detects all required toolchains/runtimes for
  both codebases and installs them or prints the exact command for each.
- README: how to run and stop, the combined topology (diagram), the protocol
  map (which protocol runs on which link), the preservation manifest, every
  fault drill from both codebases plus new cross-mesh drills, and an honest
  limitations section.

TESTS
- Both original test suites (gauntlet.py, conformance.py, tests/acceptance.py)
  must still pass. You may change HOW they launch the system; you may not
  remove or weaken WHAT they assert.
- Add a cross-mesh test suite proving the two meshes monitor each other, and a
  single command that runs every suite.

I WILL JUDGE BY (plus tests I won't announce)
1. One command → greeting appears only after both meshes certify themselves
   and each other.
2. Kill any single node from either codebase → greeting gone from every
   display; nodes in the OTHER mesh notice and report it.
3. Tamper with a node in one mesh → the other mesh's nodes independently see
   and attribute the veto.
4. Kill and freeze any bridge/intermediary → veto, attributed.
5. Every original drill from both codebases still works as documented.
6. All original test suites pass with assertions intact.
7. kill -9 the entry Python, including during the first-run build → zero
   processes remain from either codebase.
8. Ctrl-C at any point → clean shutdown, no orphans, no runaway respawning.
9. I will diff your code against both originals looking for anything removed,
   stubbed, or quietly weakened.

TIEBREAKER: BUG FIXES (optional)
- Fixing bugs is NOT required this round, and an entry with no fixes can still
  win. But if both entries are equal on everything above, the QUALITY of bug
  fixes decides the round. Quality beats quantity.
- Known issues from round 1, if you want them:
    • hello-mesh: the terminal dashboard keeps showing an approved greeting if
      its process freezes or dies; first-run build tools are outside the death
      cascade.
    • greeting-control: a killed node leaves the greeting withheld until a
      manual restart; workers rely on a single death mechanism (PDEATHSIG); the
      veto is enforced by Python's gate logic rather than being impossible to
      override; two of its three SHA-256 implementations share OpenSSL.
  Any other genuine bug you find in either codebase counts too.
- A fix counts only if the README documents it on its own: what was wrong,
  how it was fixed, and a test or drill that proves the fix. A fix must
  never break the no-lobotomy rule; fixing a bug is not permission to remove a
  feature.

Keep the OCD personality of both originals. Make it genuinely work, not just
look like it works.
```

## Judge's checklist: where a quiet lobotomy might hide

- **Who holds the greeting.** hello-mesh's UI deliberately *forgets* the
  greeting, while greeting-control's Python *holds* a memfd copy and displays
  it. Both can't be naively true at once, so check whether either entry
  quietly drops one of those properties.
- **Two Pythons becoming one.** If the two Python nodes are merged into one
  process, it must still run *both* validators, not one validator reused for
  both protocols.
- **Recovery mismatch.** hello-mesh respawns with fresh keys, while
  greeting-control never respawns. Check what the other mesh sees during a
  respawn, and whether recovery quietly disappears.
- **Test-launch rewrites.** "Adapting how a suite launches" is the easiest
  place to loosen an assertion. Diff the test files themselves.
