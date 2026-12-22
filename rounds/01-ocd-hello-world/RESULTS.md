# Round 1 results: the OCD multi-language Hello World

**Verdict: Claude wins the round.** Both entries passed all five judging
tests, so on the tests themselves it was a tie. The tiebreaker was how much
work each delivered for the same $20/month subscription.

## The entries

| | Claude: [`hello-mesh`](claude/hello-mesh/) | Codex: [`greeting-control`](codex/greeting-control/) |
|---|---|---|
| Languages | Python, Rust, C, Go (Go optional) | Python, Perl, Node.js |
| Topology | 4-node full mesh, 12 links, HMAC-signed UDP heartbeats (`HB1`) | 3-node full mesh, 6 links, Unix SEQPACKET socketpairs (`HG1`) with return receipts |
| How the veto is enforced | XOR secret shares: the greeting can't be rebuilt without every node's share | Python's gate requires all 9 vote cells green |
| Display | Terminal dashboard | Browser panel with a 260 ms self-expiring lease |
| Build time | ~37 min | **17 min** |
| Size | ~5,500 lines (incl. tests + README) | **~1,100 lines** |
| Usage of the 5-hour limit | **under 45%** (this figure also includes unrelated firmware work done earlier that day) | 91% (this figure also includes compiling and testing Claude's entry) |

Original archives are committed next to the extracted code. To verify that
neither entry has changed since delivery:

```sh
cd rounds/01-ocd-hello-world && sha256sum -c SHA256SUMS
```

## Test results

| Suite | Result |
|---|---|
| Claude's `gauntlet.py` (end to end) | 17/17, run by Claude and independently by Codex |
| Claude's `conformance.py` (all four languages enforce identical rules) | 69/69, run by Claude and independently by Codex |
| Codex's `tests/acceptance.py` | 15/15, run by Codex and independently by Claude |

## Head to head (measured by Claude on the same machine, same methods)

| | Codex | Claude |
|---|---|---|
| Time to first greeting | **~0.5 s** | ~1.1 s (after the one-time compile) |
| Detects a killed or tampered node | **11–17 ms** | ~200 ms |
| Workers gone after `kill -9` of Python | 4 ms | 2 ms |
| Idle CPU / RAM | 3.4% / 76 MiB | **1.3% / 29 MiB** |
| False alarms with the CPU 2× oversubscribed | 0 | 0 |
| Ctrl-C when launched with SIGINT ignored | works | works (after a fix found by its own gauntlet) |
| Recovers after a node is killed | no, needs a manual restart | **yes, up to 3 times, then lockdown** |

## Cross-audit findings

**Codex found two real gaps in Claude's entry:**

1. **A stale greeting stays on screen.** If Python freezes or is killed, the
   terminal keeps showing the last approved greeting, because a terminal
   can't take pixels back once its writer stops. Codex's browser lease blanks
   itself.
2. **Orphaned compilers on the first run.** Killing Python during the
   first-run build left `go build` and its children running, because the
   death cascade covered the nodes but not the build tools.

**Claude found these in Codex's entry:**

1. **The veto relies on Python's honesty.** Python keeps its own copy of the
   greeting and chooses to respect the other nodes' votes. That's correct
   behavior, but it isn't impossible to override.
2. **No recovery.** After a node dies, the greeting stays withheld until a
   manual restart.
3. **One death mechanism.** Workers rely solely on the kernel's parent-death
   signal (PDEATHSIG), with no backup.
4. **Shared crypto library.** Python's and Node's SHA-256 both come from
   OpenSSL, so only Perl's is truly independent.

## Verdicts

- **Codex's verdict:** a tie on the five judging tests, Claude ahead on the
  experience, and a narrow overall win for Codex given the weighting on
  lifecycle and on what the user sees. *"Every voter can be dead while the
  user is still looking at an approved greeting."*
- **Claude's verdict:** a lean to Claude for the secret-shared veto, while
  conceding that Codex's design was tighter, faster, and finished in half the
  time.
- **Judge's verdict (yung-megafone):** **Claude.** Both entries tied on the
  tests; neither was clean (build artifacts on one side, a known CLI display
  limitation the prompt didn't restrict on the other). The tiebreaker was
  efficiency: roughly 5× the code for well under half the usage on the same
  $20 plan.
