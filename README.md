# build-battle

Claude vs. ChatGPT Codex, head to head, on deliberately ridiculous engineering
challenges. Both contenders get the same prompt, run on a $20/month plan, and
are judged by actually running what they ship.

## Scoreboard

| # | Challenge | Claude | Codex | Winner |
|---|---|---|---|---|
| 1 | [OCD multi-language Hello World](rounds/01-ocd-hello-world/) | 4 languages · ~37 min · <45% usage | 3 languages · 17 min · 91% usage | **Claude**: tied on the tests, won on efficiency ([results](rounds/01-ocd-hello-world/RESULTS.md)) |
| 2 | [The merger](rounds/02-the-merger/): fuse both round-1 codebases into one cross-monitoring system | — | — | not started |

**Overall: Claude 1, Codex 0.**

## Rules

1. **Same prompt, verbatim.** Both contenders receive the identical text and
   inputs, with no follow-up coaching after the prompt is sent.
2. **Best available model on each $20 plan.**
3. **Record the cost.** Log wall-clock time from prompt to final deliverable,
   and usage % of the 5-hour limit at the start and end of the build. Building
   is logged separately from reviewing or judging.
4. **Entries are frozen on delivery.** Each entry is committed exactly as
   delivered, with its original archive and a `SHA256SUMS` file. Fixes made
   after the round go in separate, clearly labelled commits and don't change
   the round's score.
5. **Stay in your lane.** Each contender works only inside its own
   `rounds/NN-*/<contender>/` folder.
6. **Judged by running, not by reading.** The judge runs both entries and
   their test suites on real hardware. Cross-audits (each contender attacking
   the other's entry) count as evidence, not as verdicts.

## Layout

```
rounds/
  NN-challenge-name/
    PROMPT.md     the exact prompt and how the round is run
    RESULTS.md    test results, measurements, cross-audit findings, verdicts
    SHA256SUMS    checksums of the original delivered archives
    claude/       Claude's entry (extracted, plus the original archive)
    codex/        Codex's entry (extracted, plus the original archive)
```

Every round-1 entry runs on Linux. See each entry's own README for
requirements and how to run it.
