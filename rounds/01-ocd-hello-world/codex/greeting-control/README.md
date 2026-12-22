# Greeting Control

The payload is thirteen bytes long. It has a flight director, two inspectors, six heartbeat paths, and an emergency silence committee.

## Launch and stop

From the extracted `greeting-control` directory on Linux, run

```sh
./run
```

Open the **DISPLAY** URL printed in the terminal in a local browser. Keep the launching terminal open. The browser starts with **Withheld**. It shows **Hello, World!** after three complete unanimous rounds. The terminal records the checks and identifies the voter, the subject, and the reason for every new veto. The greeting lives in the revocable browser readout.

**Press Ctrl-C in the launching terminal to stop the whole program.** The launcher hands its PID to Python. You can also send SIGTERM to that PID. Closing the browser leaves the mesh on duty, and opening the URL again requests a fresh lease. Each run selects an unused loopback port. Use `./run --port 18774` for a fixed port.

## Bootstrap and dependencies

`./run` checks the installed interpreters and Perl modules on every launch. For each missing runtime it prints a single installation command for the detected package manager. Run the printed commands and retry. `./run --check` performs just the dependency check. Once the checks pass, `python3 main.py` is also a supported entry point.

| Component | Requirement | Reference build used in acceptance testing |
| --- | --- | --- |
| OS | Linux with procfs, memfd, Unix-domain SEQPACKET sockets, and parent-death signals | Linux 6.18, Debian 13 |
| Flight director | CPython 3.8+ with its standard library | 3.12.14 |
| Inspector | Perl 5.16+ with core Digest::SHA, Time::HiRes, Fcntl, and Errno | 5.40.1 |
| Auditor | Node.js 12+ with built-in fs and crypto | 24.22.3 |
| Human display | A modern browser with JavaScript, Fetch, and Web Animations | Chromium |

The application has zero pip, npm, or CPAN package dependencies. All assets ship in the archive. Running it requires no build, root access, or internet connection. The bootstrap recognizes APT, DNF, APK, Pacman, Zypper, XBPS, and Portage, and prints a Nix command as a fallback.

## How the interlock works

Python launches one Perl process and one Node.js process. Each pair has a dedicated, full-duplex Unix socket. Each process retains only its own two socket endpoints and its own writable memory-backed payload. The Perl–Node.js connection works independently of Python.

| Voter | Own specimen | Directly receives and audits |
| --- | --- | --- |
| Python | Python memfd | Perl and Node.js |
| Perl | Perl memfd | Python and Node.js |
| Node.js | Node.js memfd | Python and Perl |

Each voter samples its own bytes and inspects its two peers about every **15 ms**. It sends a heartbeat about every **120 ms**, and sends changes on its next audit. A heartbeat includes the actual bytes in hex, a SHA-256 claim, a sequence number, a Linux monotonic timestamp, all three local votes, and receipts for both peers.

A receiver computes SHA-256 itself, compares the bytes with its own reference, and verifies the fixed digest. It also checks the sender identity against the socket, checks that the sequence advances, and rejects backward or future clocks. Finally, it checks the receipt against its own recent outgoing heartbeat history. A working outbound path and a working return path are both required. Each language implements its own validator.

Python assembles the three vote rows. All nine cells must be green. A qualifying round requires a newer sequence from **every** participant. One veto resets the round count to zero. A repaired specimen or resumed heartbeat can earn clearance again. A killed voter leaves its seat empty until you stop and start the program yourself.

**What “immediate” means here.** Socket closure and changed evidence trip the gate on observation. Silence becomes a veto at **600 ms** since the last valid evidence. A pending browser request wakes when the verdict changes. Independently, the browser grants the pixels at most **260 ms** of visibility per response, shortened by both remaining evidence lifetime and elapsed request time. A lost connection, expired lease, or hidden tab clears the text. As with any sampled system, OS and browser scheduling affect when an observation can be made.

**Process lifetime.** In the single-threaded launch phase, each child arms Linux `PR_SET_PDEATHSIG` with SIGKILL before executing its interpreter, then checks that its parent PID still matches. This closes the fork-to-registration race. The kernel kills even a stopped worker if Python dies. For ordinary shutdown, Python closes the mesh, terminates and reaps both children, escalating to SIGKILL for a stuck worker. The kernel releases the anonymous payloads when their final descriptors close. Each launch creates a fresh mesh.

## Manual fault drills

Launch the program and open its display. **Paste the line beginning `PY_PID=` from its startup output into a second terminal.** It defines six shell variables with the actual PIDs and payload paths for that run. Use the same Linux user in both terminals. The paths lead directly to each process's live specimen. A shell redirection changes the bytes that voter reads and transmits.

| Drill | Command in the second terminal | Result and recovery |
| --- | --- | --- |
| Alter one byte in Perl | `printf %s 'Jello, World!' > "$PERL_COPY"` | All three voters name Perl. Restore with `printf %s 'Hello, World!' > "$PERL_COPY"`. Use `$PY_COPY` or `$NODE_COPY` to test the other specimens. |
| Empty or oversize a specimen | `: > "$NODE_COPY"` or `printf '%065d' 0 > "$NODE_COPY"` | Empty bytes fail the byte comparison. A sample over 64 bytes trips the read limit. Restore the original 13 bytes with `printf %s 'Hello, World!' > "$NODE_COPY"`. |
| Publish a false checksum | `kill -USR2 "$NODE_PID"` | Node's local bytes pass. Python and Perl each compute a different digest from Node's claim and veto it. Repeat the signal to repair. |
| Break only Perl → Node | `kill -USR1 "$PERL_PID"` | Python can still hear both workers. Node vetoes Perl for a late heartbeat. Perl vetoes Node for an expired return receipt. Repeat the signal to reconnect. |
| Freeze a live worker | `kill -STOP "$NODE_PID"` | Python and Perl veto Node when the deadline expires. Resume with `kill -CONT "$NODE_PID"`. |
| Corrupt a wire frame | `kill -HUP "$NODE_PID"` | Successive signals cycle through bad protocol version, replayed sequence, future timestamp, then normal. Wait for the next heartbeat between signals. |
| Kill a worker | `kill -KILL "$PERL_PID"` | Python reports Perl's exit signal and Node independently reports its closed socket. Python stays up with the greeting withheld. Restart the program for a fresh crew. |
| Freeze the director | `kill -STOP "$PY_PID"` | The open browser expires its own lease. Resume with `kill -CONT "$PY_PID"` and watch the roll call rebuild. |
| Kill the director | `kill -KILL "$PY_PID"` | The browser blanks and Linux kills both workers. After a moment, `ps -o pid,ppid,stat,comm -p "$PY_PID,$PERL_PID,$NODE_PID"` should show just the header on a host with a reaping init. |
| Orderly shutdown | Ctrl-C in the launch terminal, or `kill -TERM "$PY_PID"` | Python reaps both workers and exits. The display loses its lease. |

`printf %s` matters. A trailing newline is a fourteenth byte and constitutes an international punctuation incident.

## Automated acceptance test

```sh
python3 tests/acceptance.py
```

The suite launches real copies of the program and sends real signals. It covers all three corrupted specimens, empty/binary/oversized bytes, a false digest, malformed and replayed frames, a one-way worker link failure, stopped workers, individual worker deaths, parent death with both workers stopped, and terminal-generated Ctrl-C. It checks the HTTP gate, the attributed vetoes, recovery, and the disappearance of worker PIDs. The harness acts as a Linux child subreaper so these checks also work in minimal containers whose PID 1 leaves zombies.

For a headless spot check, open `/state` on the printed URL. The JSON field `payload` holds the greeting while cleared and `null` while withheld. This endpoint is a point-in-time observation. The dashboard adds ongoing revocation and expiry.

## Files

| File | Role |
| --- | --- |
| `run` | Dependency check and single-command launcher |
| `main.py` | Python voter, lifecycle management, consensus gate, and loopback HTTP interface |
| `inspector.pl` | Independent Perl voter and one-way link drill |
| `auditor.js` | Independent Node.js voter and checksum/packet drills |
| `panel.html` | Self-contained browser display and client-side lease watchdog |
| `tests/acceptance.py` | Repeatable process, integrity, consensus, and lifecycle drills |
