#!/usr/bin/env python3
"""
test_all.py: one command, every suite, against the merged system.

    python3 test_all.py            build once, then run all four suites in sequence
    python3 test_all.py --quick    skip the cold-build checks inside the cross-mesh suite

Suites (assertions unchanged from round 1; only their launch target moved to the merged entry):
    1. greeting-control/tests/acceptance.py   Codex's 15 drills, driven through ./run
    2. hello-mesh/gauntlet.py                 Claude's 17 judge-test checks, driven through main.py
    3. hello-mesh/conformance.py              the 69 HB1 wire-conformance checks against the C, Rust and Go binaries
    4. tests/crossmesh.py                     the round-2 cross-mesh suite (18 checks)
"""
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
SUITES = [
    ("greeting-control acceptance (round 1, Codex)", ["greeting-control/tests/acceptance.py"]),
    ("hello-mesh gauntlet (round 1, Claude)", ["hello-mesh/gauntlet.py"]),
    ("hello-mesh HB1 conformance (round 1, Claude)", ["hello-mesh/conformance.py"]),
    ("cross-mesh suite (round 2)", ["tests/crossmesh.py"]),
]


def main():
    quick = "--quick" in sys.argv[1:]
    env = dict(os.environ, CROSSMESH_QUICK="1") if quick else None
    t_all = time.monotonic()
    print("== build: every binary and helper for both meshes ==", flush=True)
    b = subprocess.run([sys.executable, "main.py", "--build-only"], cwd=ROOT)
    if b.returncode != 0:
        print("BUILD FAILED; not running the suites.")
        return 1
    results = []
    for name, cmd in SUITES:
        print(f"\n== {name} ==", flush=True)
        t0 = time.monotonic()
        rc = subprocess.run([sys.executable, *cmd], cwd=ROOT, env=env).returncode
        results.append((name, rc, time.monotonic() - t0))
    print("\n== summary ==")
    for name, rc, dt in results:
        print(f"  {'PASS' if rc == 0 else 'FAIL'}  {name:<48} {dt:6.1f} s")
    ok = all(rc == 0 for _, rc, _ in results)
    print(f"\n{'ALL SUITES PASSED' if ok else 'SOMETHING FAILED'} in {time.monotonic() - t_all:.0f} s.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
