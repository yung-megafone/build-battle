#!/usr/bin/env python3
"""
hello-mesh × greeting-control: the merged system.

    python3 main.py            the one command: both meshes, terminal dashboard + browser panel
    python3 main.py --check    audit every toolchain both meshes need
    ./run                      the same system under greeting-control's terminal contract

Stop with Ctrl-C (orderly) or Ctrl-C twice (immediate). See README.md.
"""
import signal
import sys

if sys.version_info < (3, 8):
    sys.stderr.write("The merged mesh needs Python 3.8+.\n")
    raise SystemExit(2)

# Ctrl-C must work from the very first instruction, even while modules import,
# and must never print a traceback (greeting-control's acceptance test checks).
signal.signal(signal.SIGINT, signal.default_int_handler)
try:
    from merge import fused

    raise SystemExit(fused.main())
except KeyboardInterrupt:
    flight = "--profile=flight" in sys.argv or "flight" in sys.argv[sys.argv.index("--profile") + 1:][:1] \
        if "--profile" in sys.argv else "--profile=flight" in sys.argv
    raise SystemExit(0 if flight or "--signal-exit=zero" in sys.argv else 130)
