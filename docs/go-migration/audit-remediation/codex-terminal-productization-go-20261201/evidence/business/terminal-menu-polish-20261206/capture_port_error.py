#!/usr/bin/env python3
"""Capture the public-port preflight error from the real menu in Docker."""
import argparse
import os
import sys
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("container")
parser.add_argument("output", type=Path)
parser.add_argument(
    "--harness",
    type=Path,
    default=os.environ.get("R3_CAPTURE_DIR"),
    help="directory containing the reusable r3_capture module",
)
args = parser.parse_args()

if args.harness is None:
    parser.error("pass --harness or set R3_CAPTURE_DIR")

sys.path.insert(0, str(args.harness))
from r3_capture import MenuPTY  # noqa: E402

m = MenuPTY(args.container, args.output, lang="en", cols=80, rows=24)
try:
    m.until()
    m.send("1")
    m.until(b"Nodes and sharing", timeout=60)
    m.send("4")
    m.until(b"public port", timeout=60)
    m.send("9443")
    m.until(b"Choose an action", timeout=60)
    m.save("result-error-en-80x24")
finally:
    m.close()
