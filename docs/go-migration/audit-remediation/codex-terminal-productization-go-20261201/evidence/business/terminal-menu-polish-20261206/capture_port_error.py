#!/usr/bin/env python3
"""Capture the public-port preflight error from the real menu in Docker."""
import argparse
import sys
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("container")
parser.add_argument("output", type=Path)
args = parser.parse_args()

sys.path.insert(0, "/home/ubuntu/r4-harness")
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
