#!/usr/bin/env python3
"""Capture the healthy Chinese home menu at the contractual 40x24 size."""
from pathlib import Path
import sys

from r3_capture import MenuPTY

container, output = sys.argv[1], Path(sys.argv[2])
menu = MenuPTY(container, output, "zh", cols=40, rows=24)
try:
    menu.until()
    menu.save("home-narrow-zh-40x24")
finally:
    menu.close()
