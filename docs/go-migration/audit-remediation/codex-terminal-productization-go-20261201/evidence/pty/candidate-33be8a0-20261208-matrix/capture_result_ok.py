#!/usr/bin/env python3
"""Drive the real public-port transaction and wait for its result page."""
from pathlib import Path
import sys
from r3_capture import MenuPTY

container, out = sys.argv[1], Path(sys.argv[2])
m = MenuPTY(container, out, "en")
try:
    m.until()
    m.send("1")
    m.until()
    m.send("4")
    m.until(b"public port", 45)
    m.send("8443")
    m.until(b"Confirm \xe2\x80\xba ", 90)
    m.save("result-ok-preview-en-80x24")
    m.send("1")
    m.until(b"Public port changed successfully", 180)
    m.until()
    m.save("result-ok-en-80x24")
finally:
    m.close()
