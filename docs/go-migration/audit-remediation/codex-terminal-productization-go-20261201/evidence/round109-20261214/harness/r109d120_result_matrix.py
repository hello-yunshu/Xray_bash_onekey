import json
import re
import subprocess
import sys
from pathlib import Path

BASE = Path("<sanitized-host-path>/r109d120-result-matrix")
BASE.mkdir(parents=True, exist_ok=True)
DRIVER = "<sanitized-host-path>/r109d_port_driver.py"
for lang in ("zh", "en", "fr", "fa", "ru", "ko"):
    for cols, rows in ((120, 40),):
        name = f"result-error-{lang}-{cols}"
        out = BASE / name
        cmd = ["python3", DRIVER, "idleleo-r34-visual", "error", "8443", "18445", lang, str(cols), str(rows), "nocolor", str(out)]
        print("RUN", name, flush=True)
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=1200)
        (BASE / f"{name}.log").write_text(result.stdout)
        print(result.stdout[-1600:], flush=True)
        if result.returncode != 0:
            raise SystemExit(f"{name} rc={result.returncode}")
print("ALL_ERROR_MATRIX_PASS", flush=True)
