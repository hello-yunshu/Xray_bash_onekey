#!/usr/bin/env python3
"""Agent G non-TTY / degraded environment probes (pipes, not PTY)."""
import json, os, subprocess, shutil

BIN = "/tmp/idleleo-audit-g"
EVID = os.path.dirname(os.path.abspath(__file__))
HOME = "/tmp/idleleo-audit-home"
shutil.rmtree(HOME, ignore_errors=True)
os.makedirs(HOME, exist_ok=True)

def env(extra=None):
    e = {"HOME": HOME, "XDG_CONFIG_HOME": HOME, "XDG_STATE_HOME": HOME,
         "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
         "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
    if extra:
        e.update(extra)
    return e

CASES = [
    ("nontty-no-args", [], None),
    ("nontty-help", ["--help"], None),
    ("nontty-version", ["--version"], None),
    ("nontty-unknown", ["definitely-not-a-command"], None),
    ("nontty-status-sandbox-root-first", ["--root", HOME, "status"], None),
    ("nontty-status-sandbox-root-last", ["status", "--root", HOME], None),
    ("nontty-status-json", ["--root", HOME, "status", "--json"], None),
    ("nontty-help-term-dumb", ["--help"], {"TERM": "dumb"}),
    ("nontty-help-no-color", ["--help"], {"NO_COLOR": "1"}),
    ("nontty-lang-unknown", ["--lang", "xx"], None),
    ("nontty-show-nonroot", ["show"], None),
    ("nontty-xray-xtls-removed", ["xray", "install", "--mode", "xtls-removed"], None),
]

results = []
for name, argv, extra in CASES:
    p = subprocess.run([BIN] + argv, env=env(extra), stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    stdout = p.stdout.decode("utf-8", "replace")
    stderr = p.stderr.decode("utf-8", "replace")
    results.append({"name": name, "argv": argv, "exit_code": p.returncode,
                    "stdout": stdout, "stderr": stderr,
                    "stdout_bytes": len(p.stdout), "stderr_bytes": len(p.stderr)})
    print(f"{name:38s} rc={p.returncode} out={len(p.stdout):4d} err={len(p.stderr):4d}")

json.dump(results, open(os.path.join(EVID, "audit-ux-nontty-results.json"), "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
