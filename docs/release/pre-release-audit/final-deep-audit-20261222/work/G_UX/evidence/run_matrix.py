#!/usr/bin/env python3
"""Agent G PTY/pipe scenario matrix driver."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pty_harness  # noqa: E402

BIN = "/tmp/idleleo-audit-g/idleleo"
ROOT_EMPTY = "/tmp/idleleo-audit-g/root-empty"
ROOT_INST = "/tmp/idleleo-audit-g/root-installed"
BASE = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE, "pty")
os.makedirs(LOG_DIR, exist_ok=True)

SCEN = []

for cols, rows in [(40, 24), (60, 24), (80, 24), (100, 30), (120, 40), (160, 50)]:
    SCEN.append((f"help-{cols}x{rows}", [BIN, "--root", ROOT_EMPTY, "--help"], rows, cols, {}, "", "pty"))
SCEN += [
    ("help-no-color", [BIN, "--root", ROOT_EMPTY, "--help"], 24, 80, {"NO_COLOR": "1"}, "", "pty"),
    ("help-dumb", [BIN, "--root", ROOT_EMPTY, "--help"], 24, 80, {"TERM": "dumb"}, "", "pty"),
    ("help-ascii", [BIN, "--root", ROOT_EMPTY, "--help"], 24, 40, {"IDLELEO_ASCII": "1"}, "", "pty"),
    ("help-pipe", [BIN, "--root", ROOT_EMPTY, "--help"], 24, 80, {}, "", "pipe"),
]

SUBCMDS = [
    "xray generate", "xray share", "xray relay", "xray user list", "xray user add",
    "xray user remove", "xray user uuid", "xray config edit", "xray balance",
    "xray guard", "xray tls", "xray block", "net", "tcp", "fail2ban",
    "xray cert", "xray cert status", "schedule", "status", "ops", "doctor",
    "service", "container", "stats", "speedtest", "backup", "update",
    "xray install", "xray uninstall", "xray recover", "bridge", "metadata",
    "repair", "recover", "language", "rill", "change set-inbound-port", "show",
    "config inspect",
]
for sc in SUBCMDS:
    argv = [BIN, "--root", ROOT_EMPTY] + sc.split() + ["--help"]
    SCEN.append((f"help-{sc.replace(' ', '-')}", argv, 24, 80, {}, "", "pty"))

for lang in ["en", "fr", "ru", "ko", "fa"]:
    SCEN.append((f"help-{lang}", [BIN, "--root", ROOT_EMPTY, "--lang", lang, "--help"], 24, 80, {}, "", "pty"))
    SCEN.append((f"help-rill-{lang}", [BIN, "--root", ROOT_EMPTY, "--lang", lang, "rill", "--help"], 24, 80, {}, "", "pty"))

SCEN += [
    ("menu-empty-80x24", [BIN, "--root", ROOT_EMPTY], 24, 80, {}, "q\n", "pty"),
    ("menu-empty-40x24", [BIN, "--root", ROOT_EMPTY], 24, 40, {}, "q\n", "pty"),
    ("menu-empty-160x50", [BIN, "--root", ROOT_EMPTY], 50, 160, {}, "q\n", "pty"),
    ("menu-installed-80x24", [BIN, "--root", ROOT_INST], 24, 80, {}, "q\n", "pty"),
    ("menu-installed-40x24", [BIN, "--root", ROOT_INST], 24, 40, {}, "q\n", "pty"),
    ("menu-invalid-input", [BIN, "--root", ROOT_EMPTY], 24, 80, {}, "zzz\nq\n", "pty"),
]
for lang in ["zh", "en", "fr", "ru", "ko", "fa"]:
    SCEN.append((f"menu-lang-{lang}", [BIN, "--root", ROOT_EMPTY, "--lang", lang], 24, 80, {}, "q\n", "pty"))

SCEN += [
    ("err-unknown-cmd", [BIN, "--root", ROOT_EMPTY, "frobnicate"], 24, 80, {}, "", "pipe"),
    ("err-status-nonroot", [BIN, "--root", "/", "status"], 24, 80, {}, "", "pipe"),
    ("err-show-nonroot", [BIN, "--root", "/", "show"], 24, 80, {}, "", "pipe"),
    ("err-change-missing-sandbox", [BIN, "--root", ROOT_EMPTY, "change", "set-inbound-port", "--port", "443"], 24, 80, {}, "", "pipe"),
    ("err-change-bad-port", [BIN, "--root", ROOT_EMPTY, "change", "set-inbound-port", "--sandbox", ROOT_EMPTY, "--port", "abc", "--validator", "xray", "--service", "systemd:xray"], 24, 80, {}, "", "pipe"),
    ("err-xtls-removed", [BIN, "--root", ROOT_EMPTY, "xray", "install", "--mode", "xtls-removed"], 24, 80, {}, "", "pipe"),
    ("err-stats-reset-no-yes", [BIN, "--root", ROOT_EMPTY, "stats", "--reset"], 24, 80, {}, "", "pipe"),
    ("err-bad-lang", [BIN, "--root", ROOT_EMPTY, "--lang", "xx", "status"], 24, 80, {}, "", "pipe"),
]


def main():
    summary = []
    for name, argv, rows, cols, env, feed, mode in SCEN:
        if mode == "pty":
            out, code = pty_harness.run_pty(argv, env, rows, cols, feed)
        else:
            out, code = pty_harness.run_pipe(argv, env, feed)
        log_path = os.path.join(LOG_DIR, name + ".log")
        with open(log_path, "wb") as f:
            f.write(out)
        meta = {"name": name, "argv": argv, "env": env, "mode": mode, "rows": rows,
                "cols": cols, "feed": feed, "exit_code": code, "bytes": len(out),
                "log": os.path.relpath(log_path, BASE)}
        with open(os.path.join(LOG_DIR, name + ".json"), "w") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
        summary.append(meta)
        print(f"{name}: exit={code} bytes={len(out)}")
    with open(os.path.join(BASE, "matrix_summary.json"), "w") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(f"total scenarios: {len(summary)}")


if __name__ == "__main__":
    main()
