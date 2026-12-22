#!/usr/bin/env python3
"""Agent G supplemental PTY: subcommand help at narrow widths, all six langs."""
import json, os, pty, select, time, fcntl, termios, struct, shutil, re

BIN = "/tmp/idleleo-audit-g"
EVID = os.path.dirname(os.path.abspath(__file__))
PTY_DIR = os.path.join(EVID, "pty")
os.makedirs(PTY_DIR, exist_ok=True)
HOME = "/tmp/idleleo-audit-home"

ANSI_RE = re.compile(chr(27) + r"\[[0-9;?]*[A-Za-z]")

def set_winsize(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

def visible_width(s):
    s = ANSI_RE.sub("", s); w = 0
    for r in s:
        o = ord(r)
        if 0x1100 <= o <= 0x115F or 0x2E80 <= o <= 0xA4CF or 0xAC00 <= o <= 0xD7A3 or 0xFF00 <= o <= 0xFF60 or 0x3000 <= o <= 0x303F or 0x3040 <= o <= 0x30FF:
            w += 2
        else:
            w += 1
    return w

def run(name, argv, rows, cols, lang="zh"):
    env = {"HOME": HOME, "XDG_CONFIG_HOME": HOME, "XDG_STATE_HOME": HOME,
           "TERM": "xterm-256color", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(BIN, [BIN] + argv, env)
    set_winsize(fd, rows, cols)
    out = bytearray(); deadline = time.time() + 5
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.2)
        if fd in r:
            try: chunk = os.read(fd, 65536)
            except OSError: break
            if not chunk: break
            out.extend(chunk)
    os.waitpid(pid, 0); os.close(fd)
    raw = out.decode("utf-8", "replace")
    overflow = [{"line": i+1, "width": visible_width(ln), "cols": cols, "text": ln[:200]}
                for i, ln in enumerate(raw.splitlines()) if visible_width(ln) > cols]
    open(os.path.join(PTY_DIR, name + ".raw.txt"), "w", encoding="utf-8").write(raw)
    return {"name": name, "argv": argv, "rows": rows, "cols": cols,
            "line_count": len(raw.splitlines()), "overflow": overflow}

CASES = []
for cols in (40, 60, 80):
    CASES += [
        (f"help-stats-zh-{cols}", ["--lang", "zh", "stats", "--help"], 24, cols),
        (f"help-cert-zh-{cols}", ["--lang", "zh", "xray", "cert", "--help"], 24, cols),
        (f"help-xray-zh-{cols}", ["--lang", "zh", "xray", "--help"], 24, cols),
    ]
for lang in ("en", "fr", "fa", "ru", "ko"):
    CASES.append((f"help-cert-{lang}-80", ["--lang", lang, "xray", "cert", "--help"], 24, 80))

results = [run(*c) for c in CASES]
for r in results:
    print(f"{r['name']:28s} lines={r['line_count']:3d} overflow={len(r['overflow'])}")
json.dump(results, open(os.path.join(EVID, "audit-ux-pty-help-narrow.json"), "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
