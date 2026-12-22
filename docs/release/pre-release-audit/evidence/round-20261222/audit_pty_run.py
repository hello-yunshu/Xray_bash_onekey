#!/usr/bin/env python3
"""Agent G PTY harness: run idleleo under real PTYs at multiple sizes and
capture raw transcripts. Writes audit-ux-pty-results.json plus raw .txt files
under evidence/round-20261222/pty/.

Only read-only / non-mutating entries are exercised: menu first-run, --help,
--version, status/inspect-style reads and known refusal paths.
"""
import json, os, pty, select, subprocess, time, fcntl, termios, struct, shutil, re, sys

BIN = "/tmp/idleleo-audit-g"
EVID = os.path.dirname(os.path.abspath(__file__))
PTY_DIR = os.path.join(EVID, "pty")
HOME = "/tmp/idleleo-audit-home"
shutil.rmtree(HOME, ignore_errors=True)
os.makedirs(HOME, exist_ok=True)
os.makedirs(PTY_DIR, exist_ok=True)

ANSI_RE = re.compile(chr(27) + r"\[[0-9;?]*[A-Za-z]")

def set_winsize(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

def visible_width(s):
    s = ANSI_RE.sub("", s)
    w = 0
    for r in s:
        o = ord(r)
        if r in "\t":
            w += 8 - (w % 8)
            continue
        if o in (0x200D, 0x200C) or 0x0300 <= o <= 0x036F or 0xFE20 <= o <= 0xFE2F:
            continue
        # CJK / fullwidth / kana / hangul / fullwidth forms
        if (0x1100 <= o <= 0x115F or 0x2E80 <= o <= 0xA4CF or 0xAC00 <= o <= 0xD7A3
                or 0xF900 <= o <= 0xFAFF or 0xFE30 <= o <= 0xFE4F or 0xFF00 <= o <= 0xFF60
                or 0xFFE0 <= o <= 0xFFE6 or 0x3000 <= o <= 0x303F or 0x3040 <= o <= 0x30FF
                or 0x3130 <= o <= 0x318F):
            w += 2
        else:
            w += 1
    return w

def run_case(name, argv, rows, cols, stdin_lines=None, env_extra=None, timeout=6.0):
    env = {
        "HOME": HOME,
        "XDG_CONFIG_HOME": HOME,
        "XDG_STATE_HOME": HOME,
        "TERM": "xterm-256color",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    }
    if env_extra:
        env.update(env_extra)
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(BIN, [BIN] + argv, env)
    set_winsize(fd, rows, cols)
    out = bytearray()
    deadline = time.time() + timeout
    sent = 0
    try:
        while True:
            if time.time() > deadline:
                break
            r, _, _ = select.select([fd], [], [], 0.2)
            if fd in r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                out.extend(chunk)
            if stdin_lines and sent < len(stdin_lines) and time.time() > 0.15 * (sent + 1):
                os.write(fd, stdin_lines[sent].encode())
                sent += 1
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
    finally:
        os.close(fd)
    raw = out.decode("utf-8", errors="replace")
    lines = raw.splitlines()
    ansi_count = len(ANSI_RE.findall(raw))
    overflow = []
    for i, ln in enumerate(lines):
        w = visible_width(ln)
        if w > cols:
            overflow.append({"line": i + 1, "width": w, "cols": cols, "text": ln[:200]})
    issues = []
    if overflow:
        issues.append("line_width_overflow")
    if raw and not raw.endswith("\n"):
        issues.append("missing_trailing_newline")
    if any(ord(c) < 9 or (13 < ord(c) < 32) for c in raw):
        issues.append("unexpected_control_char")
    with open(os.path.join(PTY_DIR, name + ".raw.txt"), "w", encoding="utf-8") as f:
        f.write(raw)
    return {"name": name, "argv": argv, "rows": rows, "cols": cols,
            "ansi_count": ansi_count, "line_count": len(lines),
            "issues": issues, "overflow": overflow,
            "bytes": len(raw)}

CASES = []

# A. main menu / first-run page across sizes, default language (zh)
for cols, rows in [(40, 24), (60, 24), (80, 24), (100, 30), (120, 40), (160, 50)]:
    CASES.append((f"menu-zh-{cols}x{rows}", [], rows, cols, ["q\n"], None))

# B. menu in each advertised language at a mid width
for lang in ["en", "fr", "fa", "ru", "ko"]:
    CASES.append((f"menu-{lang}-100x30", ["--lang", lang], 30, 100, ["q\n"], None))

# C. help across languages and widths
for lang in ["zh", "en", "fr", "fa", "ru", "ko"]:
    CASES.append((f"help-{lang}-80x24", ["--help", "--lang", lang], 24, 80, None, None))
CASES.append(("help-zh-40x24", ["--help", "--lang", "zh"], 24, 40, None, None))
CASES.append(("help-zh-120x40", ["--help", "--lang", "zh"], 40, 120, None, None))

# D. version
for lang in ["zh", "en", "fr", "fa", "ru", "ko"]:
    CASES.append((f"version-{lang}", ["--version", "--lang", lang], 24, 80, None, None))

# E. degraded environments
CASES.append(("menu-zh-term-dumb-80x24", [], 24, 80, ["q\n"], {"TERM": "dumb"}))
CASES.append(("menu-zh-no-color-80x24", [], 24, 80, ["q\n"], {"NO_COLOR": "1"}))
CASES.append(("menu-zh-ascii-80x24", [], 24, 80, ["q\n"], {"IDLELEO_ASCII": "1"}))

# G. command help / refusal paths (run under PTY; non-TTY variants measured separately)
HELP_PATHS = [
    ("help-xray", ["xray", "--help"]),
    ("help-stats", ["stats", "--help"]),
    ("help-backup", ["backup", "--help"]),
    ("help-xray-cert", ["xray", "cert", "--help"]),
    ("help-xray-logs-clean", ["xray", "logs", "clean", "--help"]),
    ("help-update", ["update", "--help"]),
    ("help-rill", ["rill", "--help"]),
]
for name, argv in HELP_PATHS:
    CASES.append((name, argv, 24, 80, None, None))

# H. invalid menu input then quit
CASES.append(("menu-zh-invalid-input", [], 24, 80, ["999\n", "q\n"], None))

# I. explicit refusal / error entry points under PTY
CASES.append(("err-unknown-command", ["definitely-not-a-command"], 24, 80, None, None))
CASES.append(("err-xray-xtls-removed", ["xray", "install", "--mode", "xtls-removed"], 24, 80, None, None))
CASES.append(("err-show-nonroot", ["show"], 24, 80, None, None))
CASES.append(("err-lang-unknown", ["--lang", "xx", "help"], 24, 80, None, None))
CASES.append(("status-sandbox", ["status", "--root", HOME], 24, 80, None, None))

def main():
    results = []
    for name, argv, rows, cols, stdin, env in CASES:
        r = run_case(name, argv, rows, cols, stdin, env)
        results.append(r)
        print(f"{name:34s} lines={r['line_count']:4d} ansi={r['ansi_count']:3d} issues={r['issues']} overflow={len(r['overflow'])}")
    out = os.path.join(EVID, "audit-ux-pty-results.json")
    json.dump(results, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print("written:", out)

if __name__ == "__main__":
    main()
