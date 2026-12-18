#!/usr/bin/env python3
"""Capture one real PTY session of the candidate menu.

Runs inside the disposable systemd container. Credentials are redacted before
anything is written to the mounted evidence directory: share URIs become
<redacted-uri> and UUIDs become <uuid>.
"""
import argparse
import fcntl
import os
import pty
import re
import select
import struct
import sys
import termios
import time

UUID_RE = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
URI_RE = re.compile(rb"vless://[^\s\x1b]+")
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def redact(data):
    data = URI_RE.sub(b"<redacted-uri>", data)
    data = EMAIL_RE.sub(b"user@example.invalid", data)
    return UUID_RE.sub(b"<uuid>", data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", default="/bin/idleleo")
    parser.add_argument("--name", required=True)
    parser.add_argument("--root", default="/")
    parser.add_argument("--lang", default="en")
    parser.add_argument("--no-lang", action="store_true")
    parser.add_argument("--cols", type=int, default=80)
    parser.add_argument("--rows", type=int, default=24)
    parser.add_argument("--inputs", default="")
    parser.add_argument("--outdir", default="/evid/pty")
    parser.add_argument("--term", default="xterm-256color")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--ascii", action="store_true")
    parser.add_argument("--settle", type=float, default=1.2)
    parser.add_argument("--step-settle", type=float, default=0.5,
                        help="drain time after each scripted input")
    parser.add_argument("--wait-for", default="",
                        help="wait for this exact text after all inputs before final settle")
    parser.add_argument("--wait-timeout", type=float, default=120)
    args = parser.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    inputs = [] if args.inputs == "" else args.inputs.rstrip("\n").split("\n")

    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = args.term
        os.environ["COLUMNS"] = str(args.cols)
        os.environ["LINES"] = str(args.rows)
        if args.ascii:
            os.environ["TERM"] = "dumb"
            os.environ["IDLELEO_ASCII"] = "1"
            os.environ["NO_COLOR"] = "1"
        elif args.no_color:
            os.environ["NO_COLOR"] = "1"
        else:
            os.environ.pop("NO_COLOR", None)
        argv = [args.bin, "--root", args.root]
        if not args.no_lang:
            argv += ["--lang", args.lang]
        os.execv(args.bin, argv)

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", args.rows, args.cols, 0, 0))
    out = b""

    def drain(seconds):
        nonlocal out
        end = time.time() + seconds
        while time.time() < end:
            ready, _, _ = select.select([fd], [], [], 0.05)
            if not ready:
                continue
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                return
            if not chunk:
                return
            out += chunk

    def write_capture():
        captured = redact(out)
        for suffix in (".pty.log", ".screen.log"):
            with open(os.path.join(args.outdir, args.name + suffix), "wb") as handle:
                handle.write(captured)

    drain(0.7)
    for line in inputs:
        try:
            os.write(fd, (line + "\n").encode())
        except OSError:
            break
        drain(args.step_settle)
    wait_timed_out = False
    if args.wait_for:
        # ANSI colour sequences can split words in the raw byte stream. Strip
        # CSI sequences only for the marker search; the saved PTY stays intact.
        marker = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", args.wait_for.encode())
        deadline = time.time() + args.wait_timeout
        plain = b""
        while time.time() < deadline:
            plain = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", out)
            if marker in plain:
                break
            drain(0.2)
        else:
            wait_timed_out = True
    # Long-running commands (service restart + reality probe) keep the menu
    # silent, so callers pass a longer settle instead of a fixed short drain.
    drain(args.settle)
    write_capture()
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass

    print("CAPTURED %s bytes=%d waitTimeout=%s" % (args.name, len(out), wait_timed_out))
    return 2 if wait_timed_out else 0


if __name__ == "__main__":
    sys.exit(main())
