#!/usr/bin/env python3
"""PTY capture with one external mutation injected between inputs.

Used to prove that a menu snapshot which went stale between rendering and
selection is re-resolved and refused instead of being written blindly.
"""
import argparse
import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import termios
import time

UUID_RE = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
URI_RE = re.compile(rb"vless://[^\s\x1b]+")


def redact(data):
    data = URI_RE.sub(b"vless://<redacted>", data)
    return UUID_RE.sub(b"<uuid>", data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", default="/bin/idleleo")
    parser.add_argument("--name", required=True)
    parser.add_argument("--root", default="/")
    parser.add_argument("--lang", default="en")
    parser.add_argument("--cols", type=int, default=80)
    parser.add_argument("--rows", type=int, default=24)
    parser.add_argument("--inputs", default="")
    parser.add_argument("--outdir", default="/evid/pty")
    parser.add_argument("--settle", type=float, default=1.2)
    parser.add_argument("--race-index", type=int, default=0,
                        help="1-based input index after which the race command runs")
    parser.add_argument("--race-cmd", default="")
    args = parser.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    inputs = [] if args.inputs == "" else args.inputs.rstrip("\n").split("\n")

    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm-256color"
        os.environ["COLUMNS"] = str(args.cols)
        os.environ["LINES"] = str(args.rows)
        os.execv(args.bin, [args.bin, "--root", args.root, "--lang", args.lang])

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

    drain(0.7)
    for i, line in enumerate(inputs, 1):
        try:
            os.write(fd, (line + "\n").encode())
        except OSError:
            break
        drain(0.5)
        if i == args.race_index and args.race_cmd:
            res = subprocess.run(args.race_cmd, shell=True, capture_output=True, text=True)
            with open(os.path.join(args.outdir, args.name + ".race.log"), "w") as handle:
                handle.write("rc=%d\nstdout=%s\nstderr=%s\n" % (res.returncode, res.stdout, res.stderr))
            drain(0.8)
    drain(args.settle)
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass

    out = redact(out)
    for suffix in (".pty.log", ".screen.log"):
        with open(os.path.join(args.outdir, args.name + suffix), "wb") as handle:
            handle.write(out)
    print("CAPTURED %s bytes=%d" % (args.name, len(out)))


if __name__ == "__main__":
    main()
