#!/usr/bin/env python3
"""Agent G PTY/pipe harness for the Go candidate terminal audit."""
import argparse
import fcntl
import json
import os
import pty
import select
import struct
import subprocess
import termios
import time

BASE = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE, "pty")
os.makedirs(LOG_DIR, exist_ok=True)


def unescape(text: str) -> str:
    return text.encode("utf-8").decode("unicode_escape")


def run_pty(argv, env, rows, cols, feed):
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(env)
        os.execv(argv[0], argv)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    out = bytearray()
    fed = False
    deadline = time.time() + 20
    while True:
        rem = deadline - time.time()
        if rem <= 0:
            os.kill(pid, 9)
            break
        r, _, _ = select.select([fd], [], [], rem)
        if fd in r:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            out.extend(chunk)
            if feed and not fed:
                time.sleep(0.6)
                os.write(fd, feed.encode())
                fed = True
        else:
            wpid, status = os.waitpid(pid, os.WNOHANG)
            if wpid:
                break
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    return bytes(out), code


def run_pipe(argv, env, feed):
    proc = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, **env},
    )
    try:
        so, se = proc.communicate(input=feed.encode() if feed else None, timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        so, se = proc.communicate()
        return so + b"\n[stderr]\n" + se, 124
    return so + b"\n[stderr]\n" + se, proc.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--rows", type=int, default=24)
    ap.add_argument("--cols", type=int, default=80)
    ap.add_argument("--env", nargs="*", default=[])
    ap.add_argument("--feed", default="")
    ap.add_argument("--mode", choices=["pty", "pipe"], default="pty")
    ap.add_argument("--argv", nargs=argparse.REMAINDER, required=True)
    args = ap.parse_args()

    env = {}
    for item in args.env:
        k, v = item.split("=", 1)
        env[k] = v
    feed = unescape(args.feed)

    if args.mode == "pty":
        out, code = run_pty(args.argv, env, args.rows, args.cols, feed)
    else:
        out, code = run_pipe(args.argv, env, feed)

    log_path = os.path.join(LOG_DIR, args.name + ".log")
    with open(log_path, "wb") as f:
        f.write(out)
    meta = {"name": args.name, "argv": args.argv, "env": env, "mode": args.mode,
            "rows": args.rows, "cols": args.cols, "feed": feed, "exit_code": code,
            "bytes": len(out), "log": os.path.relpath(log_path, BASE)}
    with open(os.path.join(LOG_DIR, args.name + ".json"), "w") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    print(f"{args.name}: exit={code} bytes={len(out)}")


if __name__ == "__main__":
    main()
