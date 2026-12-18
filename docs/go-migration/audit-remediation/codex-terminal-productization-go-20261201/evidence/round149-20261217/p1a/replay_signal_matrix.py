#!/usr/bin/env python3
"""Replay the Round149 P1-A cancel/signal matrix against a candidate binary.

This is a committed, reviewable reproduction aid for the evidence captured in
``signal-matrix.json`` and ``pty/*.pty.log``. It drives the real binary through
a pseudo terminal with the inputs recorded in the archived JSON, injects the
same cancel action, and compares the observable outcome with the archive.

It never writes into the sandbox root and never starts a service. Use a
throw-away ``--root`` such as the fixture produced by ``p0b/make_fixture.sh``.

Examples:

    python3 replay_signal_matrix.py --bin /tmp/idleleo-r149 \
        --root /tmp/r149-fakeroot --out /tmp/replay --all
    python3 replay_signal_matrix.py ... --case home-idle-sigint --case home-idle-eof
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import time

MARKER_TIMEOUT = 8.0
QUIET = 0.45
EXIT_TIMEOUT = 8.0


def file_digest(root: str) -> str:
    digest = hashlib.sha256()
    for base, _, names in sorted(os.walk(root)):
        for name in sorted(names):
            path = os.path.join(base, name)
            digest.update(os.path.relpath(path, root).encode())
            try:
                with open(path, "rb") as handle:
                    digest.update(handle.read())
            except OSError:
                digest.update(b"<unreadable>")
    return digest.hexdigest()


def drain(master: int, buf: bytearray, quiet: float, limit: float) -> None:
    deadline = time.monotonic() + limit
    last = time.monotonic()
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.05)
        if ready:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                return
            if not chunk:
                return
            buf.extend(chunk)
            last = time.monotonic()
        elif time.monotonic() - last >= quiet:
            return


def wait_for(master: int, buf: bytearray, needle: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if needle in buf.decode("utf-8", "replace"):
            return True
        ready, _, _ = select.select([master], [], [], 0.1)
        if ready:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                return needle in buf.decode("utf-8", "replace")
            if not chunk:
                return needle in buf.decode("utf-8", "replace")
            buf.extend(chunk)
    return needle in buf.decode("utf-8", "replace")


def wait_exit(pid: int, master: int, buf: bytearray, timeout: float) -> int:
    deadline = time.monotonic() + timeout
    status = None
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.05)
        if ready:
            try:
                buf.extend(os.read(master, 65536))
            except OSError:
                pass
        done, raw = os.waitpid(pid, os.WNOHANG)
        if done:
            status = raw
            break
    if status is None:
        os.kill(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
        return -9, True
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status), False
    return os.WEXITSTATUS(status), False


def run_pty(case: dict, binary: str, root: str) -> dict:
    before = file_digest(root)
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    pid = os.fork()
    if pid == 0:  # child
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        os.dup2(slave, 0)
        os.dup2(slave, 1)
        os.dup2(slave, 2)
        os.close(master)
        os.close(slave)
        env = dict(os.environ, HOME=root, TERM="xterm-256color")
        os.chdir(root)
        os.execve(binary, [binary, "--root", root, "--lang", "en"], env)
    os.close(slave)
    buf = bytearray()
    timed_out = False
    wait_for(master, buf, "Choose", MARKER_TIMEOUT)
    for value in case.get("inputs") or []:
        os.write(master, (value + "\r").encode())
        drain(master, buf, QUIET, 4.0)
    if not wait_for(master, buf, case["marker"], MARKER_TIMEOUT):
        timed_out = True
    drain(master, buf, QUIET, 1.0)
    action = case["action"]
    if action == "sigint-pid":
        os.kill(pid, signal.SIGINT)
    elif action == "sigint-byte":
        os.write(master, b"\x03")
    elif action == "eof":
        # Canonical-mode EOF: the terminal stays open, the reader sees 0 bytes.
        os.write(master, b"\x04")
    elif action.startswith("text:"):
        os.write(master, (action.split(":", 1)[1] + "\r").encode())
    else:
        raise SystemExit("unknown action: " + action)
    exit_code, killed = wait_exit(pid, master, buf, EXIT_TIMEOUT)
    os.close(master)
    text = buf.decode("utf-8", "replace")
    result = case.get("resultMarker") or ""
    after = file_digest(root)
    return {
        "name": case["name"],
        "exitCode": exit_code,
        "markerFound": case["marker"] in text,
        "resultMarkerFound": (result in text) if result else False,
        "timedOut": timed_out,
        "killedAfterResult": killed,
        "bytes": len(buf),
        "changedFiles": before != after,
        "archived": {
            "exitCode": case.get("exitCode"),
            "markerFound": case.get("markerFound"),
            "resultMarkerFound": case.get("resultMarkerFound"),
        },
    }


def count_esc(path: str) -> int:
    try:
        with open(path, "rb") as handle:
            return handle.read().count(bytes([27]))
    except OSError:
        return 0


def run_noninteractive(spec: dict, outdir: str) -> dict:
    argv = list(spec["argv"])
    mode = spec["mode"]
    stdin = subprocess.DEVNULL
    kwargs = {}
    if mode == "redirect":
        base = os.path.join(outdir, "redirect")
        stdout = open(base + ".stdout", "wb")
        stderr = open(base + ".stderr", "wb")
        kwargs = {"stdout": stdout, "stderr": stderr}
    if mode == "json" and "--json" not in argv:
        argv.insert(1, "--json")
    if mode == "pipe":
        proc = subprocess.run(argv, input=b"", capture_output=True, timeout=20)
    else:
        proc = subprocess.run(
            argv,
            stdin=stdin,
            capture_output=True if mode != "redirect" else False,
            timeout=20,
            **kwargs,
        )
    if mode == "redirect":
        stdout.close()
        stderr.close()
        out_esc = count_esc(os.path.join(outdir, "redirect.stdout"))
        err_esc = count_esc(os.path.join(outdir, "redirect.stderr"))
    else:
        out_esc = proc.stdout.count(bytes([27]))
        err_esc = proc.stderr.count(bytes([27]))
    return {
        "mode": mode,
        "exitCode": proc.returncode,
        "stdoutEscapes": out_esc,
        "stderrEscapes": err_esc,
        "archived": {
            "exitCode": spec.get("exitCode"),
            "stdoutEscapes": spec.get("stdoutEscapes"),
            "stderrEscapes": spec.get("stderrEscapes"),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--archive", default=os.path.join(os.path.dirname(__file__), "signal-matrix.json"))
    parser.add_argument("--case", action="append", default=[])
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    archive = json.load(open(args.archive))
    if hashlib.sha256(open(args.bin, "rb").read()).hexdigest() != archive["binarySha256"]:
        print("REFUSE: binary sha256 does not match the archived candidate", file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    selected = [c for c in archive["cases"] if args.all or c["name"] in args.case]
    if not selected:
        print("no cases selected", file=sys.stderr)
        return 2
    failures = 0
    records = []
    for case in selected:
        got = run_pty(case, args.bin, args.root)
        want = got["archived"]
        ok = (
            got["markerFound"] == want["markerFound"]
            and got["resultMarkerFound"] == want["resultMarkerFound"]
            and (got["exitCode"] == want["exitCode"] or got["killedAfterResult"])
            and not got["timedOut"]
        )
        got["match"] = ok
        failures += 0 if ok else 1
        print(
            f"{case['name']:<26} rc={got['exitCode']:<4} marker={got['markerFound']} "
            f"result={got['resultMarkerFound']} match={ok}"
        )
        records.append(got)
    if args.all:
        for spec in sorted(
            (json.load(open(os.path.join(os.path.dirname(__file__), "noninteractive", n)))
             for n in os.listdir(os.path.join(os.path.dirname(__file__), "noninteractive"))
             if n.endswith(".json")),
            key=lambda item: item["mode"],
        ):
            got = run_noninteractive(spec, args.out)
            got["spec"] = spec["mode"]
            ok = all(got[k] == got["archived"][k] for k in ("exitCode", "stdoutEscapes", "stderrEscapes"))
            got["match"] = ok
            failures += 0 if ok else 1
            print(f"noninteractive/{spec['mode']:<12} rc={got['exitCode']} esc={got['stdoutEscapes']}/{got['stderrEscapes']} match={ok}")
            records.append(got)
    json.dump({"binary": args.bin, "root": args.root, "records": records},
              open(os.path.join(args.out, "replay.json"), "w"), indent=2, ensure_ascii=False)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
