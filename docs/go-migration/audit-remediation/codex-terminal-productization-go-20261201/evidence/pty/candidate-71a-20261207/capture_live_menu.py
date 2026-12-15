#!/usr/bin/env python3
"""Capture read-only/current-candidate menu pages through Docker PTYs."""
from __future__ import annotations

import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path


PROMPT = b"Choose an action"


def capture(name: str, scenario: str, evidence: Path, container: str, binary: str) -> int:
    master, slave = pty.openpty()
    rows, cols = 24, 80
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    command = [
        "docker", "exec", "-it", "-e", "IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY",
        "-e", "TERM=xterm-256color", container, "bash", "-lc",
        f"stty rows {rows} cols {cols}; exec {binary} --lang en",
    ]
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
    os.close(slave)
    transcript = bytearray()
    screens: dict[str, bytes] = {}

    def until(token: bytes, start: int = 0) -> int:
        deadline = time.time() + 12
        while time.time() < deadline:
            at = transcript.find(token, start)
            if at >= 0:
                return at + len(token)
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master, 8192)
                except OSError:
                    break
                if not chunk:
                    break
                transcript.extend(chunk)
            if proc.poll() is not None:
                break
        raise TimeoutError(f"waiting for {token!r}; collected {len(transcript)} bytes")

    def send(text: str) -> None:
        os.write(master, (text + "\n").encode())

    try:
        home_end = until(PROMPT)
        screens["home.screen"] = bytes(transcript[:home_end])
        if scenario == "port":
            send("1")
            category_end = until(PROMPT, home_end)
            send("4")
            until(b"Enter 0 to cancel", category_end)
            send("8543")
            preview_start = len(transcript)
            confirm_end = until("Confirm ›".encode())
            screens["port-preview-confirm.screen"] = bytes(transcript[preview_start:confirm_end])
            send("0")  # explicit default-No cancel; no configuration write
            category_end = until(PROMPT, confirm_end)
            send("0")
            home_end = until(PROMPT, category_end)
            send("0")
            home_end = until(PROMPT, home_end)
            send("0")
        elif scenario == "component":
            send("6")
            maintenance_end = until(PROMPT, home_end)
            send("2")
            components_end = until(PROMPT, maintenance_end)
            send("1")
            result_start = len(transcript)
            result_end = until(PROMPT, components_end)
            screens["component-channel.screen"] = bytes(transcript[result_start:result_end])
            send("0")
            components_end = until(PROMPT, result_end)
            send("0")
            maintenance_end = until(PROMPT, components_end)
            send("0")
            home_end = until(PROMPT, maintenance_end)
            send("0")
        elif scenario == "maintenance":
            send("6")
            maintenance_end = until(PROMPT, home_end)
            screens["maintenance.screen"] = bytes(transcript[home_end:maintenance_end])
            send("0")
            until(PROMPT, maintenance_end)
            send("0")
        else:
            raise ValueError(scenario)
        deadline = time.time() + 12
        while proc.poll() is None and time.time() < deadline:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master, 8192)
                except OSError:
                    break
                if not chunk:
                    break
                transcript.extend(chunk)
        if proc.poll() is None:
            proc.kill()
        rc = proc.wait()
    except Exception as exc:
        print(f"{scenario}: capture failed: {exc}", file=sys.stderr)
        if proc.poll() is None:
            proc.kill()
        rc = 99
    finally:
        os.close(master)
    (evidence / f"{name}.pty.log").write_bytes(transcript)
    for suffix, screen in screens.items():
        (evidence / f"{name}.{suffix}.log").write_bytes(screen)
    print(f"{name}: rc={rc} bytes={len(transcript)} screens={','.join(screens)}")
    return rc


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit("usage: capture_live_menu.py CONTAINER BINARY EVIDENCE_DIR")
    container, binary, out = sys.argv[1:]
    evidence = Path(out)
    evidence.mkdir(parents=True, exist_ok=True)
    failures = 0
    for name, scenario in (("port-preview-en-80x24", "port"), ("component-channel-en-80x24", "component"), ("maintenance-en-80x24", "maintenance")):
        failures += capture(name, scenario, evidence, container, binary) != 0
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
