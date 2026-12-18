#!/usr/bin/env python3
"""Capture update menu screens through a live Docker exec PTY."""
from __future__ import annotations
import fcntl
import os
import pty
import select
import shlex
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

PROMPT = b"Choose an action"
CONFIRM = b"Confirm action"
CONTAINER_ONLY = "I_ACCEPT_CONTAINER_ONLY"

def run_session(container: str, evidence: Path, binary: str, mode: str, release_key: str, cols: int = 80, rows: int = 24):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    capture_root = os.environ.get("XRAY_MENU_CAPTURE_ROOT", "")
    menu_command = shlex.quote(binary)
    if capture_root:
        menu_command += " --root " + shlex.quote(capture_root)
    menu_command += " --lang en"
    command = [
        "docker", "exec", "-it",
        "-e", "IDLELEO_ALLOW_SYSTEM_WRITES=" + CONTAINER_ONLY,
        "-e", "IDLELEO_RELEASE_PUBKEY_FILE=" + release_key,
        "-e", "TERM=xterm-256color", container, "bash", "-lc",
        f"stty rows {rows} cols {cols}; exec {menu_command}",
    ]
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
    os.close(slave)
    transcript = bytearray()
    screens: dict[str, bytes] = {}

    def read_until(token: bytes, start: int = 0, timeout: float = 25.0) -> int:
        deadline = time.time() + timeout
        while time.time() < deadline:
            found = transcript.find(token, start)
            if found >= 0:
                return found + len(token)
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
        raise TimeoutError(f"waiting for {token!r} in {mode}; got {len(transcript)} bytes")

    def send(line: str) -> None:
        os.write(master, (line + "\n").encode())

    def finish(start: int) -> None:
        deadline = time.time() + 20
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
        (evidence / f"update-{mode}.pty.log").write_bytes(transcript)
        for suffix, content in screens.items():
            (evidence / f"update-{mode}.{suffix}.screen.log").write_bytes(content)
        print(f"update-{mode}: rc={rc} bytes={len(transcript)} screens={','.join(screens)}")
        if rc != 0 or not transcript:
            raise RuntimeError(f"update-{mode} failed with rc={rc}")

    try:
        home_end = read_until(PROMPT)
        screens["home.screen"] = bytes(transcript[:home_end])
        send("6")
        category_end = read_until(PROMPT, home_end)
        send({"status": "1", "check": "2", "apply-cancel": "3", "apply-confirm": "3"}[mode])
        if mode in ("status", "check"):
            result_end = read_until(PROMPT, category_end, timeout=60)
            screens["result.screen"] = bytes(transcript[category_end:result_end])
        elif mode in ("apply-cancel", "apply-confirm"):
            confirm_end = read_until(CONFIRM, category_end, timeout=60)
            screens["preview-confirm.screen"] = bytes(transcript[category_end:confirm_end])
            apply_start = len(transcript)
            if mode == "apply-cancel":
                send("0")
                result_end = read_until(PROMPT, apply_start, timeout=60)
                screens["cancelled-result.screen"] = bytes(transcript[apply_start:result_end])
            else:
                send("1")
                result_end = read_until(PROMPT, apply_start, timeout=90)
                screens["applied-result.screen"] = bytes(transcript[apply_start:result_end])
        else:
            raise ValueError(mode)
        send("0")
        category_end = read_until(PROMPT, result_end if mode in ("status", "check") else result_end)
        send("0")
        home_end = read_until(PROMPT, category_end)
        send("0")
        finish(home_end)
    except Exception:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        (evidence / f"update-{mode}.pty.log").write_bytes(transcript)
        raise
    finally:
        os.close(master)

def main() -> int:
    if len(sys.argv) != 5:
        raise SystemExit("usage: capture_update_menu.py CONTAINER EVIDENCE_DIR BINARY RELEASE_PUBLIC_KEY")
    container, out_dir, binary, key = sys.argv[1:]
    evidence = Path(out_dir)
    evidence.mkdir(parents=True, exist_ok=True)
    for mode in ("status", "check", "apply-cancel", "apply-confirm"):
        run_session(container, evidence, binary, mode, key)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
