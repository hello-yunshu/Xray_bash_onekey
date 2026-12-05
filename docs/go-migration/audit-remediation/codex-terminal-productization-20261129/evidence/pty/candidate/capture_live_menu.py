#!/usr/bin/env python3
"""Record the candidate menu through a real Docker exec PTY.

This helper is evidence tooling only. It does not synthesize terminal output;
all .pty.log bytes are read from the PTY attached to the live test container.
"""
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


def main() -> int:
    if len(sys.argv) not in (3, 4, 5):
        raise SystemExit("usage: capture_live_menu.py CONTAINER EVIDENCE_DIR [BINARY] [SCENARIOS]")
    container = sys.argv[1]
    evidence = Path(sys.argv[2])
    binary = sys.argv[3] if len(sys.argv) >= 4 else "/bin/idleleo"
    selected = set(sys.argv[4].split(",")) if len(sys.argv) == 5 else set()
    evidence.mkdir(parents=True, exist_ok=True)
    sessions = [
        ("home-zh-80x24", "zh", 80, 24, "home"),
        ("home-en-40x24", "en", 40, 24, "home"),
        ("home-fr-120x40", "fr", 120, 40, "home"),
        ("public-port-preview-en-80x24", "en", 80, 24, "port"),
        ("users-en-80x24", "en", 80, 24, "users"),
        ("user-add-confirm-en-80x24", "en", 80, 24, "add"),
        ("user-remove-confirm-en-80x24", "en", 80, 24, "remove"),
        ("maintenance-en-80x24", "en", 80, 24, "maintenance"),
    ]
    if "matrix" in selected:
        sessions.extend(
            (f"home-{lang}-{cols}x{rows}", lang, cols, rows, "home")
            for lang in ("zh", "en", "fr", "fa", "ru", "ko")
            for cols in (40, 80, 120)
            for rows in (24, 40)
        )
        selected.remove("matrix")
        selected.add("home")
    failures = 0
    for name, lang, cols, rows, scenario in sessions:
        if selected and scenario not in selected:
            continue
        prompt = {
            "zh": "选择操作", "en": "Choose an action", "fr": "Choisissez une action",
            "fa": "یک گزینه انتخاب کنید", "ru": "Выберите действие", "ko": "작업을 선택하세요",
        }[lang].encode()
        rc, raw, screens = run_session(container, lang, cols, rows, scenario, prompt, binary)
        (evidence / f"{name}.pty.log").write_bytes(raw)
        for suffix, screen in screens.items():
            (evidence / f"{name}.{suffix}.screen.log").write_bytes(screen)
        print(f"{name}: rc={rc} bytes={len(raw)} screens={','.join(screens)}")
        if rc != 0 or not raw:
            failures += 1
    return 1 if failures else 0


def run_session(container: str, lang: str, cols: int, rows: int, scenario: str, prompt: bytes, binary: str, terminal_mode: str = "color"):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    env_args = []
    if terminal_mode == "no-color":
        env_args.extend(["-e", "NO_COLOR=1"])
    elif terminal_mode == "ascii":
        env_args.extend(["-e", "IDLELEO_ASCII=1", "-e", "NO_COLOR=1"])
    command = [
        "docker", "exec", "-it", "-e", "IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY",
        "-e", f"TERM={'dumb' if terminal_mode == 'dumb' else 'xterm-256color'}",
        *env_args, container,
    ]
    command.extend(["bash", "-lc",
        f"stty rows {rows} cols {cols}; exec {binary} --lang {lang}",
    ])
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env.pop("NO_COLOR", None)
    env.pop("IDLELEO_ASCII", None)
    if terminal_mode == "dumb":
        env["TERM"] = "dumb"
    elif terminal_mode == "no-color":
        env["NO_COLOR"] = "1"
    elif terminal_mode == "ascii":
        env["IDLELEO_ASCII"] = "1"
        env["NO_COLOR"] = "1"
    proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
    os.close(slave)
    transcript = bytearray()
    screens: dict[str, bytes] = {}

    def read_until(token: bytes, start: int = 0, timeout: float = 12.0) -> int:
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
        raise TimeoutError(f"waiting for {token!r} in {scenario}; received {len(transcript)} bytes")

    def send(line: str) -> None:
        os.write(master, (line + "\n").encode())

    def drain(timeout: float = 0.3) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            ready, _, _ = select.select([master], [], [], 0.05)
            if not ready:
                continue
            try:
                chunk = os.read(master, 8192)
            except OSError:
                break
            if not chunk:
                break
            transcript.extend(chunk)

    try:
        home_prompt_end = read_until(prompt)
        screens["home.screen"] = bytes(transcript[:home_prompt_end])
        if scenario == "home":
            send("0")
        elif scenario == "port":
            send("1")
            category_prompt_end = read_until(prompt, home_prompt_end)
            send("4")
            input_end = read_until(b"Enter 0 to cancel")
            send("9443")
            preview_start = len(transcript)
            confirm_end = read_until(b"Confirm action", input_end)
            screens["preview-confirm.screen"] = bytes(transcript[preview_start:confirm_end])
            send("0")
            category_end = read_until(prompt, confirm_end)
            send("0")
            read_until(prompt, category_end)
            send("0")
        elif scenario == "add":
            send("2")
            category_end = read_until(prompt, home_prompt_end)
            send("2")
            prompt_end = read_until(b"User email label", category_end)
            preview_start = prompt_end
            send("menu-final@idleleo")
            confirm_end = read_until("Confirm action ›".encode(), prompt_end)
            screens["confirm.screen"] = bytes(transcript[preview_start:confirm_end])
            result_start = len(transcript)
            send("1")
            result_end = read_until(b"COMMITTED", confirm_end)
            result_end = read_until(b"Target: menu-final@idleleo", result_end)
            result_end = read_until(b"Return to Users", result_end)
            result_end = read_until(prompt, result_end)
            screens["result.screen"] = bytes(transcript[result_start:result_end])
            send("0")
            category_end = read_until(prompt, result_end)
            send("0")
            home_end = read_until(prompt, category_end)
            send("0")
        elif scenario == "users":
            send("2")
            category_end = read_until(prompt, home_prompt_end)
            send("1")
            page_start = len(transcript)
            list_end = read_until(prompt, category_end)
            screens["users.screen"] = bytes(transcript[page_start:list_end])
            send("0")
            home_end = read_until(prompt, list_end)
            send("0")
        elif scenario == "remove":
            send("2")
            category_end = read_until(prompt, home_prompt_end)
            send("3")
            select_end = read_until(b"Select a user")
            send("1")
            confirm_end = read_until("Confirm action ›".encode(), select_end)
            screens["confirm.screen"] = bytes(transcript[select_end:confirm_end])
            result_start = len(transcript)
            send("1")
            result_end = read_until(b"COMMITTED", confirm_end)
            result_end = read_until(b"Target: menu-final@idleleo", result_end)
            result_end = read_until(b"Return to Users", result_end)
            result_end = read_until(prompt, result_end)
            screens["result.screen"] = bytes(transcript[result_start:result_end])
            send("0")
            category_end = read_until(prompt, result_end)
            send("0")
            home_end = read_until(prompt, category_end)
            send("0")
        elif scenario == "maintenance":
            send("6")
            category_end = read_until(prompt, home_prompt_end)
            screens["maintenance.screen"] = bytes(transcript[home_prompt_end:category_end])
            send("0")
            read_until(prompt, category_end)
            send("0")
        else:
            raise ValueError(f"unknown scenario {scenario}")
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
        drain(0.1)
        return rc, bytes(transcript), screens
    except Exception as exc:
        print(f"{scenario}: capture failed: {exc}", file=sys.stderr)
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        return 99, bytes(transcript), screens
    finally:
        os.close(master)


if __name__ == "__main__":
    raise SystemExit(main())
