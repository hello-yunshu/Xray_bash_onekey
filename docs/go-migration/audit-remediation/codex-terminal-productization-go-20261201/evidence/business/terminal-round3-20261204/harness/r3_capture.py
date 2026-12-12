#!/usr/bin/env python3
"""Round-3 PTY harness: drive the real /bin/idleleo menu inside the disposable
container, one session per screen family, and keep the full transcript.

Usage: r3_capture.py CONTAINER OUTPUT_DIR SCENARIO

Only the disposable Phase-3 container is ever touched; the binary under test is
the frozen candidate mounted at /opt/candidate/idleleo.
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

PROMPT_TEXT = {
    "zh": "选择操作", "en": "Choose an action", "fr": "Choisissez une action",
    "fa": "یک گزینه انتخاب کنید", "ru": "Выберите действие", "ko": "작업을 선택하세요",
}
ACK = b"Confirm action"
ACK_ZH = "确认操作".encode()
DISPOSABLE = "I_ACCEPT_CONTAINER_ONLY"


class MenuPTY:
    def __init__(self, container: str, out_dir: Path, lang: str = "zh", cols: int = 80,
                 rows: int = 24, ascii_mode: bool = False, no_color: bool = False, extra: str = ""):
        self.out_dir = out_dir
        self.cols, self.rows = cols, rows
        self.prompt = (PROMPT_TEXT[lang] + " › ").encode()
        self.lang = lang
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        command = ["docker", "exec", "-it", "-e", "IDLELEO_ALLOW_SYSTEM_WRITES=" + DISPOSABLE]
        if ascii_mode:
            command += ["-e", "IDLELEO_ASCII=1", "-e", "NO_COLOR=1", "-e", "TERM=dumb"]
        elif no_color:
            command += ["-e", "NO_COLOR=1", "-e", "TERM=xterm-256color"]
        else:
            command += ["-e", "TERM=xterm-256color"]
        command += [container, "bash", "-lc",
                    f"stty rows {rows} cols {cols}; exec /opt/candidate/idleleo --lang {lang} {extra}"]
        self.proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
        os.close(slave)
        self.master = master
        self.transcript = bytearray()
        self.index = 0

    def until(self, token: bytes | None = None, timeout: float = 45.0) -> None:
        if token is None:
            token = self.prompt
        deadline = time.time() + timeout
        while time.time() < deadline:
            found = self.transcript.find(token, self.index)
            if found >= 0:
                self.index = found + len(token)
                return
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if ready:
                try:
                    block = os.read(self.master, 8192)
                except OSError:
                    break
                if not block:
                    break
                self.transcript.extend(block)
            if self.proc.poll() is not None:
                break
        raise TimeoutError(f"waiting for {token!r}; transcript bytes={len(self.transcript)}")

    def drain(self, quiet: float = 1.5, limit: float = 30.0) -> None:
        """Read until the menu stops writing, for screens whose prompt text
        changes with the ASCII fallback (no stable token to match)."""
        deadline = time.time() + limit
        last = time.time()
        while time.time() < deadline:
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if ready:
                try:
                    block = os.read(self.master, 65536)
                except OSError:
                    break
                if not block:
                    break
                self.transcript.extend(block)
                last = time.time()
            elif time.time() - last > quiet:
                return

    def send(self, value: str) -> None:
        os.write(self.master, value.encode() + b"\n")

    def save(self, name: str) -> None:
        path = self.out_dir / f"{name}.pty.log"
        path.write_bytes(self.transcript)
        print(f"captured {path.name} bytes={len(self.transcript)}")

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        os.close(self.master)


def step(m: MenuPTY, keys: str, token: bytes | None, name: str, timeout: float = 45.0) -> None:
    m.send(keys)
    m.until(token, timeout)
    m.save(name)


def scenario_home(container: str, out: Path) -> None:
    """Home page across languages, widths, ASCII and NO_COLOR."""
    for lang in ("zh", "en", "fr", "fa", "ru", "ko"):
        m = MenuPTY(container, out, lang)
        try:
            m.until()
            m.save(f"home-{lang}-80x24")
            m.send("0")
            m.until(b"", timeout=3) if False else None
        finally:
            m.close()
    for cols, rows, suffix in ((40, 24, "40x24"), (120, 40, "120x40")):
        m = MenuPTY(container, out, "zh", cols=cols, rows=rows)
        try:
            m.until()
            m.save(f"home-zh-{suffix}")
        finally:
            m.close()
    m = MenuPTY(container, out, "zh", cols=40, rows=24, ascii_mode=True)
    try:
        m.drain()
        m.save("home-ascii-40x24")
    finally:
        m.close()
    m = MenuPTY(container, out, "en", no_color=True)
    try:
        m.until()
        m.save("home-nocolor-en-80x24")
    finally:
        m.close()


def scenario_users(container: str, out: Path) -> None:
    """Users page, add-user input/confirm/result, and the remove confirm+default cancel."""
    m = MenuPTY(container, out, "en")
    try:
        m.until()
        step(m, "2", None, "users-en-80x24")
        # 2 = Add a user...: its own input frame, then the confirm frame, then the result.
        step(m, "2", b"Enter the user name", "add-user-input-en-80x24")
        step(m, "r3probe", b"Confirm action", "add-user-confirm-en-80x24")
        m.send("1")
        m.until(b"Choose an action", timeout=180)
        m.save("add-user-result-en-80x24")
        step(m, "0", None, "users-after-add-en-80x24", timeout=60)
        # 3 = Remove a user...: pick the object, then the confirm frame whose default is cancel.
        step(m, "3", b"Enter a number to continue", "remove-select-en-80x24", timeout=60)
        step(m, "1", b"Confirm action", "remove-preview-en-80x24", timeout=60)
        m.send("0")
        m.until(b"Choose an action", timeout=60)
        m.save("remove-cancel-en-80x24")
        step(m, "0", None, "users-return-en-80x24", timeout=60)
    finally:
        m.close()


def scenario_port_preview(container: str, out: Path) -> None:
    """Preview keeps the credential links behind an explicit key and can cancel."""
    preview_prompt = "Confirm › ".encode()
    m = MenuPTY(container, out, "en")
    try:
        m.until()
        step(m, "1", None, "nodes-en-80x24")
        m.send("4")
        m.until(b"public port", timeout=30)
        m.send("8443")
        m.until(preview_prompt, timeout=90)
        m.save("port-preview-en-80x24")
        # S opens the link block. The install carries no public address, so the
        # page asks for one; a documentation-range address keeps the evidence
        # dialable-looking without pointing at anything real.
        m.send("s")
        m.until(b"Public address for these links", timeout=60)
        m.send("203.0.113.10")
        m.until(preview_prompt, timeout=60)
        m.save("port-preview-links-en-80x24")
        m.send("0")
        m.until(b"Choose an action", timeout=30)
        m.save("result-cancel-en-80x24")
        step(m, "0", None, "nodes-after-cancel-en-80x24", timeout=30)
    finally:
        m.close()


def scenario_port_apply(container: str, out: Path) -> None:
    """Real public-port change in the disposable container."""
    preview_prompt = "Confirm › ".encode()
    m = MenuPTY(container, out, "en")
    try:
        m.until()
        step(m, "1", None, "nodes-before-apply-en-80x24")
        m.send("4")
        m.until(b"public port", timeout=30)
        m.send("8443")
        m.until(preview_prompt, timeout=90)
        m.save("port-preview-apply-en-80x24")
        m.send("1")
        m.until(b"Choose an action", timeout=600)
        m.save("result-apply-en-80x24")
        m.send("0")
        m.until(b"Choose an action", timeout=60)
        m.save("nodes-after-apply-en-80x24")
    finally:
        m.close()


def scenario_cert(container: str, out: Path) -> None:
    """Certificate status page and the renewal confirmation page."""
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        step(m, "4", None, "cert-menu-zh-80x24")
        m.send("1")
        m.until(b"\xe9\x80\x89\xe6\x8b\xa9\xe6\x93\x8d\xe4\xbd\x9c", timeout=60)
        m.save("cert-status-zh-80x24")
        step(m, "0", None, "cert-menu-return-zh-80x24")
    finally:
        m.close()

    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        step(m, "4", None, "cert-menu-renew-zh-80x24")
        m.send("6")
        m.until(b"\xe6\x93\x8d\xe4\xbd\x9c\xe7\xa1\xae\xe8\xae\xa4", timeout=60)
        m.save("cert-renew-confirm-zh-80x24")
        m.send("0")
        m.until(b"\xe9\x80\x89\xe6\x8b\xa9\xe6\x93\x8d\xe4\xbd\x9c", timeout=60)
        m.save("cert-renew-cancel-zh-80x24")
        step(m, "0", None, "cert-menu-return2-zh-80x24")
    finally:
        m.close()


def scenario_maintenance(container: str, out: Path) -> None:
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        step(m, "6", None, "maintenance-zh-80x24")
        step(m, "1", None, "updates-menu-zh-80x24")
        step(m, "0", None, "maintenance-return-zh-80x24")
        step(m, "0", None, "home-return-zh-80x24")
    finally:
        m.close()


def scenario_language(container: str, out: Path) -> None:
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        step(m, "L", None, "language-zh-80x24")
        step(m, "0", None, "language-cancel-zh-80x24")
    finally:
        m.close()


def scenario_port_error(container: str, out: Path) -> None:
    """A reserved port is refused by the core; the menu shows the real reason."""
    m = MenuPTY(container, out, "en")
    try:
        m.until()
        step(m, "1", None, "nodes-error-en-80x24")
        m.send("4")
        m.until(b"public port", timeout=30)
        m.send("9443")
        m.until(b"Choose an action", timeout=120)
        m.save("result-error-en-80x24")
        m.send("2")
        m.until(b"Choose an action", timeout=60)
        m.save("result-error-details-en-80x24")
        m.send("0")
        m.until(b"Choose an action", timeout=30)
    finally:
        m.close()


def scenario_home_states(container: str, out: Path) -> None:
    """Home page in states that a single container can be pushed into.

    A brand-new root is a real not-installed state; stopping the service is a
    real fault state. Both are produced by the frozen candidate, not mocked.
    """
    import subprocess

    subprocess.run(["docker", "exec", container, "mkdir", "-p", "/tmp/r3-fresh-root"], check=False)
    m = MenuPTY(container, out, "zh", extra="--root /tmp/r3-fresh-root")
    try:
        m.drain()
        m.save("home-new-zh-80x24")
    finally:
        m.close()

    subprocess.run(["docker", "exec", container, "systemctl", "stop", "xray"], check=False)
    try:
        m = MenuPTY(container, out, "zh")
        try:
            m.drain(quiet=2.0, limit=40)
            m.save("home-fault-zh-80x24")
        finally:
            m.close()
    finally:
        subprocess.run(["docker", "exec", container, "systemctl", "start", "xray"], check=False)


def scenario_port_links(container: str, out: Path) -> None:
    """The link block at 40 rows.

    At 80x24 the preview page plus the link block exceeds the terminal height, so
    the saved 24-row frame showed the preview with a scroll notice and none of the
    links -- the frame did not prove the feature it was cited for. A taller
    terminal shows the whole page in one screen.
    """
    preview_prompt = "Confirm › ".encode()
    m = MenuPTY(container, out, "en", cols=80, rows=40)
    try:
        m.until()
        m.send("1")
        m.until(b"Choose an action", timeout=60)
        m.send("4")
        m.until(b"public port", timeout=30)
        m.send("8443")
        m.until(preview_prompt, timeout=120)
        m.send("s")
        m.until(b"Public address for these links", timeout=60)
        m.send("203.0.113.10")
        # The link page owns the screen until "0" is pressed; snapshot it there,
        # not after the preview is drawn again on top of it.
        m.until(b"Return to node management", timeout=90)
        m.save("port-preview-links-en-80x40")
        m.send("0")
        m.until(preview_prompt, timeout=60)
    finally:
        m.close()


SCENARIOS = {
    "home": scenario_home,
    "home-states": scenario_home_states,
    "users": scenario_users,
    "port-preview": scenario_port_preview,
    "port-links": scenario_port_links,
    "port-apply": scenario_port_apply,
    "port-error": scenario_port_error,
    "cert": scenario_cert,
    "maintenance": scenario_maintenance,
    "language": scenario_language,
}


def main() -> int:
    if len(sys.argv) != 4 or sys.argv[3] not in SCENARIOS:
        raise SystemExit("usage: r3_capture.py CONTAINER OUT_DIR {%s}" % ",".join(SCENARIOS))
    container, output, name = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    output.mkdir(parents=True, exist_ok=True)
    SCENARIOS[name](container, output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
