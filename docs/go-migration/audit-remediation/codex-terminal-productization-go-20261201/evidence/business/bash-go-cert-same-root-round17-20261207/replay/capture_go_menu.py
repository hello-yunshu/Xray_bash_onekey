#!/usr/bin/env python3
import fcntl
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time

UUID = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
URI = re.compile(rb"vless://[^\s\x1b]+")
FIELD = re.compile(rb"(?i)(?:publickey|privatekey|shortid|spiderx)[=: ]+[^\s\x1b]+")
PROMPT = "Choose an action ›".encode()

def redact(data):
    return FIELD.sub(b"<redacted-field>", UUID.sub(b"<uuid>", URI.sub(b"vless://<redacted>", data)))

def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("status", "cleanup"):
        raise SystemExit("usage: capture_go_menu.py status|cleanup output")
    task, output = sys.argv[1:]
    os.makedirs(os.path.dirname(output), exist_ok=True)
    pid, fd = pty.fork()
    if pid == 0:
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        os.environ.update(TERM="xterm-256color", LANG="en_US.UTF-8", COLUMNS="80", LINES="24")
        os.execv("/usr/local/bin/idleleo", ["/usr/local/bin/idleleo", "--root", "/", "--lang", "en"])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    data = bytearray()
    pos = 0
    def until(marker, timeout=45):
        nonlocal pos
        deadline = time.time() + timeout
        while time.time() < deadline:
            found = data.find(marker, pos)
            if found >= 0:
                pos = found + len(marker)
                return
            ready, _, _ = select.select([fd], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if chunk:
                    data.extend(chunk)
        raise TimeoutError(f"did not observe prompt {marker!r}")
    def send(value):
        os.write(fd, value.encode() + b"\n")
    try:
        until(PROMPT, 120)
        send("4")
        until(PROMPT)
        send("1" if task == "status" else "5")
        if task == "status":
            until(b"0  Back", 60)
            send("0")
            until(PROMPT, 60)
            send("0")
            until(PROMPT, 60)
            send("0")
        else:
            until(b"0  Back", 60)
            send("0")
            until(PROMPT, 60)
            send("0")
            until(PROMPT, 60)
            send("0")
        deadline = time.time() + 20
        while time.time() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b""
                if chunk:
                    data.extend(chunk)
            done, _ = os.waitpid(pid, os.WNOHANG)
            if done:
                break
        else:
            raise TimeoutError("menu did not exit")
    except Exception as exc:
        with open(output + ".failed.log", "wb") as stream:
            stream.write(redact(bytes(data)))
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        raise SystemExit(str(exc))
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    with open(output, "wb") as stream:
        stream.write(redact(bytes(data)))
    print(f"captured task={task} bytes={len(data)}")

if __name__ == "__main__":
    main()
