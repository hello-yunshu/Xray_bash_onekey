import os
import pty
import re
import select
import signal
import sys
import time

LOG = "/tmp/bash-install2.log"
TIMEOUT = 480.0
ESC = chr(27)
BEL = chr(7)
ANSI = re.compile(ESC + r"\[[0-9;?]*[A-Za-z]|" + ESC + r"\][^" + BEL + r"]*" + BEL)

RESPONSES = [
    ("是否仍要设置此域名", "y\n"),
    ("请输入一个域名", "www.bing.com\n"),
    ("请输入端口", "\n"),
    ("是否需要", "\n"),
    ("[Y/N]", "\n"),
    ("[Y/", "\n"),
    ("请确认", "\n"),
    ("请输入", "\n"),
    ("按回车", "\n"),
]

pid, fd = pty.fork()
if pid == 0:
    os.environ["https_proxy"] = "http://10.0.2.2:18082"
    os.environ["http_proxy"] = "http://10.0.2.2:18082"
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    os.execv("/bin/bash", ["/bin/bash", "/tmp/install.sh", "-2"])

import fcntl
import struct
import termios

fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))

buf = b""
start = time.time()
last_send = time.time()
log = open(LOG, "wb", buffering=0)
while True:
    if time.time() - start > TIMEOUT:
        os.kill(pid, signal.SIGTERM)
        break
    r, _, _ = select.select([fd], [], [], 1.0)
    if fd in r:
        try:
            chunk = os.read(fd, 8192)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        log.write(chunk)
        text = ANSI.sub("", buf.decode("utf-8", "replace"))
        tail = text[-1500:]
        replied = False
        for pattern, reply in RESPONSES:
            if pattern in tail:
                os.write(fd, reply.encode())
                time.sleep(0.2)
                buf = b""
                last_send = time.time()
                replied = True
                break
        if replied:
            continue
    if time.time() - last_send > 20:
        try:
            os.write(fd, b"\n")
        except OSError:
            break
        last_send = time.time()
    done, status = os.waitpid(pid, os.WNOHANG)
    if done == pid:
        break

try:
    _, status = os.waitpid(pid, 0)
except ChildProcessError:
    status = 0
log.close()
text = ANSI.sub("", open(LOG, "r", errors="replace").read())
print("exit=%d" % (status >> 8 if status else 0))
print("tail:")
print("\n".join(text.splitlines()[-80:]))
