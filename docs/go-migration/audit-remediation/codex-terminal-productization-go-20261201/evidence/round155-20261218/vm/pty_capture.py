import os, pty, sys, time, fcntl, termios, struct

binary = "/tmp/idleleo"
lang = sys.argv[1]
root = "/"
pid, fd = os.forkpty()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execv(binary, [binary, "--root", root, "--lang", lang])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
time.sleep(0.6)
os.write(fd, b"0\n")
time.sleep(0.9)
os.write(fd, b"0\n")
out = b""
deadline = time.time() + 12
while time.time() < deadline:
    try:
        chunk = os.read(fd, 65536)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
sys.stdout.buffer.write(out)
sys.stdout.buffer.flush()
