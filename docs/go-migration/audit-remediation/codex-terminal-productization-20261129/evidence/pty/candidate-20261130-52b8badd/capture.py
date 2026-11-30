import os, pty, sys, time, select, json, hashlib, fcntl, termios, struct, shutil, tempfile

BIN = "/out/idleleo"
EVID = "/evid"

def write_fixture_node():
    root = tempfile.mkdtemp(prefix="node-")
    def w(rel, data, mode=0o600):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f: f.write(data)
        os.chmod(p, mode)
    cfg = b'{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},{"id":"22222222-2222-4222-8222-222222222222","email":"bob"},{"id":"33333333-3333-4333-8333-333333333333","email":"carol"}]},"streamSettings":{"network":"xhttp","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}'
    w(".idleleo-phase01-sandbox", b"I_ACCEPT_DISPOSABLE_SANDBOX", 0o600)
    w("etc/idleleo/conf/xray/config.json", cfg)
    meta = {"schemaVersion":1,"activeEngine":"xray","role":"node","tls":"Reality","transport":"xhttp",
            "runtimeConfigPath":"etc/idleleo/conf/xray/config.json",
            "runtimeSha256":hashlib.sha256(cfg).hexdigest(),
            "ownedResources":["etc/idleleo/conf/xray/config.json"],
            "updatedAt":"2026-11-30T00:00:00Z",
            "install":{"port":443}}
    w("etc/idleleo/v1/metadata.json", json.dumps(meta).encode())
    return root

def write_fixture_relay():
    root = tempfile.mkdtemp(prefix="relay-")
    def w(rel, data, mode=0o600):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f: f.write(data)
        os.chmod(p, mode)
    w(".idleleo-phase01-sandbox", b"I_ACCEPT_DISPOSABLE_SANDBOX", 0o600)
    meta = {"schemaVersion":1,"activeEngine":"xray","role":"relay","tls":"None","transport":"","runtimeConfigPath":"","runtimeSha256":"","ownedResources":[],"updatedAt":"2026-11-30T00:00:00Z"}
    w("etc/idleleo/v1/metadata.json", json.dumps(meta).encode())
    return root

def run(name, root, lang, inputs, cols=80, rows=24, env_extra=None):
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm-256color"
        os.environ["COLUMNS"] = str(cols)
        os.environ["LINES"] = str(rows)
        os.environ.pop("NO_COLOR", None)
        if env_extra: os.environ.update(env_extra)
        os.execv(BIN, [BIN, "--root", root, "--lang", lang])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    out = b""
    def drain(t=0.35):
        nonlocal out
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try: chunk = os.read(fd, 65536)
                except OSError: return
                if not chunk: return
                out += chunk
    drain(0.6)
    for line in inputs:
        try: os.write(fd, line.encode())
        except OSError: break
        drain(0.45)
    drain(0.5)
    try: os.kill(pid, 9)
    except ProcessLookupError: pass
    try: os.waitpid(pid, 0)
    except ChildProcessError: pass
    raw = os.path.join(EVID, name + ".pty.log")
    with open(raw, "wb") as f: f.write(out)
    txt = os.path.join(EVID, name + ".screen.log")
    with open(txt, "wb") as f: f.write(out)
    print("CAPTURED", name, len(out), "bytes")

uninst = tempfile.mkdtemp(prefix="uninst-")
run("home-new-guidance-zh-80x24", uninst, "zh", ["i\n", "0\n", "0\n"], 80, 24)
run("home-new-en-40x24", uninst, "en", ["0\n"], 40, 24)
run("home-relay-en-80x24", write_fixture_relay(), "en", ["2\n", "0\n", "0\n"], 80, 24)
run("language-en-80x24", uninst, "en", ["l\n", "2\n", "0\n", "0\n"], 80, 24)
run("home-healthy-node-en-80x24", write_fixture_node(), "en", ["0\n"], 80, 24)
run("users-taskbar-en-80x24", write_fixture_node(), "en", ["2\n", "1\n", "1\n", "0\n", "0\n", "0\n"], 80, 24)
