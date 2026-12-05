import os, pty, time, select, json, hashlib, fcntl, termios, struct, tempfile, re
BIN="/out/idleleo2"; EVID="/evid"
def wfile(root,rel,data,mode=0o600):
    p=os.path.join(root,rel); os.makedirs(os.path.dirname(p),exist_ok=True)
    open(p,"wb").write(data if isinstance(data,bytes) else data.encode()); os.chmod(p,mode)
def fixture_node():
    root=tempfile.mkdtemp(prefix="node-")
    cfg=b'{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},{"id":"22222222-2222-4222-8222-222222222222","email":"bob"},{"id":"33333333-3333-4333-8333-333333333333","email":"carol"}]},"streamSettings":{"network":"xhttp","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}'
    wfile(root,".idleleo-phase01-sandbox",b"I_ACCEPT_DISPOSABLE_SANDBOX")
    wfile(root,"etc/idleleo/conf/xray/config.json",cfg)
    meta={"schemaVersion":1,"activeEngine":"xray","role":"node","tls":"Reality","transport":"xhttp","runtimeConfigPath":"etc/idleleo/conf/xray/config.json","runtimeSha256":hashlib.sha256(cfg).hexdigest(),"ownedResources":["etc/idleleo/conf/xray/config.json"],"updatedAt":"2026-11-30T00:00:00Z","install":{"port":443}}
    wfile(root,"etc/idleleo/v1/metadata.json",json.dumps(meta)); return root
def fixture_relay():
    root=tempfile.mkdtemp(prefix="relay-")
    wfile(root,".idleleo-phase01-sandbox",b"I_ACCEPT_DISPOSABLE_SANDBOX")
    wfile(root,"etc/idleleo/v1/metadata.json",json.dumps({"schemaVersion":1,"activeEngine":"xray","role":"relay","tls":"None","transport":"","runtimeConfigPath":"","runtimeSha256":"","ownedResources":[],"updatedAt":"2026-11-30T00:00:00Z"})); return root
def fixture_legacy():
    root=tempfile.mkdtemp(prefix="legacy-")
    wfile(root,".idleleo-phase01-sandbox",b"I_ACCEPT_DISPOSABLE_SANDBOX")
    wfile(root,"etc/idleleo/conf/install_config.json",'{"shell_version":"3.3.6","xray_version":"25.0","port":443,"role":"node","tls":"Reality"}',0o700)
    wfile(root,"usr/bin/idleleo","#!/bin/sh\n",0o700); wfile(root,"etc/idleleo/install.sh","#!/bin/sh\n",0o700); return root
UUID_RE=re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
def run(name,root,lang,inputs,cols=80,rows=24,redact_uuid=False):
    pid,fd=pty.fork()
    if pid==0:
        os.environ["TERM"]="xterm-256color"; os.environ["COLUMNS"]=str(cols); os.environ["LINES"]=str(rows); os.environ.pop("NO_COLOR",None)
        os.execv(BIN,[BIN,"--root",root,"--lang",lang])
    fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack("HHHH",rows,cols,0,0)); out=b""
    def drain(t):
        nonlocal out
        end=time.time()+t
        while time.time()<end:
            r,_,_=select.select([fd],[],[],0.05)
            if r:
                try: chunk=os.read(fd,65536)
                except OSError: return
                if not chunk: return
                out+=chunk
    drain(0.6)
    for line in inputs:
        try: os.write(fd,line.encode())
        except OSError: break
        drain(0.45)
    drain(0.5)
    try: os.kill(pid,9)
    except ProcessLookupError: pass
    try: os.waitpid(pid,0)
    except ChildProcessError: pass
    if redact_uuid: out=UUID_RE.sub(b"<uuid>",out)
    open(os.path.join(EVID,name+".pty.log"),"wb").write(out)
    open(os.path.join(EVID,name+".screen.log"),"wb").write(out)
    print("CAPTURED",name,len(out))
uninst=tempfile.mkdtemp(prefix="uninst-")
run("home-new-guidance-zh-80x24",uninst,"zh",["i\n","0\n","0\n"])
run("home-new-en-40x24",uninst,"en",["0\n"],40,24)
run("home-legacy-en-80x24",fixture_legacy(),"en",["0\n"])
run("home-relay-en-80x24",fixture_relay(),"en",["2\n","0\n","0\n"])
run("language-en-80x24",uninst,"en",["l\n","2\n","0\n","0\n"])
run("home-healthy-node-en-80x24",fixture_node(),"en",["0\n"])
run("users-taskbar-en-80x24",fixture_node(),"en",["2\n","1\n","1\n","0\n","0\n","0\n"])
run("users-uuid-cancel-en-80x24",fixture_node(),"en",["2\n","1\n","1\n","u\n","0\n","0\n","0\n","0\n"],redact_uuid=True)
