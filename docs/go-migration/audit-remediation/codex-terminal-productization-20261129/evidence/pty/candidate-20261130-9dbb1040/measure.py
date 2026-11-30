import os, pty, time, select, json, hashlib, fcntl, termios, struct, tempfile, re, unicodedata
BIN="/out/idleleo3"; EVID="/evid"
ANSI=re.compile(rb'\x1b\[[0-9;?]*[A-Za-z]')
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
def fixture_uninst():
    return tempfile.mkdtemp(prefix="uninst-")
def run(name,root,lang,inputs,cols=80,rows=24,ascii=False):
    pid,fd=pty.fork()
    if pid==0:
        os.environ["TERM"]="xterm-256color"; os.environ["COLUMNS"]=str(cols); os.environ["LINES"]=str(rows)
        os.environ.pop("NO_COLOR",None)
        if ascii: os.environ["IDLELEO_ASCII"]="1"
        else: os.environ.pop("IDLELEO_ASCII",None)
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
        drain(0.4)
    drain(0.4)
    try: os.kill(pid,9)
    except ProcessLookupError: pass
    try: os.waitpid(pid,0)
    except ChildProcessError: pass
    open(os.path.join(EVID,name+".pty.log"),"wb").write(out)
    return out
def dwidth(s):
    w=0
    for ch in s:
        if unicodedata.combining(ch): continue
        w += 2 if unicodedata.east_asian_width(ch) in ('W','F') else 1
    return w
def lines_of(raw):
    return ANSI.sub(b'',raw).decode('utf-8','replace').split("\n")
def measure(name,cols):
    raw=open(os.path.join(EVID,name+".pty.log"),'rb').read()
    bad=[]
    for i,line in enumerate(lines_of(raw),1):
        w=dwidth(line.rstrip("\r"))
        if w>cols: bad.append((i,w,line))
    return bad
def nonascii(name):
    raw=open(os.path.join(EVID,name+".pty.log"),'rb').read()
    txt=ANSI.sub(b'',raw).decode('utf-8','replace')
    return [ (c,hex(ord(c))) for c in sorted(set(txt)) if ord(c)>127 ]

report=[]
langs=["zh","en","fr","fa","ru","ko"]
for lang in langs:
    n="home-%s-40x24"%lang; run(n,fixture_node(),lang,["0\n"],40,24); report.append((n,40,measure(n,40)))
for lang,cols in [("en",80),("zh",80),("ru",120)]:
    n="home-%s-%dx24"%(lang,cols); run(n,fixture_node(),lang,["0\n"],cols,24); report.append((n,cols,measure(n,cols)))
n="maintenance-ru-40x24"; run(n,fixture_node(),"ru",["6\n","0\n","0\n"],40,24); report.append((n,40,measure(n,40)))
# ASCII pages (English fallback)
for n,root,lang,inp in [
    ("ascii-home-en-80x24",fixture_node(),"en",["0\n"]),
    ("ascii-maintenance-en-80x24",fixture_node(),"en",["6\n","0\n","0\n"]),
    ("ascii-language-en-80x24",fixture_uninst(),"en",["l\n","0\n","0\n"]),
]:
    run(n,root,lang,inp,80,24,ascii=True)
print("=== WIDTH REPORT (limit per row) ===")
ok=True
for n,cols,bad in report:
    if bad:
        ok=False
        print("FAIL",n,"cols",cols)
        for i,w,line in bad[:6]: print("   line",i,"width",w,repr(line))
    else:
        print("PASS",n,"cols",cols,"max",max((dwidth(l.rstrip('\r')) for l in lines_of(open(os.path.join(EVID,n+'.pty.log'),'rb').read())),default=0))
print("=== ASCII RESIDUE ===")
for n in ["ascii-home-en-80x24","ascii-maintenance-en-80x24","ascii-language-en-80x24"]:
    res=nonascii(n)
    if res: ok=False; print("FAIL",n,res[:10])
    else: print("PASS",n,"no non-ASCII")
print("OVERALL", "PASS" if ok else "FAIL")
