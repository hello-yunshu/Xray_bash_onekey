#!/usr/bin/env python3
from __future__ import annotations
import fcntl, os, pty, select, struct, subprocess, sys, termios, time
from pathlib import Path

PROMPT=b"Choose an action"
CONFIRM=b"Confirm action"

def session(container:str, out:Path, mode:str, cols=120, rows=40):
    master,slave=pty.openpty()
    fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",rows,cols,0,0))
    cmd=["docker","exec","-it","-e","TERM=xterm-256color",container,"bash","-lc",
         f"stty rows {rows} cols {cols}; exec /opt/idleleo/bin/idleleo --lang en"]
    proc=subprocess.Popen(cmd,stdin=slave,stdout=slave,stderr=slave,close_fds=True)
    os.close(slave)
    tx=bytearray(); screens={}
    def pump(deadline):
        while time.time()<deadline:
            ready,_,_=select.select([master],[],[],0.1)
            if ready:
                try: chunk=os.read(master,65536)
                except OSError: chunk=b""
                if not chunk: return False
                tx.extend(chunk)
            if proc.poll() is not None: return False
        return False
    def until(token,start=0,timeout=90):
        end=time.time()+timeout
        while time.time()<end:
            pos=tx.find(token,start)
            if pos>=0: return pos+len(token)
            pump(min(end,time.time()+0.2))
            if proc.poll() is not None and tx.find(token,start)<0: break
        raise TimeoutError(f"{mode}: {token!r} not found from {start}; bytes={len(tx)}; tail={bytes(tx[-800:])!r}")
    def send(s): os.write(master,(s+"\n").encode())
    def save():
        (out/f"round109-{mode}.pty.log").write_bytes(tx)
        for name,data in screens.items(): (out/f"round109-{mode}.{name}.screen.log").write_bytes(data)
    try:
        home=until(PROMPT); screens["01-home"]=bytes(tx[:home]); send("6")
        maint=until(PROMPT,home); screens["02-maintenance"]=bytes(tx[home:maint]); send("1")
        updates=until(PROMPT,maint); screens["03-updates"]=bytes(tx[maint:updates])
        choice={"status":"1","check":"2","apply-cancel":"3","apply-confirm":"3","apply-success-1093":"3","check-available-1094":"2","status-final":"1","apply-uptodate":"3"}[mode]
        send(choice)
        if mode in ("status","check","apply-uptodate") or mode.startswith("status-") or mode.startswith("check-"):
            result=until(PROMPT,updates,150); screens["04-result"]=bytes(tx[updates:result])
        else:
            confirm=until(CONFIRM,updates,150); screens["04-confirm"]=bytes(tx[updates:confirm])
            send("0" if mode=="apply-cancel" else "1")
            result=until(PROMPT,confirm,180); screens["05-result"]=bytes(tx[confirm:result])
        send("0"); time.sleep(0.3); send("0"); time.sleep(0.3); send("0")
        deadline=time.time()+20
        while proc.poll() is None and time.time()<deadline: pump(time.time()+0.2)
        if proc.poll() is None:
            # The product result has already been captured; cleanup navigation
            # can be nondeterministic under docker exec PTY echo timing.
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill()
        rc=proc.wait(); save(); print(f"{mode}: rc={rc} bytes={len(tx)} result_end={result}",flush=True)
    except Exception:
        if proc.poll() is None: proc.kill()
        proc.wait(); save(); raise
    finally:
        os.close(master)

if __name__=="__main__":
    out=Path(sys.argv[1]); out.mkdir(parents=True,exist_ok=True)
    for mode in sys.argv[2:]: session(sys.argv[1] if False else "r109-update-e2e",out,mode)
