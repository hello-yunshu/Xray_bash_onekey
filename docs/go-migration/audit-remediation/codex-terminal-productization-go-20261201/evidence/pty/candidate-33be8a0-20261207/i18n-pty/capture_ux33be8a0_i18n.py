#!/usr/bin/env python3
import fcntl, json, os, pty, select, struct, subprocess, sys, termios, time
from pathlib import Path
langs=('zh','en','fr','fa','ru','ko')
rootdir=Path('/home/ubuntu/xray-go-work/d2-14-round21/evidence/ux-71b-commit-33be8a0/i18n-pty')
rootdir.mkdir(parents=True,exist_ok=True)
catalog=json.load(open('/home/ubuntu/xray-go-work/d2-14-round21/full-src-71b-ui/internal/i18n/catalog.json',encoding='utf-8'))['messages']
def tr(key,lang): return catalog[key]['translations'][lang]
results=[]
for lang in langs:
    master,slave=pty.openpty(); fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
    sandbox=f'/tmp/ux33-langs/{lang}'
    cmd=['docker','exec','-it','-e','IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY','-e','TERM=xterm-256color','idleleo-r4f','bash','-lc',f'stty rows 24 cols 80; exec /tmp/idleleo-ux-33be8a0 --root {sandbox} --lang {lang}']
    env=os.environ.copy(); env['TERM']='xterm-256color'
    proc=subprocess.Popen(cmd,stdin=slave,stdout=slave,stderr=slave,env=env,close_fds=True); os.close(slave)
    raw=bytearray()
    def until(token,start=0):
        deadline=time.time()+15
        while time.time()<deadline:
            pos=raw.find(token.encode('utf-8'),start)
            if pos>=0: return pos+len(token.encode('utf-8'))
            ready,_,_=select.select([master],[],[],0.1)
            if ready:
                try: chunk=os.read(master,8192)
                except OSError: break
                if not chunk: break
                raw.extend(chunk)
            if proc.poll() is not None: break
        raise TimeoutError(f'{lang}: waiting for {token!r}, bytes={len(raw)}')
    def send(s): os.write(master,(s+'\n').encode())
    rc=99; error=''
    try:
        p=tr('menu.prompt',lang); end=until(p)
        send('6'); end=until(p,end)
        send('2'); end=until(p,end)
        send('1'); end=until(tr('menu.component.channel.prompt',lang),end)
        send(f'https://updates.example.invalid/{lang}.json')
        end=until(tr('menu.confirm.heading',lang),end)
        send('1'); end=until(tr('menu.component.channel.saved',lang),end)
        end=until(p,end); send('0'); end=until(p,end); send('0'); end=until(p,end); send('0'); end=until(p,end); send('0')
        deadline=time.time()+10
        while proc.poll() is None and time.time()<deadline:
            ready,_,_=select.select([master],[],[],0.1)
            if ready:
                try: chunk=os.read(master,8192)
                except OSError: break
                if not chunk: break
                raw.extend(chunk)
        if proc.poll() is None: proc.kill()
        rc=proc.wait()
    except Exception as e:
        error=str(e)
        if proc.poll() is None: proc.kill()
        rc=proc.wait()
    finally: os.close(master)
    (rootdir/f'{lang}.pty.log').write_bytes(raw)
    (rootdir/f'{lang}.rc').write_text(str(rc)+'\n')
    saved=(tr('menu.component.channel.saved',lang).encode('utf-8') in raw)
    results.append({'lang':lang,'columns':80,'rows':24,'rc':rc,'savedLocalizedResult':saved,'bytes':len(raw),'error':error})
(rootdir/'summary.json').write_text(json.dumps(results,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(results,ensure_ascii=False))
if any(r['rc']!=0 or not r['savedLocalizedResult'] for r in results): raise SystemExit(1)
