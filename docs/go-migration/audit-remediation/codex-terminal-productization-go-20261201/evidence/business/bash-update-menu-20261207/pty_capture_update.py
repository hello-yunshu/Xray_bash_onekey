#!/usr/bin/env python3
import argparse
import fcntl
import hashlib
import os
import pty
import re
import select
import signal
import subprocess
import struct
import termios
import time
import uuid

UUID_RE=re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
URI_RE=re.compile(rb"vless://[^\s\x1b]+")
EMAIL_RE=re.compile(rb"[A-Za-z0-9._%+-]+@hey\.run")
def redact(data):
    return UUID_RE.sub(b"<uuid>", EMAIL_RE.sub(b"<email>", URI_RE.sub(b"vless://<redacted>", data)))

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--mode',choices=('warmup','update'),required=True)
    ap.add_argument('--name',required=True)
    ap.add_argument('--bin',default='/usr/local/bin/bash-menu-test')
    ap.add_argument('--outdir',default='/evidence/pty')
    ap.add_argument('--cols',type=int,default=80)
    ap.add_argument('--rows',type=int,default=24)
    args=ap.parse_args()
    os.makedirs(args.outdir,exist_ok=True)
    pid,fd=pty.fork()
    if pid==0:
        os.environ['TERM']='xterm-256color'; os.environ['LANG']='zh_CN.UTF-8'
        os.environ['COLUMNS']=str(args.cols); os.environ['LINES']=str(args.rows)
        os.execv(args.bin,[args.bin])
    fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',args.rows,args.cols,0,0))
    out=bytearray()
    def read_until(markers,timeout=120):
        # Match only bytes produced after this wait begins. The cumulative PTY
        # buffer contains earlier menu prompts; matching those caused inputs to
        # race ahead of the actual submenu and accidentally select other work.
        start=len(out)
        deadline=time.time()+timeout
        while time.time()<deadline:
            fresh=out[start:]
            if any(m in fresh for m in markers):
                return next(m for m in markers if m in fresh)
            ready,_,_=select.select([fd],[],[],0.1)
            if not ready: continue
            try: chunk=os.read(fd,65536)
            except OSError: break
            if not chunk: break
            out.extend(chunk)
        raise TimeoutError('did not observe expected PTY marker(s): '+repr(markers))
    def send(line):
        os.write(fd,line.encode()+b'\n')
    def drain_until_exit(timeout=20):
        deadline=time.time()+timeout
        while time.time()<deadline:
            ready,_,_=select.select([fd],[],[],0.1)
            if ready:
                try: chunk=os.read(fd,65536)
                except OSError: chunk=b''
                if chunk: out.extend(chunk)
            got,status=os.waitpid(pid,os.WNOHANG)
            if got: return status
        os.kill(pid,signal.SIGKILL)
        os.waitpid(pid,0)
        raise TimeoutError('menu did not exit after explicit 0')
    result={'mode':args.mode,'decision':'none'}
    tracked=(
        '/etc/idleleo/install.sh',
        '/etc/idleleo/scripts/auto_update.sh',
        '/etc/idleleo/scripts/ssl_update.sh',
        '/usr/local/bin/xray',
        '/etc/idleleo/conf/install_config.json',
        '/etc/idleleo/conf/xray/config.json',
        '/etc/systemd/system/xray.service',
        '/var/spool/cron/crontabs/root',
    )
    def snapshot():
        return subprocess.check_output(['sha256sum',*tracked],text=True)
    def save_config(label):
        with open('/etc/idleleo/conf/install_config.json','rb') as source:
            digest=hashlib.sha256(source.read()).hexdigest()
        with open(f'/evidence/logs/install-config-sha256-{label}.txt','w',encoding='ascii') as f:
            f.write(digest+'\n')
    try:
        read_until(["请输入选项:".encode()],180)
        if args.mode=='warmup':
            send('0'); drain_until_exit()
        else:
            # Capture from the same live application process, after its real
            # startup/reconciliation has completed and before the user action.
            result['hashesBefore']=snapshot()
            save_config('before')
            send('5'); read_until(["请输入选项:".encode()],30)
            send('2')
            branch=read_until(["不执行降级".encode(),"是否更新".encode()],90)
            if branch=="是否更新".encode():
                result['decision']='prompted-decline'
                send('N')
            else:
                result['decision']='refused-downgrade'
            # menu_action execs the shell again; wait for its fresh main menu.
            read_until(["请输入选项:".encode()],120)
            result['hashesAfter']=snapshot()
            save_config('after')
            send('0'); drain_until_exit()
    finally:
        try: os.close(fd)
        except OSError: pass
    data=redact(bytes(out))
    for ext in ('.pty.log','.screen.log'):
        with open(os.path.join(args.outdir,args.name+ext),'wb') as f: f.write(data)
    with open(os.path.join(args.outdir,args.name+'.json'),'w',encoding='utf-8') as f:
        import json; json.dump(result,f,ensure_ascii=False,indent=2); f.write('\n')
    if args.mode=='update':
        with open(os.path.join('/evidence/logs','hashes-before.txt'),'w',encoding='utf-8') as f: f.write(result['hashesBefore'])
        with open(os.path.join('/evidence/logs','hashes-after.txt'),'w',encoding='utf-8') as f: f.write(result['hashesAfter'])
    print('CAPTURED',args.name,'mode='+args.mode,'decision='+result['decision'],'bytes='+str(len(data)))
if __name__=='__main__': main()
