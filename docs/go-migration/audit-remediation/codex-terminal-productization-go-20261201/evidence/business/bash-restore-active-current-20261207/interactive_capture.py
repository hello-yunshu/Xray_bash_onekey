#!/usr/bin/env python3
import argparse, fcntl, os, pty, re, select, signal, struct, termios, time
UUID_RE=re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
URI_RE=re.compile(rb"vless://[^\s\x1b]+")
EMAIL_RE=re.compile(rb"[A-Za-z0-9._%+-]+@hey\.run")
def redact(b): return UUID_RE.sub(b"<uuid>",EMAIL_RE.sub(b"<email>",URI_RE.sub(b"vless://<redacted>",b)))
def flow(name):
    main="请输入选项:".encode()
    submenu="请输入选项:".encode()
    pause="回到菜单".encode()
    if name=='backup-create':
        return [(main,'7'),(submenu,'1'),("请输入备份名称".encode(),'qa-restore'),("备份 成功".encode(),None),(pause,'\n'),(submenu,'0'),(main,'0')]
    if name=='service-stop':
        return [(main,'4'),(submenu,'1'),(submenu,'3'),(pause,'\n'),(submenu,'0'),(submenu,'0'),(main,'0')]
    if name in ('backup-restore-stopped','backup-restore-active'):
        return [(main,'7'),(submenu,'2'),("将用最新备份覆盖当前配置与程序".encode(),'y'),("恢复 成功".encode(),None),(pause,'\n'),(submenu,'0'),(main,'0')]
    if name=='service-start-after-restore':
        return [(main,'4'),(submenu,'1'),(submenu,'2'),(pause,'\n'),(submenu,'0'),(submenu,'0'),(main,'0')]
    raise ValueError(name)
def mainfn():
    ap=argparse.ArgumentParser();ap.add_argument('--name',required=True);ap.add_argument('--bin',default='/usr/local/bin/bash-menu-test');ap.add_argument('--outdir',default='/evidence/pty');ap.add_argument('--cols',type=int,default=80);ap.add_argument('--rows',type=int,default=24);a=ap.parse_args()
    os.makedirs(a.outdir,exist_ok=True);pid,fd=pty.fork()
    if pid==0:
        os.environ['TERM']='xterm-256color';os.environ['LANG']='zh_CN.UTF-8';os.environ['COLUMNS']=str(a.cols);os.environ['LINES']=str(a.rows);os.execv(a.bin,[a.bin])
    fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',a.rows,a.cols,0,0));out=bytearray()
    pos=0
    def wait(marker,timeout=30):
        nonlocal pos
        end=time.time()+timeout
        while time.time()<end:
            found=out.find(marker,pos)
            if found>=0:
                pos=found+len(marker)
                return
            ready,_,_=select.select([fd],[],[],.1)
            if ready:
                try:c=os.read(fd,65536)
                except OSError:break
                if c:out.extend(c)
        raise TimeoutError('PTY marker not observed: '+repr(marker))
    try:
        wait("请输入选项:".encode(),180)
        for i,(marker,value) in enumerate(flow(a.name)):
            if i>0:
                # wait() matches only output produced since the preceding input.
                wait(marker,60)
            if value is not None:
                os.write(fd,value.encode()+b'\n')
        end=time.time()+20
        while time.time()<end:
            ready,_,_=select.select([fd],[],[],.1)
            if ready:
                try:c=os.read(fd,65536)
                except OSError:c=b''
                if c:out.extend(c)
            got,status=os.waitpid(pid,os.WNOHANG)
            if got:break
        else: raise TimeoutError('menu did not exit after final choice')
    except Exception:
        data=redact(bytes(out))
        with open(os.path.join(a.outdir,a.name+'.failed.pty.log'),'wb') as f:f.write(data)
        try: os.kill(pid,signal.SIGTERM)
        except ProcessLookupError: pass
        raise
    finally:
        try:os.close(fd)
        except OSError:pass
    data=redact(bytes(out))
    for ext in ('.pty.log','.screen.log'):
        with open(os.path.join(a.outdir,a.name+ext),'wb') as f:f.write(data)
    print('CAPTURED',a.name,'bytes='+str(len(data)))
if __name__=='__main__':mainfn()
