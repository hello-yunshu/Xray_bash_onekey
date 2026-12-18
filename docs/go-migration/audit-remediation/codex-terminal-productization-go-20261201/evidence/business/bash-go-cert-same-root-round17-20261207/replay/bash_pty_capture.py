#!/usr/bin/env python3
import argparse, fcntl, os, pty, re, select, signal, struct, termios, time

UUID_RE=re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
URI_RE=re.compile(rb"vless://[^\s\x1b]+")
KEY_RE=re.compile(rb"(?i)(?:publickey|privatekey|shortid|spiderx)[=: ]+[^\s\x1b]+")
def redact(b): return KEY_RE.sub(b"<redacted-field>",UUID_RE.sub(b"<uuid>",URI_RE.sub(b"vless://<redacted>",b)))

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--side',choices=('bash','go'),required=True); ap.add_argument('--out',required=True)
    a=ap.parse_args(); os.makedirs(os.path.dirname(a.out),exist_ok=True)
    command=['/usr/local/bin/bash-menu-test'] if a.side=='bash' else ['/usr/local/bin/idleleo','--root','/','--lang','zh']
    pid,fd=pty.fork()
    if pid==0:
        fcntl.ioctl(0,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
        os.environ.update(TERM='xterm-256color',LANG='zh_CN.UTF-8',COLUMNS='80',LINES='24')
        os.execv(command[0],command)
    fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0)); out=bytearray(); pos=0
    def wait(mark,timeout=45):
        nonlocal pos
        end=time.time()+timeout
        while time.time()<end:
            found=out.find(mark,pos)
            if found>=0: pos=found+len(mark); return
            ready,_,_=select.select([fd],[],[],0.1)
            if ready:
                try: b=os.read(fd,65536)
                except OSError: break
                if b: out.extend(b)
        raise TimeoutError(repr(mark))
    def send(value): os.write(fd,value.encode()+b'\n')
    try:
        wait(('请输入选项:' if a.side=='bash' else '选择操作 ›').encode(),180)
        if a.side=='bash':
            flow=[('请输入选项:'.encode(),'4'),('请输入选项:'.encode(),'2'),('请输入选项:'.encode(),'1'),('回到菜单'.encode(),'\n'),('请输入选项:'.encode(),'0'),('请输入选项:'.encode(),'0'),('请输入选项:'.encode(),'0')]
            for i,(marker,value) in enumerate(flow):
                if i: wait(marker)
                send(value)
        else:
            send('0')
        end=time.time()+20
        while time.time()<end:
            ready,_,_=select.select([fd],[],[],0.1)
            if ready:
                try: b=os.read(fd,65536)
                except OSError: b=b''
                if b: out.extend(b)
            got,_=os.waitpid(pid,os.WNOHANG)
            if got: break
        else: raise TimeoutError('menu failed to exit')
    except Exception:
        with open(a.out+'.failed.log','wb') as f: f.write(redact(bytes(out)))
        try: os.kill(pid,signal.SIGTERM)
        except ProcessLookupError: pass
        raise
    finally:
        try: os.close(fd)
        except OSError: pass
    with open(a.out,'wb') as f: f.write(redact(bytes(out)))
    print(f'capture={a.side} bytes={len(out)}')
if __name__=='__main__': main()
