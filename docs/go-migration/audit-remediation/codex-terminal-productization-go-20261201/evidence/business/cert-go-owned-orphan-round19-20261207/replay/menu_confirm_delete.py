#!/usr/bin/env python3
import fcntl, hashlib, json, os, pty, select, signal, struct, subprocess, sys, termios, time

E=os.environ.get('EVIDENCE_DIR','/evidence')
ORPHAN='/etc/idleleo/cert/round19-orphan'
CERT=ORPHAN+'/fullchain.pem'
KEY=ORPHAN+'/key.pem'
MARKER=ORPHAN+'/.managed-by-idleleo'
PROMPT=b'Choose an action'

def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(65536),b''): h.update(chunk)
    return h.hexdigest()

def preconfirm():
    required=[CERT,KEY,MARKER]
    if not all(os.path.isfile(p) for p in required): raise RuntimeError('expected issued pair and manager-created marker missing')
    marker=open(MARKER,'r',encoding='utf-8').read()
    sums={CERT:sha(CERT),KEY:sha(KEY)}
    for p,d in sums.items():
        rel=os.path.basename(p)
        if ('file='+rel+'\ttype=regular\tsha256='+d) not in marker: raise RuntimeError('marker does not bind '+rel)
    for cfg in ['/etc/idleleo/conf/xray/config.json','/etc/nginx/sites-enabled/default']:
        raw=open(cfg,'r',encoding='utf-8').read()
        if ORPHAN in raw or CERT in raw or KEY in raw: raise RuntimeError('orphan referenced by '+cfg)
    for unit in ['xray','nginx']:
        if subprocess.run(['systemctl','is-active','--quiet',unit]).returncode: raise RuntimeError(unit+' is not active')
    direct=subprocess.run(['curl','--fail','--silent','--show-error','--cacert','/etc/idleleo/cert/qa-ca.crt','--resolve','cert-qa.invalid:9443:127.0.0.1','-o','/dev/null','-w','%{http_code}','https://cert-qa.invalid:9443/'],capture_output=True,text=True)
    proxied=subprocess.run(['curl','--fail','--silent','--show-error','--proxy','socks5h://127.0.0.1:10809','-o','/dev/null','-w','%{http_code}','http://127.0.0.1:8080/'],capture_output=True,text=True)
    if direct.returncode or direct.stdout.strip()!='200': raise RuntimeError('direct TLS baseline failed')
    if proxied.returncode or proxied.stdout.strip()!='200': raise RuntimeError('Xray client baseline failed')
    os.makedirs('/tmp/round19-orphan-backup',exist_ok=True)
    subprocess.run(['cp','-a',ORPHAN,'/tmp/round19-orphan-backup/round19-orphan'],check=True)
    backup=subprocess.run(['tar','-C','/tmp/round19-orphan-backup','-cpf','/tmp/round19-orphan-backup.tar','round19-orphan'],check=True)
    report={
      'certSha256':sums[CERT],'keySha256':sums[KEY],'markerSha256':sha(MARKER),
      'markerListsExactPair':True,'xrayReference':False,'nginxReference':False,
      'xrayActive':True,'nginxActive':True,'directTLSHTTP':200,'xrayClientHTTP':200,
      'ephemeralBackup':'/tmp/round19-orphan-backup.tar (container-local; not copied to evidence)',
      'backupCommandExit':backup.returncode
    }
    with open(E+'/logs/pre-confirm-checks.json','w') as f: json.dump(report,f,indent=2); f.write('\n')

def main():
    out=E+'/pty/go-cert-cleanup-delete.pty.log'
    pid,fd=pty.fork()
    if pid==0:
        fcntl.ioctl(0,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
        os.environ.update(TERM='xterm-256color',LANG='en_US.UTF-8',COLUMNS='80',LINES='24')
        os.execv('/usr/local/bin/idleleo',['/usr/local/bin/idleleo','--root','/','--lang','en'])
    fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
    data=bytearray(); pos=0
    def until(marker,timeout=60):
        nonlocal pos
        deadline=time.time()+timeout
        while time.time()<deadline:
            idx=data.find(marker,pos)
            if idx>=0: pos=idx+len(marker); return
            ready,_,_=select.select([fd],[],[],0.1)
            if ready:
                try: chunk=os.read(fd,65536)
                except OSError: break
                if chunk: data.extend(chunk)
        raise TimeoutError('expected marker not observed: '+repr(marker))
    def send(value): os.write(fd,value.encode()+b'\n')
    try:
        until(PROMPT,120); send('4')
        until(PROMPT); send('5')
        until(b'Confirm action',60)
        if b'/etc/idleleo/cert/round19-orphan' not in data: raise RuntimeError('preview did not display the exact orphan target')
        if b'remove 1 item' not in data: raise RuntimeError('preview did not report exactly one removal')
        preconfirm()
        # `1` is the displayed Continue action; default-No is displayed beside it.
        send('1')
        until(b'Certificate cleanup finished: removed 1 item(s)',90)
        with open(out,'wb') as f: f.write(data)
        # cleanup result page uses 0 to return, then 0 to parent and 0 to exit.
        send('0'); until(PROMPT,60); send('0'); until(PROMPT,60); send('0')
        deadline=time.time()+15
        while time.time()<deadline:
            done,_=os.waitpid(pid,os.WNOHANG)
            if done: break
            ready,_,_=select.select([fd],[],[],0.1)
            if ready:
                try: chunk=os.read(fd,65536)
                except OSError: chunk=b''
                if chunk: data.extend(chunk)
        else: raise TimeoutError('menu did not exit')
        with open(out,'wb') as f: f.write(data)
        print('menu_delete_confirmed=1; capture_bytes=%d'%len(data))
    except Exception as e:
        with open(out+'.failed.log','wb') as f: f.write(data)
        try: os.kill(pid,signal.SIGTERM)
        except ProcessLookupError: pass
        raise
    finally:
        try: os.close(fd)
        except OSError: pass
if __name__=='__main__': main()
