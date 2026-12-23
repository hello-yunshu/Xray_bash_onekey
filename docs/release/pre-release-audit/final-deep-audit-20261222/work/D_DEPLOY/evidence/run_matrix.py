#!/usr/bin/env python3
# D_DEPLOY 审计驱动：mode/transport 组合矩阵 + 结构校验 + share 解析 + nginx -t 包装校验。
import json, os, shutil, subprocess, tempfile, urllib.parse, pathlib

BIN = "/tmp/idleleo-audit-d"
SB = "/tmp/idleleo-d-sb"
EV = pathlib.Path("/tmp/idleleo-d-evidence")
MAT, NGX, NEG = EV/"matrix", EV/"nginx", EV/"negative"

REALITY = ["raw", "ws", "grpc", "xhttp", "ws+xhttp", "ws+grpc+xhttp"]
TLS = ["ws", "grpc", "xhttp", "ws+xhttp", "ws+grpc+xhttp"]
COMBOS = []
for t in REALITY:
    COMBOS.append((f"R-{t.replace('+','-')}", "reality", t,
        ["--server-names","www.example.com","--target","www.example.com:443"]))
for t in REALITY:
    COMBOS.append((f"RN-{t.replace('+','-')}", "reality-nginx", t,
        ["--server-names","www.example.com"]))
COMBOS += [("RB-primary","reality-balance","raw",
    ["--role","primary","--server-names","www.example.com","--backend","127.0.0.1:9443"]),
    ("RB-secondary","reality-balance","raw",
    ["--role","secondary","--server-names","www.example.com"])]
for t in TLS:
    COMBOS.append((f"T-{t.replace('+','-')}", "tls", t, ["--domain","www.example.com"]))
for t in TLS:
    COMBOS.append((f"N-{t.replace('+','-')}", "none", t, []))

def run_generate(cid, mode, transport, extra):
    root = os.path.join(SB, cid); shutil.rmtree(root, ignore_errors=True); os.makedirs(root)
    od = MAT/cid; shutil.rmtree(od, ignore_errors=True); od.mkdir(parents=True)
    args = [BIN,"--root",root,"xray","generate","--mode",mode,"--transport",transport]+extra+[
        "--out",str(od/"config.json"),"--nginx-out",str(od/"nginx.conf"),
        "--fragments-out",str(od/"frags"),"--json"]
    p = subprocess.run(args, capture_output=True, text=True, timeout=60)
    return p, root, od

def check_config(cfg, g):
    out=[]; inb=cfg.get("inbounds",[]); out.append(("inbounds_present",len(inb)>=1)); uuid=g.get("uuid","")
    for i,ib in enumerate(inb):
        ss=ib.get("streamSettings",{}); net=ss.get("network"); sec=ss.get("security")
        cl=ib.get("settings",{}).get("clients",[])
        out.append((f"ib{i}:protocol=vless", ib.get("protocol")=="vless"))
        out.append((f"ib{i}:network={net}", net in ("raw","ws","grpc","xhttp")))
        out.append((f"ib{i}:security={sec}", sec in ("reality","none")))
        out.append((f"ib{i}:uuid_match", bool(cl) and cl[0].get("id")==uuid))
        out.append((f"ib{i}:port_listen", isinstance(ib.get("port"),int) and 1<=ib["port"]<=65535 and ib.get("listen") in ("0.0.0.0","127.0.0.1")))
        if sec=="reality":
            rs=ss.get("realitySettings",{})
            out += [(f"ib{i}:reality_target",bool(rs.get("target"))),(f"ib{i}:reality_serverNames",bool(rs.get("serverNames"))),
                    (f"ib{i}:reality_privateKey",bool(rs.get("privateKey"))),(f"ib{i}:reality_shortIds",isinstance(rs.get("shortIds"),list))]
    tags=[ib.get("tag") for ib in inb]; rules=cfg.get("routing",{}).get("rules",[])
    if rules: out.append(("routing_inboundTags_match", rules[0].get("inboundTag")==tags))
    return out

def check_uri(uri, net, sec):
    out=[("uri_scheme_vless", uri.startswith("vless://"))]
    if not uri.startswith("vless://"): return out
    u=urllib.parse.urlparse(uri); q=urllib.parse.parse_qs(u.query)
    out.append(("uri_user_uuid",bool(u.username))); out.append(("uri_host_port",bool(u.hostname) and bool(u.port)))
    if sec=="reality" or net=="raw":
        out.append(("reality_pbk","pbk" in q and bool(q["pbk"][0]))); out.append(("reality_sni","sni" in q and bool(q["sni"][0]))); out.append(("reality_sid","sid" in q))
    if net=="ws": out += [("ws_path","path" in q),("ws_host","host" in q)]
    elif net=="grpc": out.append(("grpc_serviceName","serviceName" in q))
    elif net=="xhttp": out += [("xhttp_path","path" in q),("xhttp_host","host" in q)]
    out.append(("uri_name_present",bool(u.fragment)))
    return out

def check_clash(g, net):
    y=g.get("clashYaml",""); out=[]
    if net=="xhttp": out.append(("clash_xhttp_blank",y=="")); return out
    out.append(("clash_nonempty",bool(y))); out.append(("clash_type_vless","type: vless" in y))
    m={"raw":"tcp","ws":"ws","grpc":"grpc"}.get(net)
    if m: out.append((f"clash_network_{m}",f"network: {m}" in y))
    if g.get("mode","").startswith("reality"): out.append(("clash_reality_opts","reality-opts:" in y and "public-key:" in y))
    return out

def share_inbound(root, cfg, idx, host, pubsec):
    args=[BIN,"--root",root,"xray","share","--path",cfg,"--inbound",str(idx),"--json"]
    if host: args+=["--host",host]
    if pubsec: args+=["--public-security",pubsec]
    p=subprocess.run(args,capture_output=True,text=True,timeout=30)
    if p.returncode!=0: return None,p.stderr.strip()[-500:]
    return json.loads(p.stdout),None

def nginx_t(cid, g):
    conf=g.get("nginxConf",""); frags=g.get("nginxFragments",{}) or {}
    if not conf and not frags: return {"status":"skipped","exit":None,"stderr":"no nginx artifacts"}
    tmp=tempfile.mkdtemp(prefix="idleleo-d-nginx-")
    try:
        fd=os.path.join(tmp,"frags"); ld=os.path.join(tmp,"logs"); os.makedirs(fd); os.makedirs(ld)
        rew=lambda b: b.replace("/etc/idleleo/conf/nginx",fd).replace("/usr/local/nginx/logs",ld)
        body=rew(conf)
        for n,f in frags.items(): open(os.path.join(fd,n),"w").write(rew(f))
        stream="stream {" in conf; w=[]
        if stream:
            v=subprocess.run(["nginx","-V"],capture_output=True,text=True,timeout=15)
            probe=(v.stdout or "")+(v.stderr or ""); so="/usr/lib/nginx/modules/ngx_stream_module.so"
            if "--with-stream=dynamic" in probe and os.path.exists(so): w.append("load_module "+so+";")
        w+=["worker_processes 1;",f"pid {tmp}/nginx.pid;",f"error_log {tmp}/error.log notice;","events { worker_connections 128; }"]
        if stream:
            w.append(body)
            if "03-isolate.conf" in frags: w.append("http { include "+os.path.join(fd,"03-isolate.conf")+"; }")
        else:
            w+=["http {",body,"    include "+os.path.join(fd,"*.conf")+";","}"]
        wrapper=os.path.join(tmp,"nginx.conf"); open(wrapper,"w").write("\n".join(w))
        p=subprocess.run(["nginx","-t","-c",wrapper,"-p",tmp],capture_output=True,text=True,timeout=20)
        out=(p.stderr or "")+(p.stdout or "")
        (NGX/f"{cid}-nginx-t.txt").write_text(f"argv: nginx -t -c {wrapper} -p {tmp}\nexit: {p.returncode}\n{out}\n")
        return {"status":"ok" if p.returncode==0 else "rejected","exit":p.returncode,"stderr":out.strip()[-2000:]}
    finally: shutil.rmtree(tmp,ignore_errors=True)

def main():
    matrix=[]
    for cid,mode,transport,extra in COMBOS:
        p,root,od=run_generate(cid,mode,transport,extra)
        e={"id":cid,"mode":mode,"transport":transport,"exit":p.returncode,"stdout":p.stdout.strip(),
           "stderr":p.stderr.strip(),"checks":[],"share":[],"nginx":None}
        if p.returncode==0:
            try:
                g=json.loads(p.stdout); (od/"generated.json").write_text(json.dumps(g,ensure_ascii=False,indent=2))
                cfg=json.loads((od/"config.json").read_text()); e["checks"]+=check_config(cfg,g)
                inb=cfg.get("inbounds",[]); pnet=inb[0].get("streamSettings",{}).get("network","raw"); psec=inb[0].get("streamSettings",{}).get("security","none")
                e["checks"]+=check_uri(g.get("shareUri",""),pnet,psec); e["checks"]+=check_clash(g,pnet)
                for i,ib in enumerate(inb):
                    ss=ib.get("streamSettings",{}); net=ss.get("network"); sec=ss.get("security")
                    if sec=="reality": pubsec="reality"
                    elif mode in ("tls","reality-nginx"): pubsec="tls"
                    else: pubsec=""
                    info,err=share_inbound(root,str(od/"config.json"),i,g.get("domain") or g.get("serverName") or "",pubsec)
                    if err:
                        e["share"].append({"inbound":i,"net":net,"error":err}); e["checks"].append((f"ib{i}:share_ok",False)); continue
                    uri=info.get("shareUri",""); e["share"].append({"inbound":i,"net":net,"uri":uri,"warnings":info.get("warnings",[])})
                    e["checks"].append((f"ib{i}:share_ok",True)); e["checks"]+=check_uri(uri,net,sec)
                e["nginx"]=nginx_t(cid,g)
            except Exception as ex:
                e["checks"].append(("parse_exception",False)); e["stderr"]=f"{type(ex).__name__}: {ex}\n"+e["stderr"]
        matrix.append(e)
        bad=[k for k,v in e["checks"] if not v]
        print(f"{cid:18s} exit={p.returncode} checks={len(e['checks'])} bad={bad} nginx={e['nginx']['status'] if e['nginx'] else '-'}")
    (MAT/"matrix-summary.json").write_text(json.dumps(matrix,ensure_ascii=False,indent=2))
    z=sum(1 for x in matrix if x["exit"]==0); ok=sum(1 for x in matrix if x["exit"]==0 and all(v for _,v in x["checks"]))
    nb=[x["id"] for x in matrix if x["nginx"] and x["nginx"]["status"]=="rejected"]
    print(f"\ncombos={len(matrix)} generate_ok={z} all_checks_ok={ok} nginx_rejected={nb}")

if __name__=="__main__": main()
