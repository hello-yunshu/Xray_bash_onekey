#!/usr/bin/env python3
import json, os, subprocess, pathlib
BIN="/tmp/idleleo-audit-d"; SB="/tmp/idleleo-d-neg"
EV=pathlib.Path("/tmp/idleleo-d-evidence"); NEG=EV/"negative"; NEG.mkdir(parents=True,exist_ok=True)
def mk(cid, rest):
    root=os.path.join(SB,cid); os.makedirs(root,exist_ok=True)
    out=os.path.join(root,"config.json"); ngx=os.path.join(root,"nginx.conf"); frag=os.path.join(root,"frags")
    return [BIN,"--root",root]+rest+["--out",out,"--nginx-out",ngx,"--fragments-out",frag,"--json"]
CASES = [
 ("N01_bad_mode", mk("N01_bad_mode", ["xray","generate","--mode","bogus","--transport","raw"])),
 ("N02_bad_transport", mk("N02_bad_transport", ["xray","generate","--mode","reality","--transport","zzz"])),
 ("N03_tls_raw", mk("N03_tls_raw", ["xray","generate","--mode","tls","--transport","raw","--domain","www.example.com"])),
 ("N04_port_high", mk("N04_port_high", ["xray","generate","--mode","none","--transport","ws","--port","70000"])),
 ("N05_port_nonnum", mk("N05_port_nonnum", ["xray","generate","--mode","none","--transport","ws","--port","abc"])),
 ("N06_tls_no_domain", mk("N06_tls_no_domain", ["xray","generate","--mode","tls","--transport","ws"])),
 ("N07_reality_no_sni", mk("N07_reality_no_sni", ["xray","generate","--mode","reality","--transport","raw","--target","www.example.com:443"])),
 ("N08_none_public_no_ack", mk("N08_none_public_no_ack", ["xray","generate","--mode","none","--transport","ws","--listen","0.0.0.0"])),
 ("N09_reality_reserved_port", mk("N09_reality_reserved_port", ["xray","generate","--mode","reality","--transport","raw","--server-names","www.example.com","--target","www.example.com:443","--port","9443"])),
 ("N10_bad_uuid", mk("N10_bad_uuid", ["xray","generate","--mode","none","--transport","ws","--uuid","not-a-uuid"])),
 ("N11_balance_secondary_grpc", mk("N11_balance_secondary_grpc", ["xray","generate","--mode","reality-balance","--transport","grpc","--role","secondary","--server-names","www.example.com"])),
 ("N12_dup_extra", mk("N12_dup_extra", ["xray","generate","--mode","reality","--transport","ws+ws","--server-names","www.example.com","--target","www.example.com:443"])),
 ("N13_redirect_eq_port", mk("N13_redirect_eq_port", ["xray","generate","--mode","none","--transport","ws","--port","10001","--redirect-port","10001"])),
 ("N14_reality_bad_target_port", mk("N14_reality_bad_target_port", ["xray","generate","--mode","reality","--transport","raw","--server-names","www.example.com","--target","example.com:abc"])),
 ("N15_xhttp_no_host", mk("N15_xhttp_no_host", ["xray","generate","--mode","none","--transport","xhttp"])),
 ("N16_port_zero", mk("N16_port_zero", ["xray","generate","--mode","none","--transport","ws","--port","0"])),
 ("N17_bad_short_id", mk("N17_bad_short_id", ["xray","generate","--mode","reality","--transport","raw","--server-names","www.example.com","--target","www.example.com:443","--short-id","zz"])),
]
rows=[]
for cid, args in CASES:
    p=subprocess.run(args,capture_output=True,text=True,timeout=30)
    diag=(p.stderr.strip() or p.stdout.strip())
    row={"id":cid,"argv":" ".join(args),"exit":p.returncode,"stdout":p.stdout.strip()[-800:],"stderr":p.stderr.strip()[-800:]}
    rows.append(row)
    (NEG/f"{cid}.txt").write_text(f"argv: {row['argv']}\nexit: {p.returncode}\n--stdout--\n{p.stdout}\n--stderr--\n{p.stderr}\n")
    print(f"{cid:30s} exit={p.returncode} diag={diag[:120]}")
(NEG/"negative-summary.json").write_text(json.dumps(rows,ensure_ascii=False,indent=2))
