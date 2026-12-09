#!/usr/bin/env bash
set -euo pipefail
BIN=/opt/candidate/idleleo
CFG=/etc/idleleo/conf/xray/config.json
USER_NAME=$(python3 -c "import json;print(json.load(open('$CFG'))['inbounds'][0]['settings']['clients'][0]['email'])")
"$BIN" --root / --lang en xray share --path "$CFG" --host 127.0.0.1 --inbound 0 --user "$USER_NAME" --json >/tmp/r28-share-private.json
python3 - "$1" <<'PY'
import json,sys
from urllib.parse import parse_qs,urlparse
rep=json.load(open('/tmp/r28-share-private.json')); uri=rep['shareUri']; q=parse_qs(urlparse(uri).query)
inb=json.load(open('/etc/idleleo/conf/xray/config.json'))['inbounds'][0]
stream=inb['streamSettings']; reality=stream.get('realitySettings',{})
cfg={"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":int(sys.argv[1]),"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":inb['port'],"users":[{"id":urlparse(uri).username,"encryption":"none","flow":q.get('flow',[''])[0]}]}]},"streamSettings":{"network":(q.get('type') or ['raw'])[0],"security":"reality","realitySettings":{"serverName":reality.get('serverNames',['example.com'])[0],"fingerprint":q.get('fp',['chrome'])[0],"publicKey":q['pbk'][0],"shortId":q['sid'][0],"spiderX":"/"}}}]}
json.dump(cfg,open('/tmp/r28-client.json','w'))
PY
pkill -f 'xray run -c /tmp/r28-client.json' 2>/dev/null || true
nohup /usr/local/bin/xray run -c /tmp/r28-client.json >/r28evid/logs/client.log 2>&1 & echo $! >/tmp/r28-client.pid
for i in $(seq 1 40); do ss -ltn | grep -q ":$1 " && break; sleep 0.25; done
code=$(curl -s --max-time 25 --socks5-hostname "127.0.0.1:$1" -o /r28evid/logs/client-body.out -w '%{http_code}' http://1.1.1.1/ || true)
bytes=$(wc -c </r28evid/logs/client-body.out 2>/dev/null || echo 0)
echo "CLIENT_PROBE http=$code bytes=$bytes"
case "$code" in 200|301|302|307|308) [ "$bytes" -gt 50 ] ;; *) exit 1;; esac
