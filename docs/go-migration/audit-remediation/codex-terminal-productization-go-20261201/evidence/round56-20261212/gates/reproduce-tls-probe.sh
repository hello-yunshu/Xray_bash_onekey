set -euo pipefail
NAME=idleleo-r55-nginx
CFG=/etc/idleleo/conf/xray/config.json
docker exec "$NAME" cp "$CFG" /tmp/r55-original-config.json
docker exec "$NAME" bash -c 'mkdir -p /etc/idleleo/conf/xray/tls-probe; cp /etc/idleleo/cert/xray.crt /etc/idleleo/conf/xray/tls-probe/xray.crt; cp /etc/idleleo/cert/xray.key /etc/idleleo/conf/xray/tls-probe/xray.key; chown -R xray:xray /etc/idleleo/conf/xray/tls-probe; chmod 600 /etc/idleleo/conf/xray/tls-probe/xray.key; chmod 644 /etc/idleleo/conf/xray/tls-probe/xray.crt'
restore() {
  docker exec "$NAME" cp /tmp/r55-original-config.json "$CFG"
  docker exec "$NAME" xray run -test -config "$CFG" >/tmp/r56-restore-test.log 2>&1 || true
  docker exec "$NAME" systemctl restart xray
  sleep 2
}
trap restore EXIT
docker exec -i "$NAME" python3 - <<'PY'
import json
p='/etc/idleleo/conf/xray/config.json'
c=json.load(open(p))
base=c['inbounds'][0]
import copy
tls=copy.deepcopy(base)
tls['tag']='r56-tls-probe'
tls['listen']='127.0.0.1'
tls['port']=18443
tls['streamSettings']['security']='tls'
tls['streamSettings']['tlsSettings']={
  'serverName':'node.local',
  'certificates':[{'certificateFile':'/etc/idleleo/conf/xray/tls-probe/xray.crt','keyFile':'/etc/idleleo/conf/xray/tls-probe/xray.key'}],
}
c['inbounds'].insert(0,tls)
json.dump(c,open(p,'w'),indent=2)
PY
docker exec "$NAME" xray run -test -config "$CFG" >/tmp/r56-real-config-test.log 2>&1 || { cat /tmp/r56-real-config-test.log; exit 1; }
docker exec "$NAME" systemctl restart xray
for i in $(seq 1 60); do docker exec "$NAME" ss -ltn | grep -q 18443 && break; sleep 0.5; done
docker exec "$NAME" ss -ltn | grep 18443
docker exec "$NAME" /tmp/idleleo-r56b doctor --json --client-probe --probe-url http://example.com/ --probe-expect "Example Domain" > /tmp/r56-real-tls-doctor.json 2>/tmp/r56-real-tls-doctor.err
RC=$?
echo doctor_rc=$RC
python3 - <<'PY'
import json
try:
 d=json.load(open('/tmp/r56-real-tls-doctor.json'))
 for c in d.get('checks',[]):
  if c.get('id')=='client-probe':
   print(json.dumps(c,ensure_ascii=False))
   assert c.get('status')=='ok' and '127.0.0.1:18443' in c.get('message',''), c
except Exception as e:
 print(e)
 raise
PY
exit $RC
