set -eu
export PATH=/fixture-bin:$PATH
mkdir -p /fixture/etc/idleleo/{v1,conf/xray}
cat >/fixture/etc/idleleo/v1/metadata.json <<'JSON'
{"schemaVersion":1,"activeEngine":"xray","role":"node","tls":"None","ownedResources":[],"updatedAt":"2026-12-03T00:00:00Z"}
JSON
cat >/fixture/etc/idleleo/conf/xray/config.json <<'JSON'
{"log":{"loglevel":"warning"},"stats":{},"policy":{"system":{"statsInboundUplink":true,"statsInboundDownlink":true}},"api":{"tag":"api","listen":"127.0.0.1:19085","services":["StatsService"]},"inbounds":[{"tag":"traffic-test","listen":"127.0.0.1","port":19086,"protocol":"http","settings":{}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}
JSON
xray run -c /fixture/etc/idleleo/conf/xray/config.json >/tmp/xray-run.log 2>&1 &
python3 -m http.server 19087 --bind 127.0.0.1 --directory /fixture >/tmp/http.log 2>&1 &
sleep 1
curl -fsS --noproxy '' --proxy http://127.0.0.1:19086 http://127.0.0.1:19087/etc/idleleo/v1/metadata.json >/dev/null
(for n in $(seq 1 32); do
 curl -fsS --noproxy '' --proxy http://127.0.0.1:19086 http://127.0.0.1:19087/etc/idleleo/v1/metadata.json >/dev/null
 sleep 0.5
done) &
python3 /capture/pty_capture.py --bin /candidate/idleleo --root /fixture --lang en --name traffic-en-80x24 --inputs "$(printf '5\n12')" --settle 15 --outdir /evidence
grep -E 'sample|bytes|traffic-test' /evidence/traffic-en-80x24.pty.log

python3 -c 'import re; s=open("/evidence/traffic-en-80x24.pty.log").read(); rates=re.findall(r"([0-9]+\.[0-9]+) B/s",s); assert len(rates)==2 and all(float(r)>0 for r in rates), rates; print("PASS positive uplink and downlink rates", rates)'
