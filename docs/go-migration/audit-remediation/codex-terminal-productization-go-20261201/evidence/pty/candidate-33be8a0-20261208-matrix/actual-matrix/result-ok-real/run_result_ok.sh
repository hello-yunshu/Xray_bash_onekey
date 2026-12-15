#!/usr/bin/env bash
set -euo pipefail
WORK=/home/ubuntu/xray-go-work/d2-14-round21/screen-matrix-33be8a0/result-ok
BIN=/home/ubuntu/xray-go-work/d2-14-round21/screen-matrix-33be8a0/build/idleleo
XRAY=/home/ubuntu/xray-go-work/repo/tests/go-parity/.cache/xray-linux-amd64/xray
IMAGE=idleleo-e2e:24.04
HERE=$(cd "$(dirname "$0")" && pwd)
NAME=idleleo-result-ok-33be8a0-$$
EVID=$WORK/evidence

test "$(sha256sum "$BIN" | cut -d' ' -f1)" = dacf58d513be9efa66b2215ce3acf202d8a0b1854b92868a4d95bdadacfd3780
mkdir -p "$EVID"
docker run -d --name "$NAME" --privileged --network bridge --cgroupns=host \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  -v "$BIN:/opt/candidate/idleleo:ro" \
  -v "$XRAY:/opt/xray/xray:ro" \
  -v "$EVID:/evid" idleleo-e2e:24.04 >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
docker inspect "$NAME" --format '{{.Id}}' >"$EVID/container-id.txt"
docker inspect "$NAME" --format '{{.Image}}' >"$EVID/container-image-id.txt"
for _ in $(seq 1 40); do
  state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
[[ "$state" == running || "$state" == degraded ]]
docker exec "$NAME" sha256sum /opt/candidate/idleleo >"$EVID/candidate.txt"
docker exec "$NAME" sha256sum /opt/xray/xray >"$EVID/xray.txt"
docker exec "$NAME" install -m 0755 /opt/xray/xray /usr/local/bin/xray
docker exec "$NAME" /opt/candidate/idleleo --lang en xray install \
  --binary /usr/local/bin/xray --mode reality --domain example.com --transport raw --port 443 --container --json \
  >"$EVID/install.json"
docker exec "$NAME" systemctl is-active xray >"$EVID/service-before.txt"
docker exec "$NAME" ss -ltn >"$EVID/listeners-before.txt"
docker exec "$NAME" /opt/candidate/idleleo --lang en xray share \
  --path /etc/idleleo/conf/xray/config.json --inbound 0 --host 127.0.0.1 --json \
  | docker exec -i "$NAME" sh -c 'cat >/tmp/idleleo-share-private.json'
docker exec -i "$NAME" bash -s >"$EVID/client-setup.log" 2>&1 <<'INNER'
python3 - <<'PY'
import json
from urllib.parse import parse_qs, urlparse
share=json.load(open('/tmp/idleleo-share-private.json'))['shareUri']
uri=urlparse(share); query=parse_qs(uri.query)
server=json.load(open('/etc/idleleo/conf/xray/config.json'))['inbounds'][0]
client={"log":{"loglevel":"warning"},
 "inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],
 "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":server['port'],"users":[{"id":uri.username,"encryption":"none","flow":query.get('flow',[''])[0]}]}]},
  "streamSettings":{"network":query.get('type',['raw'])[0],"security":"reality","realitySettings":{"serverName":server['streamSettings']['realitySettings']['serverNames'][0],"fingerprint":query.get('fp',['chrome'])[0],"publicKey":query['pbk'][0],"shortId":query['sid'][0],"spiderX":"/"}}}]}
json.dump(client,open('/tmp/idleleo-client-private.json','w'))
PY
nohup /usr/local/bin/xray run -c /tmp/idleleo-client-private.json >/tmp/idleleo-client.log 2>&1 &
for _ in $(seq 1 40); do ss -ltn | grep -q ':10808 ' && break; sleep 0.25; done
INNER
docker exec "$NAME" curl -sS --max-time 30 --socks5-hostname 127.0.0.1:10808 \
  -o /tmp/idleleo-before.body -w '%{http_code} %{size_download}\n' http://1.1.1.1/ \
  >"$EVID/client-before.txt"

PYTHONPATH="$HERE" python3 "$HERE/capture_result_ok.py" "$NAME" "$EVID"

docker exec "$NAME" systemctl is-active xray >"$EVID/service-after.txt"
docker exec "$NAME" ss -ltn >"$EVID/listeners-after.txt"
docker exec "$NAME" /opt/candidate/idleleo --lang en xray share \
  --path /etc/idleleo/conf/xray/config.json --inbound 0 --host 127.0.0.1 --json \
  | docker exec -i "$NAME" sh -c 'cat >/tmp/idleleo-share-private.json'
docker exec -i "$NAME" bash -s >"$EVID/client-after.log" 2>&1 <<'INNER'
pkill -f '/usr/local/bin/xray run -c /tmp/idleleo-client-private.json' 2>/dev/null || true
python3 - <<'PY'
import json
from urllib.parse import parse_qs, urlparse
share=json.load(open('/tmp/idleleo-share-private.json'))['shareUri']
uri=urlparse(share); query=parse_qs(uri.query)
server=json.load(open('/etc/idleleo/conf/xray/config.json'))['inbounds'][0]
client={"log":{"loglevel":"warning"},
 "inbounds":[{"listen":"127.0.0.1","port":10809,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],
 "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":server['port'],"users":[{"id":uri.username,"encryption":"none","flow":query.get('flow',[''])[0]}]}]},
  "streamSettings":{"network":query.get('type',['raw'])[0],"security":"reality","realitySettings":{"serverName":server['streamSettings']['realitySettings']['serverNames'][0],"fingerprint":query.get('fp',['chrome'])[0],"publicKey":query['pbk'][0],"shortId":query['sid'][0],"spiderX":"/"}}}]}
json.dump(client,open('/tmp/idleleo-client-private.json','w'))
PY
nohup /usr/local/bin/xray run -c /tmp/idleleo-client-private.json >/tmp/idleleo-client.log 2>&1 &
for _ in $(seq 1 40); do ss -ltn | grep -q ':10809 ' && break; sleep 0.25; done
INNER
docker exec "$NAME" curl -sS --max-time 30 --socks5-hostname 127.0.0.1:10809 \
  -o /tmp/idleleo-after.body -w '%{http_code} %{size_download}\n' http://1.1.1.1/ \
  >"$EVID/client-after.txt"
docker exec "$NAME" /opt/candidate/idleleo --root / --lang en xray inspect --json >"$EVID/runtime-inspect.json" 2>&1 || true
docker exec "$NAME" sh -lc 'python3 - <<"PY"
import json
c=json.load(open("/etc/idleleo/conf/xray/config.json"))
print(c["inbounds"][0]["port"])
PY' >"$EVID/inbound-port-after.txt"
printf 'candidateSha256=%s\n' "$(awk '{print $1}' "$EVID/candidate.txt")" >"$EVID/summary.txt"
cat "$EVID/service-before.txt" "$EVID/service-after.txt" "$EVID/client-before.txt" "$EVID/client-after.txt" >>"$EVID/summary.txt"
