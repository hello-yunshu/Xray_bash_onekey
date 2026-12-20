#!/usr/bin/env bash
set -uo pipefail
XRAY=${XRAY:-/home/ubuntu/xray-go-work/cert-handoff-round26-codex/build/xray}
OUT=${OUT:-/tmp/xray-ext/work/ext-virtual}
mkdir -p "$OUT"; : > "$OUT/steps.tsv"
PASS=0; FAIL=0
check() {
  local name=$1 cond=$2 detail=$3
  if [ "$cond" = "0" ]; then
    PASS=$((PASS+1)); printf 'PASS\t%s\t%s\n' "$name" "$detail" | tee -a "$OUT/steps.tsv" >> "$OUT/run.log"
  else
    FAIL=$((FAIL+1)); printf 'FAIL\t%s\t%s\n' "$name" "$detail" | tee -a "$OUT/steps.tsv" >> "$OUT/run.log"
  fi
}
NSC=xv-cli; NSS=xv-srv; NSO=xv-org
UP=$(ip route show default | awk '/default/{print $5; exit}')
cleanup() {
  for ns in "$NSC" "$NSS" "$NSO"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r -n1 kill 2>/dev/null
  done
  pkill -f 'ext-virtual-.*\.json' 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.77.20.0/30 -o "$UP" -j MASQUERADE 2>/dev/null
  iptables -D FORWARD -s 10.77.20.0/30 -j ACCEPT 2>/dev/null
  iptables -D FORWARD -d 10.77.20.0/30 -j ACCEPT 2>/dev/null
  sysctl -qw net.ipv4.tcp_congestion_control=cubic 2>/dev/null
  for ns in "$NSC" "$NSS" "$NSO"; do ip netns del "$ns" 2>/dev/null; done
  ip link del xvh0 2>/dev/null
  rm -rf /etc/netns/xv-srv /etc/netns/xv-cli /etc/netns/xv-org 2>/dev/null
}
trap cleanup EXIT
[ "${KEEP:-0}" = 1 ] && trap - EXIT
for ns in "$NSC" "$NSS" "$NSO"; do ip netns del "$ns" 2>/dev/null; ip netns add "$ns"; done
ip link add xvc type veth peer name xvs
ip link set xvc netns "$NSC"; ip link set xvs netns "$NSS"
ip link add xvo type veth peer name xvoo
ip link set xvo netns "$NSS"; ip link set xvoo netns "$NSO"
ip link add xvh0 type veth peer name xvh1
ip link set xvh1 netns "$NSS"
for ns in "$NSC" "$NSS" "$NSO"; do mkdir -p "/etc/netns/$ns"; printf "nameserver 192.168.3.1\n" > "/etc/netns/$ns/resolv.conf"; done
ip -n "$NSC" link set lo up; ip -n "$NSS" link set lo up; ip -n "$NSO" link set lo up
ip -n "$NSC" addr add 10.77.10.2/24 dev xvc; ip -n "$NSC" link set xvc up
ip -n "$NSS" addr add 10.77.10.1/24 dev xvs; ip -n "$NSS" link set xvs up
ip -n "$NSS" addr add 203.0.113.1/24 dev xvo; ip -n "$NSS" link set xvo up
ip -n "$NSO" addr add 203.0.113.2/24 dev xvoo; ip -n "$NSO" addr add 8.8.4.4/32 dev xvoo; ip -n "$NSO" link set xvoo up
ip -n "$NSS" route add 8.8.4.4/32 dev xvo
ip addr add 10.77.20.1/30 dev xvh0; ip link set xvh0 up
ip -n "$NSS" addr add 10.77.20.2/30 dev xvh1; ip -n "$NSS" link set xvh1 up
ip -n "$NSS" route add default via 10.77.20.1
sysctl -qw net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.77.20.0/30 -o "$UP" -j MASQUERADE
iptables -I FORWARD -s 10.77.20.0/30 -j ACCEPT
iptables -I FORWARD -d 10.77.20.0/30 -j ACCEPT
echo "topology up: cli=10.77.10.2 srv=10.77.10.1/203.0.113.1 org=203.0.113.2" | tee "$OUT/run.log"

# origin HTTP server in org namespace
mkdir -p "$OUT/origin"
TOKEN="xtoken-$(date +%s)-$RANDOM"
printf '%s\n' "$TOKEN" > "$OUT/origin/token"
ip netns exec "$NSO" python3 -m http.server 8080 --bind 0.0.0.0 --directory "$OUT/origin" >"$OUT/origin.log" 2>&1 &
ORG_PID=$!

# keys
KEYS=$("$XRAY" x25519)
PRIV=$(printf '%s\n' "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')
PUB=$(printf '%s\n' "$KEYS" | awk -F': ' '/Password|PublicKey/{print $2}')
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
SID="0a1b2c3d"

cat > "$OUT/srv.json" <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "0.0.0.0", "port": 8443, "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID", "flow": "xtls-rprx-vision"}], "decryption": "none"},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"show": false, "dest": "www.microsoft.com:443", "xver": 0,
        "serverNames": ["www.microsoft.com"], "privateKey": "$PRIV", "shortIds": ["$SID"]}}
  }],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}
EOF
cat > "$OUT/cli.json" <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": false}}],
  "outbounds": [{
    "protocol": "vless",
    "settings": {"vnext": [{"address": "10.77.10.1", "port": 8443,
      "users": [{"id": "$UUID", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"serverName": "www.microsoft.com", "fingerprint": "chrome",
        "publicKey": "$PUB", "shortId": "$SID", "spiderX": "/"}}
  }]
}
EOF
# negative control: wrong public key
BADKEYS=$("$XRAY" x25519); BADPUB=$(printf '%s\n' "$BADKEYS" | awk -F': ' '/Password|PublicKey/{print $2}')
python3 - "$OUT/cli.json" "$OUT/cli-bad.json" "$BADPUB" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); d['outbounds'][0]['streamSettings']['realitySettings']['publicKey']=sys.argv[3]
json.dump(d,open(sys.argv[2],'w'),indent=1)
PY

ip netns exec "$NSS" "$XRAY" run -c "$OUT/srv.json" >"$OUT/xray-srv.log" 2>&1 &
SRV_PID=$!
ip netns exec "$NSC" "$XRAY" run -c "$OUT/cli.json" >"$OUT/xray-cli.log" 2>&1 &
CLI_PID=$!
for i in $(seq 1 30); do
  if ip netns exec "$NSS" ss -ltn 2>/dev/null | grep -q ':8443 ' && ip netns exec "$NSC" ss -ltn 2>/dev/null | grep -q ':10808 '; then break; fi
  sleep 0.5
done
ip netns exec "$NSS" ss -ltn | grep ':8443 ' > "$OUT/listen-srv.txt" || true
ip netns exec "$NSC" ss -ltn | grep ':10808 ' > "$OUT/listen-cli.txt" || true

probe() { # label -> writes body/http/rc/time
  local label=$1 url=$2
  local body="$OUT/probe-$label.body" meta
  : > "$body"
  meta=$(ip netns exec "$NSC" curl -sS --max-time "${PROBE_MAX:-12}" --socks5-hostname "127.0.0.1:$PROBE_PORT" -o "$body" -w '%{http_code} %{time_total}' "$url" 2>"$OUT/probe-$label.err")
  local rc=$?
  printf 'rc=%s meta=%s body=%s\n' "$rc" "$meta" "$(cat "$body" 2>/dev/null | tr -d '\n' | cut -c1-80)" >> "$OUT/probes.txt"
  return $rc
}

# make bad client listen on 10809
python3 - "$OUT/cli-bad.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d['inbounds'][0]['port']=10809; json.dump(d,open(p,'w'),indent=1)
PY
ip netns exec "$NSC" "$XRAY" run -c "$OUT/cli-bad.json" >"$OUT/xray-cli-bad.log" 2>&1 &
CLI2_PID=$!
sleep 1

wait_origin() {
  for i in $(seq 1 20); do
    ip netns exec "$NSS" curl -sS --max-time 2 -o /dev/null "http://8.8.4.4:8080/token" 2>/dev/null && return 0
    sleep 0.5
  done
  return 1
}
wait_origin; check "origin_reachable_from_srv" "$?" "http://8.8.4.4:8080/token via srv netns"

# --- EXT-06 clean path: Reality handshake + SOCKS5 -> origin token ---
PROBE_PORT=10808 probe ext06-clean "http://8.8.4.4:8080/token"
rc=$?
body=$(cat "$OUT/probe-ext06-clean.body" 2>/dev/null | tr -d '\n')
meta=$(grep -o 'meta=[^ ]* [^ ]*' "$OUT/probes.txt" | tail -1 | awk '{print $2}')
if [ $rc -eq 0 ] && [ "$body" = "$TOKEN" ]; then check "ext06_reality_clean_200_origin_hit" 0 "rc=0 http=$meta body=token_match"; else check "ext06_reality_clean_200_origin_hit" 1 "rc=$rc body=$body"; fi

PROBE_PORT=10809 PROBE_MAX=6 probe ext06-badkey "http://8.8.4.4:8080/token"
rcb=$?
if [ $rcb -ne 0 ]; then check "ext06_reality_wrong_pubkey_rejected" 0 "rc=$rcb (client failed to handshake)"; else check "ext06_reality_wrong_pubkey_rejected" 1 "wrong key unexpectedly succeeded"; fi

# --- EXT-02: simulated operator profiles (latency / loss / bandwidth via tc netem) ---
tcnet() { ip netns exec "$NSC" tc qdisc replace dev xvc root netem "$@" 2>/dev/null; }
tcnet delay 8ms loss 0.1% rate 100mbit
r=$(PROBE_PORT=10808 PROBE_MAX=15 probe opA "http://8.8.4.4:8080/token"; echo $?)
b=$(cat "$OUT/probe-opA.body" 2>/dev/null | tr -d '\n')
if [ "$r" = 0 ] && [ "$b" = "$TOKEN" ]; then check "ext02_operatorA_8ms_0.1loss_100m" 0 "ok $(tail -1 "$OUT/probes.txt")"; else check "ext02_operatorA_8ms_0.1loss_100m" 1 "rc=$r"; fi
tcnet delay 80ms loss 2% rate 20mbit
r=$(PROBE_PORT=10808 PROBE_MAX=20 probe opB "http://8.8.4.4:8080/token"; echo $?)
b=$(cat "$OUT/probe-opB.body" 2>/dev/null | tr -d '\n')
if [ "$r" = 0 ] && [ "$b" = "$TOKEN" ]; then check "ext02_operatorB_80ms_2loss_20m" 0 "ok $(tail -1 "$OUT/probes.txt")"; else check "ext02_operatorB_80ms_2loss_20m" 1 "rc=$r"; fi
tcnet delay 150ms loss 5% rate 10mbit
r=$(PROBE_PORT=10808 PROBE_MAX=25 probe opC "http://8.8.4.4:8080/token"; echo $?)
b=$(cat "$OUT/probe-opC.body" 2>/dev/null | tr -d '\n')
if [ "$r" = 0 ] && [ "$b" = "$TOKEN" ]; then check "ext02_operatorC_150ms_5loss_10m" 0 "ok $(tail -1 "$OUT/probes.txt")"; else check "ext02_operatorC_150ms_5loss_10m" 1 "rc=$r"; fi

# --- EXT-03: simulated cloud firewall (drop/open port in server namespace) ---
tcnet delay 5ms
ip netns exec "$NSS" iptables -A INPUT -p tcp --dport 8443 -j DROP
r=$(PROBE_PORT=10808 PROBE_MAX=6 probe fw-closed "http://8.8.4.4:8080/token"; echo $?)
if [ "$r" != 0 ]; then check "ext03_firewall_closed_port_blocked" 0 "curl rc=$r under INPUT DROP tcp/8443"; else check "ext03_firewall_closed_port_blocked" 1 "unexpected success"; fi
ip netns exec "$NSS" iptables -D INPUT -p tcp --dport 8443 -j DROP
r=$(PROBE_PORT=10808 PROBE_MAX=12 probe fw-open "http://8.8.4.4:8080/token"; echo $?)
b=$(cat "$OUT/probe-fw-open.body" 2>/dev/null | tr -d '\n')
if [ "$r" = 0 ] && [ "$b" = "$TOKEN" ]; then check "ext03_firewall_reopened_restored" 0 "ok after removing DROP rule"; else check "ext03_firewall_reopened_restored" 1 "rc=$r"; fi

# --- EXT-04: cross-site performance under emulated WAN latency ---
PROBE_PORT=10808
tcnet delay 25ms
ip netns exec "$NSS" iperf3 -s -p 5201 -1 --forceflush >"$OUT/iperf4-server.log" 2>&1 &
IP_SRV=$!
sleep 1
if command -v ping >/dev/null 2>&1; then ip netns exec "$NSC" ping -c 5 -W 2 10.77.10.1 >"$OUT/ping-ext04.txt" 2>&1 || true; fi
ip netns exec "$NSC" iperf3 -c 10.77.10.1 -p 5201 -t 6 -J >"$OUT/iperf-ext04.json" 2>"$OUT/iperf-ext04.err"
r=$?
kill $IP_SRV 2>/dev/null
if [ $r -eq 0 ]; then check "ext04_cross_site_iperf3_25ms" 0 "iperf3 rc=0, ping: $(grep -o 'rtt[^,]*' "$OUT/ping-ext04.txt" 2>/dev/null | head -1)"; else check "ext04_cross_site_iperf3_25ms" 1 "iperf3 rc=$r"; fi

# --- EXT-05: BBR vs CUBIC throughput under emulated bottleneck (30ms, 1% loss, 50mbit) ---
tcnet delay 30ms loss 1% rate 50mbit
for cc in cubic bbr; do
  sysctl -qw net.ipv4.tcp_congestion_control=$cc
  ip netns exec "$NSS" iperf3 -s -p 5202 -1 --forceflush >"$OUT/iperf5-server-$cc.log" 2>&1 &
  IP_SRV=$!
  sleep 1
  ip netns exec "$NSC" iperf3 -c 10.77.10.1 -p 5202 -t 8 -J >"$OUT/iperf-$cc.json" 2>"$OUT/iperf-$cc.err"
  rc=$?
  kill $IP_SRV 2>/dev/null
  [ $rc -eq 0 ] || check "ext05_iperf_$cc" 1 "iperf3 rc=$rc"
done
python3 - "$OUT" <<'PY'
import json,os,sys
o=sys.argv[1]
def bw(name):
    try:
        d=json.load(open(os.path.join(o,name)))
        return d['end']['sum_received']['bits_per_second']/1e6
    except Exception as e:
        return None
c=bw('iperf-cubic.json'); b=bw('iperf-bbr.json')
print(f"cubic={c} bbr={b}")
open(os.path.join(o,'ext05.txt'),'w').write(f"cubic_mbps={c}\nbbr_mbps={b}\n")
PY
CUB=$(python3 -c "import re;print(re.search(r'cubic_mbps=([^\n]+)',open('$OUT/ext05.txt').read()).group(1))" 2>/dev/null || echo null)
BBR=$(python3 -c "import re;print(re.search(r'bbr_mbps=([^\n]+)',open('$OUT/ext05.txt').read()).group(1))" 2>/dev/null || echo null)
if [ "$CUB" != "None" ] && [ "$BBR" != "None" ]; then check "ext05_bbr_vs_cubic_measured" 0 "cubic=${CUB}Mbps bbr=${BBR}Mbps (emulated bottleneck 50mbit/30ms/1% loss)"; else check "ext05_bbr_vs_cubic_measured" 1 "cubic=$CUB bbr=$BBR"; fi

echo "SUMMARY pass=$PASS fail=$FAIL" | tee -a "$OUT/run.log" >> "$OUT/steps.tsv"
python3 - "$OUT" "$PASS" "$FAIL" "$TOKEN" <<'PY'
import json,sys,os,time
o,p,f,token=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),sys.argv[4]
steps=[]
for line in open(os.path.join(o,'steps.tsv')):
    parts=line.rstrip('\n').split('\t')
    if parts[0] in ('PASS','FAIL') and len(parts)>=3:
        steps.append({'status':parts[0],'name':parts[1],'detail':parts[2]})
doc={
 'schemaVersion':1,'kind':'virtual_external_network_equivalence','date':'2026-12-21',
 'host':'192.168.3.223 (Ubuntu, kernel 7.0.0-48, sudo, 6 vCPU)',
 'tool':{'xray':'Xray 26.11.9 (real binary, cert-handoff-round26-codex/build/xray)','idleleo':'0.2.0-phase04 (dist/rc-1c05b26a8 signed build)'},
 'topology':{'netns':['xv-cli 10.77.10.2','xv-srv 10.77.10.1/203.0.113.1/10.77.20.2','xv-org 203.0.113.2'],
   'wan_emulation':'veth + tc netem (delay/loss/rate)','firewall_emulation':'iptables INPUT DROP on tcp/8443',
   'reality_target':'www.microsoft.com:443 via host NAT (internet egress from .223)'},
 'boundaries':['NOT a public VPS/ISP/cloud-policy measurement; single host namespaces share one kernel.',
   'EXT-01 real-CA part is substituted by local Pebble ACME (see ../ext01-pebble, 51/0).',
   'Reality target uses real public TLS site through host NAT; origin is a local HTTP server in xv-org.'],
 'checks':{'passed':p,'failed':f,'steps':steps},
}
json.dump(doc,open(os.path.join(o,'summary.json'),'w'),indent=2,ensure_ascii=False)
PY
tail -3 "$OUT/steps.tsv"
