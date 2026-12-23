#!/usr/bin/env bash
# 05-install-transports.sh — 用 idleleo 在隔离沙箱生成 grpc / xhttp 配置，真实 xray -test 校验。
# 复用 03 的隔离 mountns（tmpfs /var/log）方案；不改产品源码。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EV="$HERE/../evidence"
mkdir -p "$EV"
ROOT_BASE="$HERE/../sandboxes"
XRAY="${XRAY:-$HERE/../bin/xray}"
IDLELEO="${IDLELEO:-$HERE/../bin/idleleo}"

install_one() {
  transport="$1"; port="$2"; root="$ROOT_BASE/sr-$transport"
  rm -rf "$root"; mkdir -p "$root/etc/idleleo/share/xray"
  printf 'I_ACCEPT_DISPOSABLE_SANDBOX' > "$root/.idleleo-phase01-sandbox"
  cp "$HERE/../bin/geoip.dat" "$HERE/../bin/geosite.dat" "$root/etc/idleleo/share/xray/"
  IDLELEO="$HERE/../bin/idleleo" XRAY="$HERE/../bin/xray" ROOT="$root" PORT="$port" TRANSPORT="$transport" \
  unshare -Urm bash -c '
    mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/xray &&
    "$IDLELEO" --root "$ROOT" --lang en --json xray install \
      --binary "$XRAY" --mode reality --transport "$TRANSPORT" \
      --server-names "www.example.com" --domain "www.example.com" \
      --port "$PORT" --no-service --allow-non-loopback
  ' > "$EV/05-install-$transport.json" 2> "$EV/05-install-$transport.err"
  echo "[$transport] install rc=$?"
  conf="$root/etc/idleleo/conf/xray/config.json"
  if [ -f "$conf" ]; then
    XRAY="$XRAY" unshare -Urm bash -c 'mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/xray && "$XRAY" -test -config "'"$conf"'"' \
      > "$EV/05-xray-test-$transport.txt" 2>&1
    echo "[$transport] xray -test exit=$? ($(grep -c "Configuration OK" "$EV/05-xray-test-$transport.txt") OK)"
    python3 -c "
import json
c=json.load(open('$conf'))
for i in c['inbounds']:
    s=i['streamSettings']
    print('  ', i['tag'], 'port=', i['port'], 'net=', s['network'], 'sec=', s.get('security'))
"
  else
    echo "[$transport] config missing; stderr:"; cat "$EV/05-install-$transport.err"
  fi
}

install_one grpc 13458
install_one xhttp 13459
