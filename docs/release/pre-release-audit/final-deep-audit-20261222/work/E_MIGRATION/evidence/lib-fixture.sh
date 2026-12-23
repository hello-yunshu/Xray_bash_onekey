# E_MIGRATION shared fixture builder (disposable sandbox roots only).
# Usage: new_fixture ROOT TLS_MODE  (Reality|TLS|None|XTLS|Unknown)
set -u

EV="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK=/tmp/idleleo-audit-e/work
BIN=/tmp/idleleo-audit-e/idleleo
RECOVER_BIN=/tmp/idleleo-audit-e/idleleo-recover
SANDBOX_MARKER_VALUE="I_ACCEPT_DISPOSABLE_SANDBOX"

new_fixture() {
  local root="$1" mode="${2:-Reality}"
  rm -rf "$root"
  mkdir -p "$root/etc/idleleo/conf/xray" "$root/etc/idleleo/cert" "$root/etc/idleleo/geo" \
    "$root/etc/idleleo/conf/nginx" "$root/etc/systemd/system" \
    "$root/var/spool/cron/crontabs" "$root/usr/bin" "$root/opt/idleleo/bin"
  printf '%s\n' "$SANDBOX_MARKER_VALUE" > "$root/.idleleo-phase01-sandbox"

  # legacy install.sh (recovery backup in bridge snapshot)
  printf '#!/bin/sh\n# legacy Bash manager v3.3.7 fixture\n' > "$root/etc/idleleo/install.sh"
  chmod 0755 "$root/etc/idleleo/install.sh"

  # install_config.json (Bash sidecar)
  local tls_field="$mode"
  if [ "$mode" = "Unknown" ]; then tls_field="Shadowsocks"; fi
  cat > "$root/etc/idleleo/conf/install_config.json" <<EOF
{
  "role": "node",
  "shell_mode": "Node",
  "transport_mode": "raw",
  "host": "node.example.com",
  "port": 443,
  "tls": "$tls_field",
  "net": "tcp",
  "reality_add_nginx": "off",
  "reality_nginx_sni_guard": "on",
  "relay_backend_host": "",
  "relay_backend_port": 0,
  "relay_listen_port": 0,
  "shell_version": "3.3.7",
  "xray_version": "25.10.30",
  "id": "11111111-1111-1111-1111-111111111111",
  "idc": "idc-legacy-uuidv5-mapping",
  "target": "www.example.com",
  "spiderx_path": "/spiderx-a",
  "serverNames": ["www.example.com", "node.example.com"],
  "reality_clients": {
    "11111111-1111-1111-1111-111111111111": {"shortIds": "abcdef0123456789", "spiderx_path": "/spiderx-a"},
    "22222222-2222-2222-2222-222222222222": {"shortIds": "0123456789abcdef", "spiderx_path": "/spiderx-b"}
  },
  "multi_user": "yes"
}
EOF

  # runtime xray config
  local tls_block=""
  local reality_block=""
  if [ "$mode" = "Reality" ]; then
    reality_block='        "realitySettings": {
          "show": false,
          "dest": "www.example.com:443",
          "serverNames": ["www.example.com", "node.example.com"],
          "privateKey": "wFgN9vKpQrStUvWxYz1234567890abcdefghijklmn",
          "shortIds": ["abcdef0123456789", "0123456789abcdef"]
        }'
  elif [ "$mode" = "TLS" ]; then
    tls_block='        "tlsSettings": {
          "serverName": "node.example.com",
          "certificateFile": "/etc/idleleo/cert/xray.crt",
          "keyFile": "/etc/idleleo/cert/xray.key"
        }'
  fi
  cat > "$root/etc/idleleo/conf/xray/config.json" <<EOF
{
  "log": { "loglevel": "warning" },
  "dns": { "servers": ["1.1.1.1", "8.8.8.8"] },
  "routing": { "domainStrategy": "IPIfNonMatch", "rules": [] },
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "11111111-1111-1111-1111-111111111111", "email": "user-a", "flow": "xtls-rprx-vision" },
          { "id": "22222222-2222-2222-2222-222222222222", "email": "user-b", "flow": "xtls-rprx-vision" }
        ],
        "decryption": ""
      },
      "streamSettings": {
        "network": "tcp",
$reality_block
$tls_block
      }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "block" }
  ]
}
EOF

  # certs: xray.key deliberately 0644 so a permission fix is recorded;
  # .user-managed marker denotes an externally managed certificate.
  cat > "$root/etc/idleleo/cert/xray.crt" <<'EOF'
-----BEGIN FAKE CERT-----
fixture cert
-----END FAKE CERT-----
EOF
  cat > "$root/etc/idleleo/cert/xray.key" <<'EOF'
-----BEGIN FAKE PRIVATE KEY-----
fixture key material
-----END FAKE PRIVATE KEY-----
EOF
  chmod 0644 "$root/etc/idleleo/cert/xray.key"
  printf '%s\n' 'managed externally; do not auto-renew' > "$root/etc/idleleo/cert/.user-managed"

  # legacy geo directory (bridged as custom item)
  printf 'geoip fixture\n' > "$root/etc/idleleo/geo/geoip.dat"
  printf 'geosite fixture\n' > "$root/etc/idleleo/geo/geosite.dat"

  # systemd units
  printf '[Unit]\nDescription=xray fixture\n[Service]\nUser=root\nExecStart=/usr/local/bin/xray -config /etc/idleleo/conf/xray/config.json\n[Install]\nWantedBy=multi-user.target\n' \
    > "$root/etc/systemd/system/xray.service"
  printf '[Unit]\nDescription=nginx fixture\n[Service]\nUser=root\nExecStart=/usr/local/nginx/sbin/nginx\n[Install]\nWantedBy=multi-user.target\n' \
    > "$root/etc/systemd/system/nginx.service"

  # root crontab: 4 project lines + one unrelated user job that must survive.
  cat > "$root/var/spool/cron/crontabs/root" <<EOF
*/5 * * * * /etc/idleleo/auto_update.sh
15 3 * * * /etc/idleleo/ssl_update.sh
30 4 * * * /etc/idleleo/geo_update.sh
*/10 * * * * /etc/idleleo/xray_stats.sh
*/20 * * * * /usr/local/bin/housekeeping.sh
EOF

  # legacy entry (regular script, not a symlink)
  printf '#!/bin/sh\nexec /etc/idleleo/install.sh "\$@"\n' > "$root/usr/bin/idleleo"
  chmod 0755 "$root/usr/bin/idleleo"
}

# Semantic snapshot: hash every managed-ish file under ROOT (excluding bridge
# journal/snapshot/plan/transactions which are migration artifacts themselves).
semantic_snapshot() {
  local root="$1" out="$2"
  : > "$out"
  ( cd "$root" && find . -type f \
      ! -path './.idleleo-phase01-sandbox' \
      ! -path './var/lib/idleleo/bridge/*' \
      ! -path './var/lib/idleleo/transactions/*' \
      ! -path './var/log/idleleo/*' \
      -print0 | sort -z | xargs -0 sha256sum ) >> "$out"
}
