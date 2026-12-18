#!/bin/bash
# Round159b: prove the installed engine binary actually changed, config/users kept.
set -u
I=/tmp/idleleo
CFG=/etc/idleleo/conf/xray/config.json
META=/etc/idleleo/v1/metadata.json

report() {
  echo "installed_binary=$(/usr/local/bin/xray version | head -1)"
  echo "config_sha=$(sha256sum $CFG | awk '{print $1}')"
  python3 - "$META" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print("meta_engineVersion=%s meta_port=%s" % (d["install"]["engineVersion"], d["install"]["port"]))
PY
  $I --lang en xray user list --path "$CFG"
  echo "units=$(systemctl is-active xray nginx | tr '\n' ' ')"
  echo "listen=$(ss -ltn | awk '{print $4}' | grep -E ':(80|443|10000|10085)$' | sort -u | tr '\n' ',')"
}

echo "=== A. install old engine 26.10.31 (--keep-config)"
$I --lang zh xray install --binary /tmp/xray-old --mode tls --transport ws --port 8443 \
  --domain example.com --cert /etc/idleleo/cert/xray.crt --cert-key /etc/idleleo/cert/xray.key \
  --keep-config --json > /tmp/a.json 2>/tmp/a.err
echo "rc=$?"; python3 -c 'import json;d=json.load(open("/tmp/a.json"));print({k:d.get(k) for k in ("configSha256","preservedConfig","serviceActive","nginxVerified")})'
report

echo "=== B. upgrade to current candidate 26.11.9 (--keep-config)"
$I --lang zh xray install --binary /tmp/xray --mode tls --transport ws --port 8443 \
  --domain example.com --cert /etc/idleleo/cert/xray.crt --cert-key /etc/idleleo/cert/xray.key \
  --keep-config --json > /tmp/b.json 2>/tmp/b.err
echo "rc=$?"; python3 -c 'import json;d=json.load(open("/tmp/b.json"));print({k:d.get(k) for k in ("configSha256","preservedConfig","serviceActive","nginxVerified")})'
report

echo "=== C. re-apply the public port 8443 through the product and verify"
$I --lang en xray config edit --public-port 8443 --yes --json > /tmp/c.json 2>/tmp/c.err
echo "rc=$?"
python3 -c 'import json;d=json.load(open("/tmp/c.json"));print({k:d.get(k) for k in ("changed","nginxUpdated","nginxVerified","oldSha256","newSha256")})'
$I --lang en status --json | python3 -c 'import json,sys;d=json.load(sys.stdin);print(json.dumps({"config":d["config"],"service":d["service"],"drift":d["drift"]},ensure_ascii=False))'
echo "listen=$(ss -ltn | awk '{print $4}' | grep -E ':(443|8443|10000|10085)$' | sort -u | tr '\n' ',')"
