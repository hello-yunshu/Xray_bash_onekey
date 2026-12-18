#!/bin/bash
# Round159 engine install/upgrade with preserved config and history.
set -u
I=/tmp/idleleo
CFG=/etc/idleleo/conf/xray/config.json
META=/etc/idleleo/v1/metadata.json
JOURNAL=/var/lib/idleleo/transactions/phase01.json

snapshot() {
  echo "config_sha=$(sha256sum $CFG | awk '{print $1}')"
  python3 - "$META" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print("engineVersion=%s port=%s updatedAt=%s" % (d["install"]["engineVersion"], d["install"]["port"], d["updatedAt"]))
PY
  python3 - "$JOURNAL" <<'PY'
import json,sys
print("journal_entries=%d" % len(json.load(open(sys.argv[1]))))
PY
  echo "units=$(systemctl is-active xray nginx | tr '\n' ' ')"
  echo "listeners=$(ss -ltn | awk '{print $4}' | grep -E ':(8443|10000|10085)$' | sort -u | tr '\n' ',')"
  $I --lang en xray user list --path "$CFG"
}

echo "=== 1. PRE (current candidate 26.11.9)"
/tmp/xray version | head -1
snapshot

echo "=== 2. INSTALL OLD ENGINE 26.10.31 (--keep-config)"
$I --lang zh xray install --binary /tmp/xray-old --mode tls --transport ws --port 8443 \
  --domain example.com --cert /etc/idleleo/cert/xray.crt --cert-key /etc/idleleo/cert/xray.key \
  --keep-config --json > /tmp/old-install.json 2>/tmp/old-install.err
echo "old_install_rc=$?"
python3 - /tmp/old-install.json <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print(json.dumps({k:d.get(k) for k in ("mode","transport","configSha256","preservedConfig","serviceActive","serviceEnabled","nginxVerified")}, ensure_ascii=False))
PY
tail -3 /tmp/old-install.err
/tmp/xray version | head -1
snapshot

echo "=== 3. UPGRADE TO CURRENT CANDIDATE 26.11.9 (--keep-config)"
$I --lang zh xray install --binary /tmp/xray --mode tls --transport ws --port 8443 \
  --domain example.com --cert /etc/idleleo/cert/xray.crt --cert-key /etc/idleleo/cert/xray.key \
  --keep-config --json > /tmp/new-install.json 2>/tmp/new-install.err
echo "upgrade_rc=$?"
python3 - /tmp/new-install.json <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print(json.dumps({k:d.get(k) for k in ("mode","transport","configSha256","preservedConfig","serviceActive","serviceEnabled","nginxVerified")}, ensure_ascii=False))
PY
tail -3 /tmp/new-install.err
/tmp/xray version | head -1
snapshot

echo "=== 4. status after upgrade"
$I --lang en status --json | python3 -c 'import json,sys;d=json.load(sys.stdin);print(json.dumps({"tls":d["tls"],"transport":d["transport"],"config":d["config"],"service":d["service"],"drift":d["drift"]},ensure_ascii=False))'
