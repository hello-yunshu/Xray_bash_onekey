#!/usr/bin/env bash
set -euo pipefail

IMAGE=${IMAGE:-xray-onekey:smoke-20261203-xray26.11.9}
EVIDENCE=${EVIDENCE:-${PWD}/signed-xray-evidence}
CANDIDATE=${CANDIDATE:-${PWD}/build/idleleo}
mkdir -p "$EVIDENCE"
docker run --rm --network none \
  -v "$CANDIDATE:/candidate/idleleo:ro" \
  -v "$EVIDENCE:/evidence" \
  "$IMAGE" sh -euc '
    BIN=/candidate/idleleo
    ROOT=/evidence/root
    WORK=/evidence/work
    mkdir -p "$ROOT/usr/local/bin" "$ROOT/etc/idleleo/conf/xray" "$WORK"
    printf "%s\\n" I_ACCEPT_DISPOSABLE_SANDBOX > "$ROOT/.idleleo-phase01-sandbox"
    chmod 0600 "$ROOT/.idleleo-phase01-sandbox"
    cp /usr/local/bin/xray "$WORK/candidate-xray"
    cp /usr/local/bin/xray "$ROOT/usr/local/bin/xray"
    python3 - "$ROOT/etc/idleleo/conf/xray/config.json" <<"PY"
import json,sys
json.dump({"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"protocol":"freedom"}]},open(sys.argv[1],"w"),separators=(",",":"))
PY
    VERSION=$(/usr/local/bin/xray version | sed -n "1s/^Xray \\([^ ]*\\).*/\\1/p")
    openssl genpkey -algorithm ED25519 -out /tmp/component-test.key
    openssl pkey -in /tmp/component-test.key -pubout -out "$WORK/component-test.pub"
    python3 - "$VERSION" "$WORK/candidate-xray" "$WORK/unsigned.json" "$WORK/canonical.json" <<"PY"
import hashlib,json,sys
version,artifact,unsigned_path,canonical_path=sys.argv[1:]
data=open(artifact,"rb").read()
record={"schemaVersion":1,"component":"xray","version":version,"sha256":hashlib.sha256(data).hexdigest(),"sizeBytes":len(data),"url":artifact}
canonical=json.dumps(record,ensure_ascii=False,sort_keys=True,separators=(",",":" )).encode()
open(unsigned_path,"wb").write(json.dumps(record,ensure_ascii=False,separators=(",",":" )).encode())
open(canonical_path,"wb").write(canonical)
PY
    openssl pkeyutl -sign -inkey /tmp/component-test.key -rawin -in "$WORK/canonical.json" -out "$WORK/signature.bin"
    python3 - "$WORK/unsigned.json" "$WORK/signature.bin" "$WORK/manifest.json" <<"PY"
import base64,json,sys
m=json.load(open(sys.argv[1]));m["signature"]="ed25519:"+base64.b64encode(open(sys.argv[2],"rb").read()).decode()
json.dump(m,open(sys.argv[3],"w"),ensure_ascii=False,separators=(",",":"))
PY
    export IDLELEO_RELEASE_PUBKEY_FILE="$WORK/component-test.pub"
    "$BIN" --root "$ROOT" update xray --manifest "$WORK/manifest.json" --container --json > "$WORK/update.json"
    python3 - "$WORK/update.json" "$ROOT" "$WORK/candidate-xray" <<"PY"
import json,os,sys
report=json.load(open(sys.argv[1]));root=sys.argv[2];candidate=sys.argv[3]
assert report["verified"] and report["health"] and not report["restarted"] and not report["rolledBack"],report
assert report["action"]=="reinstall",report
assert open(root+"/usr/local/bin/xray","rb").read()==open(candidate,"rb").read()
assert open(report["backupPath"],"rb").read()==open(candidate,"rb").read()
print(json.dumps(report,sort_keys=True))
PY
    BACKUP=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[\"backupPath\"])" "$WORK/update.json")
    echo source_image_xray_sha256=$(sha256sum /usr/local/bin/xray | cut -c1-64)
    echo candidate_sha256=$(sha256sum $WORK/candidate-xray | cut -c1-64)
    echo installed_sha256=$(sha256sum $ROOT/usr/local/bin/xray | cut -c1-64)
    echo backup_sha256=$(sha256sum $BACKUP | cut -c1-64)
    $ROOT/usr/local/bin/xray run -test -config $ROOT/etc/idleleo/conf/xray/config.json > $WORK/xray-health.log 2>&1
    echo real_xray_config_test=passed
    cp "$WORK/manifest.json" "$WORK/manifest-tampered.json"
    python3 - "$WORK/manifest-tampered.json" <<"PY"
import json,sys
p=sys.argv[1];m=json.load(open(p));m["version"]="99.99.99";json.dump(m,open(p,"w"),separators=(",",":"))
PY
    before=$(sha256sum "$ROOT/usr/local/bin/xray" | cut -d" " -f1)
    if "$BIN" --root "$ROOT" update xray --manifest "$WORK/manifest-tampered.json" --container --json > "$WORK/tampered.out" 2> "$WORK/tampered.err"; then
      echo "tampered manifest unexpectedly accepted" >&2; exit 1
    fi
    grep -q "signature verification failed" "$WORK/tampered.err"
    after=$(sha256sum "$ROOT/usr/local/bin/xray" | cut -d" " -f1)
    test "$before" = "$after"
    test "$(find "$ROOT/etc/idleleo/backup" -type f | wc -l)" -eq 1
    echo "tampered_signature_rejected=true writes=0 backups=1"
    rm -f /tmp/component-test.key
    rm -f "$WORK/signature.bin" "$WORK/canonical.json" "$WORK/unsigned.json"
    rm -f "$WORK/candidate-xray" "$ROOT/usr/local/bin/xray" "$BACKUP"
  ' > "$EVIDENCE/run.log" 2>&1
