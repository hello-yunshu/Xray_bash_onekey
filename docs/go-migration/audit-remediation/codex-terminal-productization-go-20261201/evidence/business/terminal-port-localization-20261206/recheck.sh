set -euo pipefail
w=$(mktemp -d ~/codex-port-impact-XXXXXX)
echo "$w"
name=idleleo-port-impact-${w##*-}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
bin=${1:?candidate binary path required}
old=${2:?baseline binary path required}
docker run -d --name "$name" --privileged --network bridge -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY -v "$bin:/opt/candidate/idleleo:ro" -v "$old:/opt/baseline/idleleo:ro" idleleo-r3-base:20261204
for i in $(seq 1 30); do docker exec "$name" systemctl is-active xray >/dev/null 2>&1 && break; sleep 1; done
docker exec "$name" sha256sum /opt/candidate/idleleo > "$w/candidate.txt"
docker exec "$name" ss -ltn > "$w/before.txt"
for variant in baseline candidate; do
  rc=0
  docker exec "$name" "/opt/$variant/idleleo" --lang en xray config edit --public-port 9443 --port 9443 --dry-run --json --container >"$w/$variant-cli.out" 2>"$w/$variant-cli.err" || rc=$?
  printf '%s\n' "$rc" >"$w/$variant-cli.rc"
  test "$rc" -ne 0
done
for suffix in out err rc; do
  cmp "$w/baseline-cli.$suffix" "$w/candidate-cli.$suffix"
done
echo "CLI compatibility: stdout, stderr and exit code identical" | tee "$w/cli-verdict.txt"
PYTHONPATH="$HOME/r4-harness" python3 - "$name" "$w" <<'PY'
import sys, subprocess
from pathlib import Path
from r3_capture import MenuPTY
c,w=sys.argv[1],Path(sys.argv[2])
def hash_config():
    return subprocess.check_output(["docker","exec",c,"sha256sum","/etc/idleleo/conf/xray/config.json"])
start=hash_config()
for lang in ("en","zh","fr","fa","ru","ko"):
    for cols,rows in ((40,24),(80,24),(120,40)):
        m=MenuPTY(c,w,lang,cols,rows)
        try:
            m.until()
            for value in ("1","4","9443"):
                m.send(value)
                m.drain(quiet=.45)
            assert b"9443" in m.transcript
            assert b"(9403, 9404, 9443, 9444)" not in m.transcript
            m.save(f"port-rejected-{lang}-{cols}x{rows}")
            m.send("?")
            m.drain(quiet=.45)
            if cols==40:
                m.save(f"port-rejected-help-{lang}-{cols}x{rows}")
            m.send("0")
            m.drain(quiet=.45)
            m.send("0")
            m.drain(quiet=.45)
        finally:
            m.close()
assert start==hash_config()
(w/"reject-zero-write.txt").write_bytes(start+b"identical=yes\n")
m=MenuPTY(c,w,"en")
try:
    m.until()
    m.send("1")
    m.until()
    m.send("4")
    m.until(b"public port")
    m.send("8443")
    m.until("Confirm › ".encode(),90)
    m.send("1")
    m.until(b"Client request on the new port succeeded",120)
    m.until()
    m.save("port-success-en-80x24")
    after=hash_config()
    assert after!=start
    m.send("?")
    m.until(b"Help / Change public entry port")
    m.until()
    m.save("port-success-help-en-80x24")
    m.send("0")
    m.until(b"Client request on the new port succeeded")
    m.until()
    assert after==hash_config()
finally:
    m.close()
PY
docker exec "$name" ss -ltn > "$w/after.txt"
docker exec "$name" /opt/candidate/idleleo --lang en xray config edit --public-port 443 --port 443 --yes --json --container >"$w/revert.raw"
python3 - "$w" <<'PY'
import json,sys
from pathlib import Path
w=Path(sys.argv[1])
d=json.loads((w/"revert.raw").read_text())
assert d["realityProbe"].startswith("ok:")
(w/"revert-probe.txt").write_text(d["realityProbe"]+"\n")
PY
docker exec "$name" sha256sum /etc/idleleo/conf/xray/config.json > "$w/revert-sha.txt"
diff <(head -1 "$w/reject-zero-write.txt") "$w/revert-sha.txt"
