set -euo pipefail
bin=${1:?candidate path}
w=$(mktemp -d ~/codex-context-XXXXXX)
echo "$w"
name=idleleo-context-${w##*-}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --privileged --network bridge -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY -v "$bin:/opt/candidate/idleleo:ro" idleleo-r3-base:20261204
for i in $(seq 1 30); do docker exec "$name" systemctl is-active xray >/dev/null 2>&1 && break; sleep 1; done
docker exec "$name" sha256sum /opt/candidate/idleleo | tee "$w/candidate.txt"
docker exec "$name" sha256sum /etc/idleleo/conf/xray/config.json >"$w/before.txt"
PYTHONPATH="$HOME/r4-harness" python3 - "$name" "$w" <<'PY'
from pathlib import Path
import sys
from r3_capture import MenuPTY
name,w=sys.argv[1],Path(sys.argv[2])
m=MenuPTY(name,w,"fa",40,24)
try:
    m.until()
    m.save("home-fa-before-40x24")
    m.send("L")
    m.until(b"English")
    m.until()
    m.save("languages-fa-40x24")
    m.send("2")
    m.drain()
    m.send("0")
    m.until(b"Nodes and sharing")
    m.until("Choose an action › ".encode())
    m.save("home-after-switch-en-40x24")
    m.send("0")
    assert m.proc.wait(timeout=10)==0
finally:
    m.close()
PY
docker exec "$name" sha256sum /etc/idleleo/conf/xray/config.json >"$w/after.txt"
cmp "$w/before.txt" "$w/after.txt"
