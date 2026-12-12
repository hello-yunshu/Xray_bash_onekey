set -euo pipefail
bin=${1:?candidate path}
w=$(mktemp -d ~/codex-context-XXXXXX)
echo "$w"
name=idleleo-context-${w##*-}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --privileged --network bridge -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY -v "$bin:/opt/candidate/idleleo:ro" idleleo-r3-base:20261204
for i in $(seq 1 30); do docker exec "$name" systemctl is-active xray >/dev/null 2>&1 && break; sleep 1; done
docker exec "$name" sha256sum /opt/candidate/idleleo | tee "$w/candidate.txt"
PYTHONPATH="$HOME/r4-harness" python3 - "$name" "$w" <<'PY'
from pathlib import Path
import sys
from r3_capture import MenuPTY
c,w=sys.argv[1],Path(sys.argv[2])
for lang,cols in (("en",80),("zh",40)):
    m=MenuPTY(c,w,lang,cols,24)
    try:
        m.until()
        for key in ("2","1"):
            m.send(key)
            m.drain(quiet=1)
        screen=bytes(m.transcript[m.index:])
        assert b"visual-user" in screen
        assert b"Add a user" in screen or "添加用户".encode() in screen
        m.save(f"users-objects-{lang}-{cols}x24")
    finally:
        m.close()
PY

docker exec "$name" sha256sum /etc/idleleo/conf/xray/config.json > "$w/before.txt"
python3 "$HOME/r4-harness/r3_capture.py" "$name" "$w" port-preview
docker exec "$name" sha256sum /etc/idleleo/conf/xray/config.json > "$w/after.txt"
cmp "$w/before.txt" "$w/after.txt"
