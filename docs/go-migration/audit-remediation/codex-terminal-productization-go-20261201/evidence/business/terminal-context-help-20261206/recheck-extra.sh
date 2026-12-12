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
import subprocess,sys
from r3_capture import MenuPTY
c,w=sys.argv[1],Path(sys.argv[2])
def snapshot():
    return subprocess.check_output(["docker","exec",c,"sha256sum","/etc/idleleo/conf/xray/config.json"])
before=snapshot()
for label,keys,title,returned in (
    ("config-chooser",("1","5"),b"Choose what to change",b"Choose what to change"),
    ("config-transport",("1","5","1"),b"Enter one of: ws, grpc, xhttp, raw.",b"New transport"),
    ("migration",("6","4","1"),b"Legacy migration",b"Legacy migration"),
):
    m=MenuPTY(c,w,"en")
    try:
        m.until()
        for key in keys:
            m.send(key)
            m.drain(quiet=1)
        m.index=len(m.transcript)
        m.send("?")
        m.drain()
        section=bytes(m.transcript[m.index:])
        assert b"Help" in section and title in section and b"Usage" not in section, repr(section)
        m.save(f"context-{label}-help")
        m.index=len(m.transcript)
        m.send("0")
        m.until(returned,15)
        m.drain()
        m.save(f"context-{label}-return")
        if label=="config-transport":
            m.send("0")
            m.drain()
            m.save("context-config-transport-cancel")
    finally:
        m.close()
assert before==snapshot()
(w/"zero-write.txt").write_bytes(before+b"identical=yes\n")
PY
