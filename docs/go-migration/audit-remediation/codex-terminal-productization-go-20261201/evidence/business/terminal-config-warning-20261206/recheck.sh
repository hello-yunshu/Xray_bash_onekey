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
m=MenuPTY(c,w,"en")
try:
    m.until()
    for key in ("1","5","2"):
        m.send(key)
        m.drain(quiet=1)
    m.send("staticview.microsoft.com")
    m.until(b"Confirm",60)
    m.drain()
    m.index=len(m.transcript)
    m.send("1")
    m.until(b"Client connection was not verified.",45)
    m.until(b"Review the warnings in execution details.")
    m.until()
    m.save("config-edit-warning-summary-en")
    assert b"share links use the Reality SNI" not in m.transcript[m.index-850:]
    after=snapshot()
    assert before!=after
    m.send("2")
    m.until(b"share links use the Reality SNI")
    m.until()
    m.save("config-edit-warning-details-en")
    m.send("L")
    m.until(b"English")
    m.until()
    m.send("1")
    m.drain()
    m.send("0")
    m.drain()
    m.index=len(m.transcript)
    m.send("0")
    m.until("配置已提交".encode())
    m.until("请在执行详情中查看警告。".encode())
    m.until("选择操作".encode())
    m.save("config-edit-warning-summary-zh")
    assert after==snapshot()
    (w/"navigation-zero-write.txt").write_bytes(after+b"identical=yes\n")
except Exception:
    m.save("config-edit-warning-failed-attempt")
    raise
finally:
    m.close()
PY
docker exec "$name" systemctl is-active xray | tee "$w/service.txt"
