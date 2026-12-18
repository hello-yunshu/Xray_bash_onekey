set -euo pipefail
bin=${1:?candidate path}
w=$(mktemp -d ~/codex-context-XXXXXX)
echo "$w"
name=idleleo-context-${w##*-}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --privileged --network bridge -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY -v "$bin:/opt/candidate/idleleo:ro" idleleo-r3-base:20261204
for i in $(seq 1 30); do docker exec "$name" systemctl is-active xray >/dev/null 2>&1 && break; sleep 1; done
docker exec "$name" sha256sum /opt/candidate/idleleo | tee "$w/candidate.txt"
baseline=${2:?baseline path}
docker cp "$baseline" "$name:/tmp/idleleo-baseline"
for b in /tmp/idleleo-baseline /opt/candidate/idleleo; do
    docker exec "$name" "$b" --lang en xray config edit --server-names staticview.microsoft.com --dry-run --json --container > "$w/${b##*/}.raw"
done
cmp "$w/idleleo-baseline.raw" "$w/idleleo.raw"
printf '%s\n' 'dry-run JSON byte-identical' > "$w/cli-compat.txt"
PYTHONPATH="$HOME/r4-harness" python3 - "$name" "$w" <<'PY'
from pathlib import Path
import subprocess,sys
from r3_capture import MenuPTY
c,w=sys.argv[1],Path(sys.argv[2])
def snapshot():
    return subprocess.check_output(["docker","exec",c,"sha256sum","/etc/idleleo/conf/xray/config.json"])
before=snapshot()
for lang,warning in (
    ("zh","分享前，请核对客户端实际连接的地址。"),
    ("en","Before sharing, verify the address clients will connect to."),
):
    m=MenuPTY(c,w,lang)
    try:
        m.until()
        for key in ("1","5","2"):
            m.send(key)
            m.drain(quiet=1)
        m.index=len(m.transcript)
        m.send("staticview.microsoft.com")
        m.until(warning.encode(),45)
        m.drain()
        assert b"share links use the Reality SNI" not in m.transcript[m.index:]
        m.save(f"config-preview-{lang}")
        m.send("0")
        m.drain()
        m.save(f"config-preview-cancel-{lang}")
        assert before==snapshot()
    except Exception:
        m.save(f"config-preview-failed-{lang}")
        raise
    finally:
        m.close()
(w/"zero-write.txt").write_bytes(before+b"identical=yes\n")
PY
