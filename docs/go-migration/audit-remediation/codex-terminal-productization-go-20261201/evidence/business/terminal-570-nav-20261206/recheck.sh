set -euo pipefail
bin=${1:?candidate path}
w=$(mktemp -d ~/codex-context-XXXXXX)
echo "$w"
name=idleleo-context-${w##*-}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --privileged --network bridge -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY -v "$bin:/opt/candidate/idleleo:ro" idleleo-r3-base:20261204
for i in $(seq 1 30); do docker exec "$name" systemctl is-active xray >/dev/null 2>&1 && break; sleep 1; done
docker exec "$name" sha256sum /opt/candidate/idleleo | tee "$w/candidate.txt"
catalog=${2:?catalog path}
docker exec "$name" sha256sum /etc/idleleo/conf/xray/config.json >"$w/before.txt"
PYTHONPATH="$HOME/r4-harness" python3 - "$name" "$w" "$catalog" <<'PY'
from pathlib import Path
import json,re,sys
from r3_capture import MenuPTY
c,w,catalog=sys.argv[1],Path(sys.argv[2]),Path(sys.argv[3])
entries=json.loads(catalog.read_text())["messages"]
def label(lang,key):
    return entries[key]["translations"][lang].encode()
def action(m,key,anchor=None):
    start=len(m.transcript)
    m.index=start
    m.send(key)
    m.drain(quiet=.35)
    if anchor is not None:
        text=re.sub(re.escape(bytes((27,)))+rb"\[[0-9;?]*[A-Za-z]",b"",m.transcript[start:])
        assert b"".join(anchor.split()) in b"".join(text.split()), (m.lang,m.cols,m.rows,key,anchor)
for lang in ("en","zh","fr","fa","ru","ko"):
    for cols,rows in ((40,24),(80,24),(120,40)):
        tag=f"{lang}-{cols}x{rows}"
        m=MenuPTY(c,w,lang,cols,rows)
        try:
            m.until()
            m.save(f"home-{tag}")
            action(m,"L",b"English")
            m.save(f"language-{tag}")
            action(m,"0",label(lang,"menu.category.1"))
            action(m,"2",label(lang,"menu.category.2"))
            action(m,"1",b"visual-user")
            m.save(f"users-{tag}")
            action(m,"0")
            action(m,"0",label(lang,"menu.category.1"))
            action(m,"1")
            action(m,"4")
            action(m,"8443",b"8443")
            m.save(f"port-preview-{tag}")
            action(m,"0",label(lang,"menu.cancelled"))
            m.save(f"port-cancel-{tag}")
        except Exception:
            m.save(f"failed-{tag}")
            raise
        finally:
            m.close()
PY
docker exec "$name" sha256sum /etc/idleleo/conf/xray/config.json >"$w/after.txt"
cmp "$w/before.txt" "$w/after.txt"
