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
from r3_capture import MenuPTY
import subprocess,sys
c,w=sys.argv[1],Path(sys.argv[2])
def capture(lang,cols,rows,label,**flags):
    m=MenuPTY(c,w,lang,cols,rows,**flags)
    try:
        m.drain(quiet=.6)
        assert b"443" in m.transcript and b"Reality" in m.transcript
        m.save(label)
    finally:
        m.close()
for lang in ("zh","en","fr","fa","ru","ko"):
    for cols,rows in ((40,24),(80,24),(120,40)):
        capture(lang,cols,rows,f"home-{lang}-{cols}x{rows}")
capture("en",40,24,"home-ascii-40x24",ascii_mode=True)
capture("en",80,24,"home-nocolor-80x24",no_color=True)
subprocess.run(["docker","exec",c,"systemctl","stop","xray"],check=True)
capture("zh",80,24,"home-fault-zh-80x24")
PY
