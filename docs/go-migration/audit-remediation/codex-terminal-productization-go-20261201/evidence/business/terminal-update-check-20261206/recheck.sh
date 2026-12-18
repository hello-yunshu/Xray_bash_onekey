set -euo pipefail
bin=${1:?candidate path}
signer=${2:?signer path}
w=$(mktemp -d ~/codex-update-check-XXXXXX)
echo "$w"
name=idleleo-update-check-${w##*-}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --privileged --network none -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY -e IDLELEO_RELEASE_PUBKEY_FILE=/tmp/test-signing/pub.pem -v "$bin:/opt/candidate/idleleo:ro" idleleo-r3-base:20261204
for i in $(seq 1 30); do docker exec "$name" systemctl is-active xray >/dev/null 2>&1 && break; sleep 1; done
docker cp "$signer" "$name:/tmp/sign-fixture.sh"
docker exec -i "$name" bash -s <<'INNER'
set -euo pipefail
install -d -m 0700 /tmp/test-signing
mkdir -p /tmp/test-origin
openssl genpkey -algorithm Ed25519 -out /tmp/test-signing/key.pem
openssl pkey -in /tmp/test-signing/key.pem -pubout -out /tmp/test-signing/pub.pem
cp /opt/candidate/idleleo /tmp/test-origin/candidate-linux-amd64
asset=/tmp/test-origin/candidate-linux-amd64
jq -n --arg digest "$(sha256sum "$asset" | cut -d' ' -f1)" --argjson bytes "$(stat -c %s "$asset")" '{schemaVersion:1,channel:"go",version:"0.2.1-phase04",assets:{"linux-amd64":{name:"candidate-linux-amd64",sha256:$digest,size:$bytes}}}' >/tmp/test-signing/manifest.json
bash /tmp/sign-fixture.sh /tmp/test-signing/manifest.json /tmp/test-signing/key.pem signature >/tmp/test-origin/manifest.json
INNER
docker exec -d "$name" python3 -m http.server 18080 --directory /tmp/test-origin --bind 127.0.0.1
for i in $(seq 1 20); do docker exec "$name" curl -fsS http://127.0.0.1:18080/manifest.json >/dev/null 2>&1 && break; sleep 1; done
docker exec "$name" /opt/candidate/idleleo --lang en update configure --container --manifest-url http://127.0.0.1:18080/manifest.json --json > "$w/configure.txt"
docker exec "$name" sha256sum /opt/candidate/idleleo /etc/idleleo/release/channel.json /etc/idleleo/conf/xray/config.json > "$w/before.txt"
PYTHONPATH="$HOME/r4-harness" python3 - "$name" "$w" <<'PY'
import sys
from pathlib import Path
from r3_capture import MenuPTY
c,w=sys.argv[1],Path(sys.argv[2])
for lang,verified in (("zh","未安装任何内容。"),("en","Nothing was installed.")):
    m=MenuPTY(c,w,lang)
    try:
        m.until()
        for key in ("6","1"):
            m.send(key)
            m.until()
        m.save(f"updates-navigation-{lang}-80x24")
        m.send("2")
        m.until(verified.encode(),45)
        m.drain()
        m.save(f"updates-check-{lang}-80x24")
        m.send("0")
        m.until()
    except Exception:
        m.save(f"updates-failed-{lang}-80x24")
        raise
    finally:
        m.close()
PY
docker exec "$name" sha256sum /opt/candidate/idleleo /etc/idleleo/release/channel.json /etc/idleleo/conf/xray/config.json > "$w/after.txt"
cmp "$w/before.txt" "$w/after.txt"
