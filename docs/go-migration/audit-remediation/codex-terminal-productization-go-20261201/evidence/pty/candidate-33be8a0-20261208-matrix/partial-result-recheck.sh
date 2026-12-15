#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=/home/ubuntu/xray-go-work/d2-14-round21/screen-matrix-33be8a0
w=$(mktemp -d "$WORK/partial-result-XXXXXX")
echo "$w"
name=idleleo-r4-partial-${w##*-}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
candidate="$WORK/build/idleleo"
test "$(sha256sum "$candidate" | cut -d' ' -f1)" = dacf58d513be9efa66b2215ce3acf202d8a0b1854b92868a4d95bdadacfd3780

docker run -d --name "$name" --privileged --network bridge --cgroupns=host \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  -e IDLELEO_NGINX_CACHE=/seed/nginx \
  -v /home/ubuntu/.cache/xray-audit/nginx/2026.10.15.7679:/seed/nginx:ro \
  -v /home/ubuntu/xray-go-work/repo/tests/go-parity/.cache/xray-linux-amd64/xray:/seed/xray:ro \
  -v "$candidate:/opt/candidate/idleleo:ro" idleleo-e2e:24.04 >/dev/null
docker inspect "$name" --format '{{.Id}}' >"$w/container-id.txt"
docker inspect "$name" --format '{{.Image}}' >"$w/container-image-id.txt"
for _ in $(seq 1 30); do
  s=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
  [[ "$s" == running || "$s" == degraded ]] && break
  sleep 1
done
docker exec "$name" sha256sum /opt/candidate/idleleo | tee "$w/candidate.txt"
docker exec "$name" bash -c 'mkdir -p /etc/idleleo/cert; openssl req -new -x509 -nodes -newkey rsa:2048 -subj /CN=node.local -addext subjectAltName=DNS:node.local -days 2 -keyout /etc/idleleo/cert/xray.key -out /etc/idleleo/cert/xray.crt' >"$w/cert.log" 2>&1
docker exec "$name" /opt/candidate/idleleo --lang en xray install --binary /seed/xray \
  --mode tls --transport ws --domain node.local --cert /etc/idleleo/cert/xray.crt \
  --cert-key /etc/idleleo/cert/xray.key --port 9000 --public-port 443 --container --json >"$w/install.raw"
docker exec "$name" ss -ltn >"$w/listeners-before.txt"
mkdir -p "$w/harness"
cp "$HERE/r3_capture.py" "$w/harness/r3_capture.py"
PYTHONPATH="$w/harness" python3 - "$name" "$w" <<'PY'
import sys, subprocess
from pathlib import Path
from r3_capture import MenuPTY
name, w = sys.argv[1], Path(sys.argv[2])
def snapshot():
    return subprocess.check_output(["docker", "exec", name, "bash", "-c", "find /etc/idleleo/conf/xray /etc/idleleo/conf/nginx -type f -print0 | sort -z | xargs -0 sha256sum"])
m = MenuPTY(name, w, "en")
try:
    m.until(); m.send("1"); m.until(); m.send("4")
    m.until(b"public port"); m.send("8443")
    m.until("Confirm › ".encode(), 120); m.send("1")
    title = b"Configuration committed; business check incomplete"
    m.until(title, 120); m.until(b"Client connection was not verified."); m.until()
    m.save("result-partial-en")
    before = snapshot()
    m.send("?"); m.until(b"Help / Change public entry port")
    m.until(b"Check the running service and data plane first."); m.until()
    m.save("port-result-context-help-en")
    m.send("0"); m.until(title); m.until(); m.save("port-result-help-return-en")
    m.send("L"); m.until(b"English"); m.until(); m.send("1"); m.drain(); m.send("0")
    m.until("配置已提交，业务验证未完成".encode()); m.until("选择操作".encode())
    m.save("port-result-language-zh")
    m.send("2"); m.until("选择操作".encode()); m.save("port-result-detail-zh")
    m.send("0"); m.until("配置已提交，业务验证未完成".encode()); m.until("选择操作".encode())
    m.save("port-result-detail-return-zh")
    m.send("0"); m.until("修改对外入口端口".encode()); m.until("选择操作".encode())
    m.save("port-result-return-zh")
    after = snapshot()
    assert before == after
    (w / "navigation-zero-write.txt").write_bytes(before + b"identical=yes\n")
finally:
    m.close()
PY
docker exec "$name" ss -ltn >"$w/listeners-after.txt"
docker exec "$name" systemctl is-active xray nginx >"$w/services-after.txt"
docker exec "$name" bash -c 'openssl s_client -connect 127.0.0.1:8443 -servername node.local -verify_hostname node.local -verify_return_error -CAfile /etc/idleleo/cert/xray.crt </dev/null 2>&1 | grep "Verify return code"' >"$w/tls-handshake.txt"
echo "$w"
