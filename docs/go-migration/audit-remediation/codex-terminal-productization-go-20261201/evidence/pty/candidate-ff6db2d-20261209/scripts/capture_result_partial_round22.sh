#!/usr/bin/env bash
# Capture the port-change partial-result state using the frozen Round22 binary
# in a disposable TLS/Xray/Nginx container.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${XRAY_MATRIX_WORK:-$HOME/xray-go-work/candidate-round22-visual-20261209}
candidate=${PHASE_BIN:-$HOME/xray-go-work/candidate-round21/out/idleleo}
ROOT=${XRAY_REPO_ROOT:-$HOME/xray-go-work/repo}
nginx_cache=${IDLELEO_NGINX_CACHE:-$HOME/.cache/xray-audit/nginx/2026.10.15.7679}
xray_bin=${XRAY_BIN:-$ROOT/tests/go-parity/.cache/xray-linux-amd64/xray}
image=${IDLELEO_PHASE02_IMAGE:-idleleo-e2e:24.04}
w=$WORK/evidence/supplemental/result-partial
mkdir -p "$w/harness"
test "$(sha256sum "$candidate" | cut -d' ' -f1)" = ff6db2da464f17b906f998176e147d68f9086bd85c6315ca1aadd7c0349f8665
test -d "$nginx_cache" && test -x "$xray_bin"
name=idleleo-r22-partial-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

docker run -d --name "$name" --privileged --network bridge --cgroupns=host \
  -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY \
  -e IDLELEO_NGINX_CACHE=/seed/nginx \
  -v "$nginx_cache:/seed/nginx:ro" \
  -v "$xray_bin:/seed/xray:ro" \
  -v "$candidate:/opt/candidate/idleleo:ro" "$image" >/dev/null
docker inspect "$name" --format '{{.Id}}' >"$w/container-id.txt"
docker inspect "$name" --format '{{.Image}}' >"$w/container-image-id.txt"
for _ in $(seq 1 30); do
  state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
[[ "$state" == running || "$state" == degraded ]]
docker exec "$name" sha256sum /opt/candidate/idleleo | tee "$w/candidate.txt"
docker exec "$name" bash -c 'mkdir -p /etc/idleleo/cert; openssl req -new -x509 -nodes -newkey rsa:2048 -subj /CN=node.local -addext subjectAltName=DNS:node.local -days 2 -keyout /etc/idleleo/cert/xray.key -out /etc/idleleo/cert/xray.crt' >"$w/cert.log" 2>&1
docker exec "$name" /opt/candidate/idleleo --lang en xray install --binary /seed/xray \
  --mode tls --transport ws --domain node.local --cert /etc/idleleo/cert/xray.crt \
  --cert-key /etc/idleleo/cert/xray.key --port 9000 --public-port 443 --container --json >"$w/install.json"
docker exec "$name" ss -ltn >"$w/listeners-before.txt"
cp "$HERE/r3_capture.py" "$w/harness/r3_capture.py"
PYTHONPATH="$w/harness" python3 - "$name" "$w" <<'PY'
import subprocess, sys
from pathlib import Path
from r3_capture import MenuPTY
name, out = sys.argv[1], Path(sys.argv[2])
def snapshot():
    return subprocess.check_output(["docker", "exec", name, "bash", "-c",
        "find /etc/idleleo/conf/xray /etc/idleleo/conf/nginx -type f -print0 | sort -z | xargs -0 sha256sum"])
m = MenuPTY(name, out, "en")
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
    m.send("0"); m.until(title); m.until()
    after = snapshot()
    assert before == after
    (out / "navigation-zero-write.txt").write_bytes(before + b"identical=yes\n")
finally:
    m.close()
PY
docker exec "$name" ss -ltn >"$w/listeners-after.txt"
docker exec "$name" systemctl is-active xray nginx >"$w/services-after.txt"
docker exec "$name" bash -c 'openssl s_client -connect 127.0.0.1:8443 -servername node.local -verify_hostname node.local -verify_return_error -CAfile /etc/idleleo/cert/xray.crt </dev/null 2>&1 | grep "Verify return code"' >"$w/tls-handshake.txt"
echo "partial_result_capture=PASS candidate=$(sha256sum "$candidate" | cut -d" " -f1)"
