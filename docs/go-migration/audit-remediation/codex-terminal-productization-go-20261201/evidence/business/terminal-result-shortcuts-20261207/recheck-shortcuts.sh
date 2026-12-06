set -euo pipefail
w=$(mktemp -d ~/codex-result-shortcuts-XXXXXX)
echo "$w"
name=idleleo-result-shortcuts-${w##*-}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --privileged --network bridge --cgroupns=host -e IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY -e IDLELEO_NGINX_CACHE=/seed/nginx -v "$HOME/.cache/xray-audit/nginx/2026.10.15.7679:/seed/nginx:ro" -v "$HOME/xray-go-work/repo/tests/go-parity/.cache/xray-linux-amd64/xray:/seed/xray:ro" -v "$HOME/xray-go-work/goal-final-d036074/out/idleleo:/opt/candidate/idleleo:ro" idleleo-e2e:24.04
for i in $(seq 1 30); do s=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true); [[ "$s" == running || "$s" == degraded ]] && break; sleep 1; done
docker exec "$name" sha256sum /opt/candidate/idleleo | tee "$w/candidate.txt"
docker exec "$name" bash -c 'mkdir -p /etc/idleleo/cert; openssl req -new -x509 -nodes -newkey rsa:2048 -subj /CN=node.local -addext subjectAltName=DNS:node.local -days 2 -keyout /etc/idleleo/cert/xray.key -out /etc/idleleo/cert/xray.crt' >"$w/cert.log" 2>&1
docker exec "$name" /opt/candidate/idleleo --lang en xray install --binary /seed/xray --mode tls --transport ws --domain node.local --cert /etc/idleleo/cert/xray.crt --cert-key /etc/idleleo/cert/xray.key --port 9000 --public-port 443 --container --json >"$w/install.raw"
docker exec "$name" ss -ltn >"$w/listeners-before.txt"
PYTHONPATH="$HOME/r4-harness:$HOME/r3-harness" python3 - "$name" "$w" <<'PY'
import sys, subprocess
from pathlib import Path
from r3_capture import MenuPTY
name, w = sys.argv[1], Path(sys.argv[2])
def snapshot():
    return subprocess.check_output(["docker", "exec", name, "bash", "-c", "find /etc/idleleo/conf/xray /etc/idleleo/conf/nginx -type f -print0 | sort -z | xargs -0 sha256sum"])
m = MenuPTY(name, w, "en")
try:
    m.until()
    m.send("1")
    m.until()
    m.send("4")
    m.until(b"public port")
    m.send("8443")
    m.until("Confirm › ".encode(), 120)
    m.send("1")
    m.until(b"Configuration committed; business check incomplete", 120)
    m.until(b"Client connection was not verified.")
    m.until()
    m.save("result-partial-en")
    page_start = m.transcript.rfind(b"Configuration committed; business check incomplete")
    footer = m.transcript[page_start:]
    for label in (b"?", b"L"):
        assert label in footer, (label, footer[-1200:])
    before = snapshot()
    m.send("?")
    m.until(b"Help")
    m.until()
    assert b"Check the running service and data plane first." in m.transcript
    m.save("result-partial-help")
    m.send("0")
    m.until(b"Configuration committed; business check incomplete")
    m.until()
    m.save("result-partial-return-from-help")
    m.send("L")
    m.until(b"Change language")
    m.until()
    m.save("language-picker-en")
    m.send("1")
    m.until("选择操作 › ".encode(), 30)
    m.send("0")
    m.until("配置已提交，业务验证未完成".encode(), 30)
    m.until("选择操作 › ".encode(), 30)
    m.save("result-partial-zh")
    assert "配置已提交，业务验证未完成".encode() in m.transcript
    assert "未验证".encode() in m.transcript
    after = snapshot()
    assert before == after, "help/language navigation changed Xray or Nginx config"
    (w / "navigation-zero-write.txt").write_bytes(before + b"identical=yes\n")
finally:
    m.close()
PY
docker exec "$name" ss -ltn >"$w/listeners-after.txt"
docker exec "$name" systemctl is-active xray nginx | tee "$w/services-after.txt"
docker exec "$name" bash -c 'openssl s_client -connect 127.0.0.1:8443 -servername node.local -verify_hostname node.local -verify_return_error -CAfile /etc/idleleo/cert/xray.crt </dev/null 2>&1 | grep "Verify return code"' | tee "$w/tls-handshake.txt"
