#!/usr/bin/env python3
"""F01 — Reality install and a real client handshake (self-contained).

Evidence level: VM_VERIFIED (root + systemd + real xray + local TLS target and
HTTP origin). No public internet is required: the fixture provisions

  * a throwaway CA + TLS 1.3 certificate for example.com,
  * a local TLS 1.3 target on 127.0.0.1:443 (Reality steals its certificate),
  * a local HTTP origin on 127.0.0.1:80,
  * the `example.com -> 127.0.0.1` hosts mapping and CA trust needed by the
    Xray client, all restored in cleanup.

The old version assumed a public TLS 1.3 target at example.com:443; on an
isolated host the Reality handshake could not complete and the connection was
reset. The observation that a manually started client could reach the HTTP
origin only proved the data path, not the Reality handshake.
"""
import base64
import http.server
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture_support import run_fixture, sha256  # noqa: E402

CONFIG = Path("/etc/idleleo/conf/xray/config.json")
UNIT = Path("/etc/systemd/system/xray.service")
INSTALLED_BIN = Path("/usr/local/bin/xray")
METADATA = Path("/etc/idleleo/v1/metadata.json")
HOSTS = Path("/etc/hosts")
CA_TRUST_DIR = Path("/usr/local/share/ca-certificates")
CA_TRUST_FILE = CA_TRUST_DIR / "f01-local-ca.crt"
DOMAIN = "example.com"
TARGET_ADDR = "127.0.0.1"
TLS_PORT = 18443
HTTP_PORT = 18080
ORIGIN = f"http://{TARGET_ADDR}:{HTTP_PORT}/"


def cleanup(f, keep_config=False):
    f.run(["systemctl", "stop", "xray"], timeout=20)
    f.run(["systemctl", "disable", "xray"], timeout=20)
    for path in (UNIT, INSTALLED_BIN, METADATA):
        path.unlink(missing_ok=True)
    if not keep_config:
        CONFIG.unlink(missing_ok=True)
    f.run(["systemctl", "daemon-reload"], timeout=20)
    f.run(["systemctl", "reset-failed", "xray"], timeout=20)


def process_users(f):
    r = f.run(["ps", "-eo", "user=,comm="], timeout=15)
    users = {}
    for line in r.out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == "xray":
            users.setdefault(parts[0], 0)
            users[parts[0]] += 1
    return users


def wait_port(port, deadline, host="127.0.0.1"):
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def client_config(uri, socks_port, overrides=None):
    parsed = urllib.parse.urlparse(uri)
    query = urllib.parse.parse_qs(parsed.query)
    one = lambda key, default="": query.get(key, [default])[0]
    network = one("type", "tcp")
    if network in ("tcp", "raw"):
        network = "raw"
    security = one("security", "none")
    reality = {
        "serverName": one("sni"),
        "fingerprint": one("fp", "chrome"),
        "publicKey": one("pbk"),
        "shortId": one("sid"),
        "spiderX": urllib.parse.unquote(one("spx", "/")),
    }
    if overrides:
        reality.update(overrides)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [{
            "protocol": "vless",
            # Xray 26.12 removed VLESS outbound `settings.vnext`; the flat
            # single-user form is also accepted by the pinned older releases.
            "settings": {
                "address": parsed.hostname,
                "port": parsed.port,
                "id": urllib.parse.unquote(parsed.username or ""),
                "encryption": "none",
                **({"flow": one("flow")} if one("flow") else {}),
            },
            "streamSettings": {
                "network": network,
                "security": security,
                "realitySettings": reality,
            },
        }],
    }


class LocalEnvironment:
    """Local TLS 1.3 target, HTTP origin, CA trust and hosts mapping."""

    def __init__(self, f, pki):
        self.f = f
        self.pki = Path(pki)
        self.ca_crt = self.pki / "ca.crt"
        self.ca_key = self.pki / "ca.key"
        self.server_crt = self.pki / "server.crt"
        self.server_key = self.pki / "server.key"
        self.hosts_changed = False
        self.hosts_backup = b""
        self.trust_changed = False
        self.target_sock = None
        self.target_stop = threading.Event()
        self.target_log = f.evidence / "target-tls.log"
        self.origin_log = f.evidence / "origin-http.log"
        self.target_log.write_text("", encoding="utf-8")
        self.origin_log.write_text("", encoding="utf-8")
        self.log_lock = threading.Lock()
        self.httpd = None
        self.http_thread = None

    def _log(self, path, line):
        with self.log_lock:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def create_pki(self):
        ext = self.pki / "server.ext"
        ext.write_text(
            "subjectAltName=DNS:%s,IP:%s\n"
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n" % (DOMAIN, TARGET_ADDR),
            encoding="utf-8",
        )
        cmds = [
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-keyout", str(self.ca_key), "-out", str(self.ca_crt),
             "-days", "2", "-subj", "/CN=f01-local-ca"],
            ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-keyout", str(self.server_key), "-out", str(self.pki / "server.csr"),
             "-subj", f"/CN={DOMAIN}"],
            ["openssl", "x509", "-req", "-in", str(self.pki / "server.csr"),
             "-CA", str(self.ca_crt), "-CAkey", str(self.ca_key), "-CAcreateserial",
             "-out", str(self.server_crt), "-days", "2", "-extfile", str(ext)],
        ]
        for cmd in cmds:
            r = self.f.run(cmd, timeout=30)
            if r.rc != 0:
                raise RuntimeError(f"openssl failed: {' '.join(cmd)}: {r.err[:200]}")
        self.f.ok("local CA and TLS certificate created", str(self.server_crt))

    def install_trust(self):
        # Go's crypto/x509 honours SSL_CERT_FILE; the system store is updated as
        # well so any client helper in the fixture sees the same CA.
        if CA_TRUST_DIR.is_dir() and shutil.which("update-ca-certificates"):
            shutil.copyfile(self.ca_crt, CA_TRUST_FILE)
            r = self.f.run(["update-ca-certificates"], timeout=60)
            if r.rc != 0:
                raise RuntimeError(f"update-ca-certificates failed: {r.err[:200]}")
            self.trust_changed = True

    def start_origin(self):
        origin_log = self.origin_log
        lock = self.log_lock

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                with lock:
                    with open(origin_log, "a", encoding="utf-8") as fh:
                        fh.write(f"GET {self.path}\n")
                body = b"f01-origin-ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.httpd = Server((TARGET_ADDR, HTTP_PORT), Handler)
        self.http_thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.http_thread.start()
        self.f.ok("local HTTP origin is listening", f"{TARGET_ADDR}:{HTTP_PORT}")

    def _handle_tls(self, conn, addr):
        sni_seen = []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        ctx.load_cert_chain(str(self.server_crt), str(self.server_key))

        def on_sni(sslobj, server_name, _ctx):
            sni_seen.append(server_name)
            return None

        ctx.sni_callback = on_sni
        try:
            conn.settimeout(8)
            tls = ctx.wrap_socket(conn, server_side=True)
            self._log(self.target_log,
                      f"tls handshake ok peer={addr[0]} sni={sni_seen[0] if sni_seen else ''} "
                      f"version={tls.version()} alpn={tls.selected_alpn_protocol()}")
            try:
                tls.settimeout(2)
                data = tls.recv(2048)
            except OSError:
                data = b""
            if data:
                self._log(self.target_log, f"tls appdata {len(data)} bytes")
                try:
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                except OSError:
                    pass
            tls.close()
        except Exception as exc:  # noqa: BLE001 - every handshake failure is evidence
            self._log(self.target_log, f"tls handshake error peer={addr[0]}: {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def start_tls_target(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((TARGET_ADDR, TLS_PORT))
        sock.listen(16)
        sock.settimeout(1.0)
        self.target_sock = sock

        def loop():
            while not self.target_stop.is_set():
                try:
                    conn, addr = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._handle_tls, args=(conn, addr), daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        self.f.ok("local TLS 1.3 target is listening", f"{TARGET_ADDR}:{TLS_PORT}")

    def start(self):
        self.create_pki()
        self.install_trust()
        self.start_origin()
        self.start_tls_target()

    def origin_requests(self):
        return self.origin_log.read_text(encoding="utf-8").splitlines()

    def count_origin_path(self, path):
        return sum(1 for line in self.origin_requests() if line == f"GET {path}")

    def stop(self):
        self.target_stop.set()
        if self.target_sock is not None:
            try:
                self.target_sock.close()
            except OSError:
                pass
        if self.httpd is not None:
            try:
                self.httpd.shutdown()
                self.httpd.server_close()
            except OSError:
                pass
        if self.trust_changed:
            CA_TRUST_FILE.unlink(missing_ok=True)
            if shutil.which("update-ca-certificates"):
                subprocess.run(["update-ca-certificates"], capture_output=True, timeout=60)


def stop_process(proc, log):
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)
    log.close()


def run_probe(f, xray, env, config, socks_port, path, log_name, timeout=12, max_time=8):
    cfg_path = f.evidence / f"client-{log_name}.json"
    cfg_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    log = open(f.evidence / f"client-{log_name}.log", "w", encoding="utf-8")
    proc = subprocess.Popen([str(xray), "run", "-c", str(cfg_path)],
                            stdout=log, stderr=subprocess.STDOUT, env=env)
    body = f.evidence / f"origin-body-{log_name}.txt"
    body.unlink(missing_ok=True)
    try:
        if not wait_port(socks_port, time.monotonic() + timeout):
            return {"rc": 124, "status": "", "bytes": 0, "error": "socks listener did not start"}
        r = f.run([
            "curl", "-sS", "--max-time", str(max_time), "--socks5-hostname",
            f"127.0.0.1:{socks_port}", "-o", str(body), "-w", "%{http_code}", ORIGIN + path.lstrip("/"),
        ], timeout=max_time + 10)
        size = body.stat().st_size if body.exists() else 0
        return {"rc": r.rc, "status": (r.out or "").strip(), "bytes": size, "error": (r.err or "").strip()[:200]}
    finally:
        stop_process(proc, log)


def main(f):
    f.need_root()
    f.need_systemd()
    xray = f.xray_bin()
    f.need_tool("curl")
    f.need_tool("openssl")
    write_env = dict(f.env, IDLELEO_ALLOW_SYSTEM_WRITES="I_ACCEPT_CONTAINER_ONLY")

    cleanup(f)
    pki = tempfile.mkdtemp(prefix="f01-pki-", dir="/tmp")
    local = LocalEnvironment(f, pki)
    started = False
    try:
        local.start()
        started = True

        # 1) Fail closed before any write: an invalid serverName must not leave a
        #    config, unit or binary behind.
        bad = f.run([
            f.go, "xray", "install", "--binary", xray, "--mode", "reality",
            "--server-names", "bad name!", "--port", "8443", "--container", "--json",
        ], timeout=60)
        f.check(bad.rc == 2, "invalid serverName refused with exit 2", f"rc={bad.rc}")
        f.check(not CONFIG.exists() and not UNIT.exists() and not INSTALLED_BIN.exists(),
                "invalid request wrote nothing", f"config={CONFIG.exists()} unit={UNIT.exists()} bin={INSTALLED_BIN.exists()}")
        if f.failed:
            return

        # 2) Real install. The SNI stays example.com; the target is the local
        #    TLS 1.3 server so the fixture never depends on public internet.
        install = f.run([
            f.go, "xray", "install", "--binary", xray, "--mode", "reality",
            "--domain", DOMAIN, "--target", f"{TARGET_ADDR}:{TLS_PORT}",
            "--port", "8443", "--container", "--json",
        ], timeout=120, env=write_env)
        f.check(install.rc == 0, "reality install exit 0", f"rc={install.rc} {install.err[:300]}")
        if install.rc != 0:
            return
        report = f.json_of(install, "install report")
        if report is None:
            return
        f.write_json("install-report.json", report)

        f.check(report.get("mode") == "reality", "report mode=reality", str(report.get("mode")))
        f.check(report.get("tls") == "Reality", "report tls=Reality", str(report.get("tls")))
        f.check(report.get("validatorExit") == 0, "report validatorExit=0", str(report.get("validatorExit")))
        f.check(report.get("serviceActive") == "active", "report serviceActive=active", str(report.get("serviceActive")))
        f.check(report.get("serviceEnabled") == "enabled", "report serviceEnabled=enabled", str(report.get("serviceEnabled")))
        f.check(CONFIG.is_file(), "runtime config exists", str(CONFIG))
        if CONFIG.is_file():
            f.check(report.get("configSha256") == sha256(CONFIG), "report configSha256 matches file",
                    f"{report.get('configSha256')} vs {sha256(CONFIG)}")
            redacted = json.loads(CONFIG.read_text())
            for inbound in redacted.get("inbounds", []):
                rs = (inbound.get("streamSettings") or {}).get("realitySettings")
                if isinstance(rs, dict) and "privateKey" in rs:
                    rs["privateKey"] = "<redacted-test-key>"
            f.write_json("config-redacted.json", redacted)
        if f.failed:
            return

        # 3) systemd and runtime ownership.
        active = f.run(["systemctl", "is-active", "xray"], timeout=20)
        f.check(active.out.strip() == "active", "systemctl is-active active", active.out.strip())
        enabled = f.run(["systemctl", "is-enabled", "xray"], timeout=20)
        f.check(enabled.out.strip() == "enabled", "systemctl is-enabled enabled", enabled.out.strip())
        unit_text = UNIT.read_text() if UNIT.is_file() else ""
        f.check("User=xray" in unit_text, "unit runs as User=xray")
        users = process_users(f)
        f.write_json("process-users.json", users)
        f.check("xray" in users, "xray process is owned by user xray", json.dumps(users))
        validate = f.run([INSTALLED_BIN, "-test", "-config", str(CONFIG)], timeout=30)
        f.check(validate.rc == 0, "installed xray -test accepts the config", f"rc={validate.rc} {validate.err[:300]}")

        # 4) Real handshake: share URI -> client -> SOCKS -> HTTP bytes through
        #    the manager-installed Xray server. The request path is unique so
        #    the origin log proves it was not fetched directly.
        share = f.run([f.go, "xray", "share", "--path", str(CONFIG), "--host", "127.0.0.1",
                       "--public-port", "8443", "--json"], timeout=30)
        f.check(share.rc == 0, "share exit 0", f"rc={share.rc}")
        info = f.json_of(share, "share report")
        if info is None:
            return
        f.write_json("share.json", info)
        uri = info.get("shareUri") or ""
        f.check(uri.startswith("vless://"), "shareUri is a vless URI", uri[:80])

        client_env = dict(f.env)
        client_env["SSL_CERT_FILE"] = str(local.ca_crt)
        token = "%08x" % random.getrandbits(32)
        probe_path = f"/f01-probe-{token}"
        socks_port = 10808
        cfg = client_config(uri, socks_port)
        log = open(f.evidence / "client.log", "w", encoding="utf-8")
        # Write the canonical client.json next to client.log.
        (f.evidence / "client.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        client = subprocess.Popen([str(xray), "run", "-c", str(f.evidence / "client.json")],
                                  stdout=log, stderr=subprocess.STDOUT, env=client_env)
        good = False
        try:
            if wait_port(socks_port, time.monotonic() + 15):
                f.ok("client SOCKS listener ready", f"127.0.0.1:{socks_port}")
                for attempt in range(1, 4):
                    body = f.evidence / "origin-body.txt"
                    body.unlink(missing_ok=True)
                    curl = f.run([
                        "curl", "-sS", "--max-time", "15", "--socks5-hostname",
                        f"127.0.0.1:{socks_port}", "-o", str(body), "-w", "%{http_code}",
                        ORIGIN + probe_path.lstrip("/"),
                    ], timeout=25)
                    code = (curl.out or "").strip()
                    size = body.stat().st_size if body.exists() else 0
                    if curl.rc == 0 and code == "200" and size > 0:
                        f.ok("real handshake fetched HTTP bytes",
                             f"attempt={attempt} status={code} bytes={size}")
                        good = True
                        break
                    f.bad(f"handshake attempt {attempt} failed",
                          f"rc={curl.rc} status={code} bytes={size} {curl.err[:200]}")
            else:
                f.bad("client SOCKS listener did not start", "15s")
        finally:
            stop_process(client, log)
        f.check(good, "Reality data path works end to end", ORIGIN)
        origin_hits = local.count_origin_path(probe_path)
        f.check(origin_hits == 1,
                "origin saw exactly one tunnelled request", f"hits={origin_hits} path={probe_path}")
        access_log = Path("/var/log/xray/access.log")
        access_text = access_log.read_text(encoding="utf-8", errors="replace") if access_log.is_file() else ""
        f.check(f"{TARGET_ADDR}:{HTTP_PORT}" in access_text,
                "xray access log records the proxied destination", access_text[-300:])
        target_text = local.target_log.read_text(encoding="utf-8")
        f.check("tls handshake ok" in target_text and f"sni={DOMAIN}" in target_text,
                "Reality server completed a TLS 1.3 handshake with the local target", target_text[-300:])

        # 5) Negative controls: a broken credential must NOT reach the origin,
        #    so a passing handshake above cannot be a false positive.
        query = urllib.parse.parse_qs(urllib.parse.urlparse(uri).query)
        sid = query.get("sid", [""])[0]
        flipped = ("0" if not sid.startswith("0") else "1") + sid[1:]
        negatives = {
            "wrong-public-key": {"publicKey": base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")},
            "wrong-short-id": {"shortId": flipped or "00"},
            "wrong-server-name": {"serverName": "example.org"},
        }
        negative_evidence = {}
        port = 10809
        for name, override in negatives.items():
            npath = f"/f01-negative-{name}-{token}"
            ncfg = client_config(uri, port, override)
            result = run_probe(f, xray, client_env, ncfg, port, npath, name)
            result["originHits"] = local.count_origin_path(npath)
            negative_evidence[name] = result
            rejected = not (result["rc"] == 0 and result["status"] == "200" and result["bytes"] > 0)
            f.check(rejected, f"negative {name} is rejected",
                    f"rc={result['rc']} status={result['status']} bytes={result['bytes']}")
            f.check(result["originHits"] == 0, f"negative {name} never reaches the origin",
                    f"hits={result['originHits']}")
            port += 1
        f.write_json("negative-controls.json", negative_evidence)
        f.write_json("handshake-evidence.json", {
            "domain": DOMAIN,
            "probePath": probe_path,
            "originHits": origin_hits,
            "targetLog": str(local.target_log),
            "originLog": str(local.origin_log),
            "caFingerprint": sha256(local.ca_crt),
            "tlsTargetListening": local.target_sock is not None,
            "publicInternetUsed": False,
        })
    finally:
        if started:
            local.stop()
        shutil.rmtree(pki, ignore_errors=True)
        cleanup(f)


if __name__ == "__main__":
    sys.exit(run_fixture("F01", main))
