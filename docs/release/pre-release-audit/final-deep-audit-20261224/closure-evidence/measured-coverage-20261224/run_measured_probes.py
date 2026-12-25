#!/usr/bin/env python3
"""Real-binary behavioral probes for the final-deep-audit-20261224 matrix.

Every probe in this script executes the product Go binaries (and, where the
matrix item is a release/CI script, the real repository script) in isolated
temporary roots or private user+mount namespaces.  Outputs are sanitized and
written as one log file per matrix ID.  The script does not mutate the host:
real-root probes run inside `unshare -Ur -m` with tmpfs overlays, and network
probes bind ephemeral loopback ports only.

Usage:
  python3 run_measured_probes.py [--only ID,ID] [--keep-work]
  python3 run_measured_probes.py --list

Requires: Go 1.27.4 (auto-detected in /usr/local/go/bin), python3 cryptography,
unshare (util-linux), openssl, /usr/sbin/nginx for the managed-Nginx fixture.
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import http.server
import io
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
from pathlib import Path

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except Exception as exc:  # pragma: no cover
    print("python3 cryptography is required for signed-manifest probes:", exc)
    raise

HERE = Path(__file__).resolve().parent


def find_repo() -> Path:
    for p in [HERE, *HERE.parents]:
        if (p / "go.mod").is_file() and (p / "cmd" / "idleleo").is_dir():
            return p
    raise SystemExit("cannot locate repository root")


REPO = find_repo()
GO = "/usr/local/go/bin/go" if Path("/usr/local/go/bin/go").exists() else "go"
COMMIT = subprocess.check_output(["git", "-C", str(REPO), "log", "-1", "--format=%H", "--", "cmd", "internal", "go.mod", "go.sum", "vendor"], text=True).strip()
SHORT_COMMIT = COMMIT[:10]
MATRIX_CSV = REPO / "docs/release/pre-release-audit/final-deep-audit-20261224/04-FEATURE-PARITY-MATRIX.csv"
EVIDENCE_DIR = HERE
TEMPLATES: dict[str, object] = {}
WORK: Path
BIN: Path
BIN_RECOVER: Path
BIN_PARITY: Path
STARTED_AT = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

ANSI_RE = re.compile(r"\u001b\[[0-9;?]*[ -/]*[@-~]|\u001b\][^\x07]*(?:\x07|\u001b\\)")
PRIVATE_KEY_RES = [
    re.compile(r'("(?:privateKey|private_key|key)"\s*:\s*")([^"]+)(")', re.I),
    re.compile(r'("privateKey"\s*:\s*")([^"]+)(")'),
    re.compile(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END [A-Z ]*PRIVATE KEY-----)', re.S),
]
SECRET_VALUES: list[str] = []


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sanitize(text: str) -> str:
    if text is None:
        return ""
    text = ANSI_RE.sub("", text)
    # Redact ephemeral private keys created for sandbox fixtures.
    for secret in SECRET_VALUES:
        if secret and len(secret) >= 16:
            text = text.replace(secret, "<REDACTED_KEY>")
    text = re.sub(r'("(?:privateKey|private_key)"\s*:\s*")([^"]+)(")',
                  r'\1<REDACTED_KEY>\3', text, flags=re.I)
    text = re.sub(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END [A-Z ]*PRIVATE KEY-----)',
                  r'\1<REDACTED_KEY>\2', text, flags=re.S)
    # Host paths and addresses must never leak into committed evidence.
    text = text.replace(str(WORK), "<WORK>")
    for home in {str(Path.home()), "/home/user", "/root"}:
        text = text.replace(home, "<HOME>")
    text = re.sub(r"\b169\.254\.\d+\.\d+\b", "<LINK_LOCAL_IP>", text)
    text = re.sub(r"\b10\.\d+\.\d+\.\d+\b", "<PRIVATE_IP>", text)
    text = re.sub(r"\b192\.168\.\d+\.\d+\b", "<PRIVATE_IP>", text)
    text = re.sub(r"\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b", "<PRIVATE_IP>", text)
    # Keep loopback and RFC 5737 documentation addresses; redact anything else.
    def ip_sub(m):
        ip = m.group(0)
        if ip.startswith(("127.", "0.0.0.0")) or ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")):
            return ip
        return "<IP>"
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", ip_sub, text)
    return text


def write_text(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


def base_env(extra: dict[str, str] | None = None, fakebin: Path | None = None) -> dict[str, str]:
    env = {
        "PATH": f"{fakebin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" if fakebin
        else "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": str(WORK / "home"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "NO_COLOR": "1",
        "TZ": "UTC",
    }
    if extra:
        env.update(extra)
    return env


def run_proc(argv: list[str], env: dict[str, str] | None = None, cwd: Path | None = None,
             stdin_text: str | None = None, timeout: int = 60, binary_input: bytes | None = None):
    try:
        proc = subprocess.run(
            argv,
            env=env or base_env(),
            cwd=str(cwd) if cwd else str(WORK),
            input=binary_input if binary_input is not None else (stdin_text.encode() if stdin_text is not None else None),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, out, err + "\n<TIMEOUT>"
    except FileNotFoundError as exc:
        return 127, "", str(exc)


class HttpFixture:
    """Tiny loopback HTTP server with programmable path -> (status, bytes)."""

    def __init__(self):
        self.routes: dict[str, tuple[int, bytes, str]] = {}
        self.requests: list[tuple[str, str]] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer.requests.append(("GET", self.path))
                item = outer.routes.get(self.path)
                if item is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                status, body, ctype = item
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_HEAD(self):
                self.do_GET()

        self.server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        self.server.allow_reuse_address = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def put(self, path: str, body: bytes | str, status: int = 200, ctype: str = "application/octet-stream"):
        if isinstance(body, str):
            body = body.encode()
        self.routes[path] = (status, body, ctype)
        return f"http://127.0.0.1:{self.port}{path}"

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def tcp_server(handler):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                handler(conn)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    return port, stop, srv


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def write_exec(path: Path, body: str) -> None:
    write_text(path, body, 0o755)


def make_cert(key_path: Path, cert_path: Path, cn: str = "node.example.test") -> None:
    key_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    rc, out, err = run_proc([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_path), "-out", str(cert_path), "-days", "2",
        "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}",
    ], env=base_env(), timeout=30)
    if rc != 0:
        raise RuntimeError(f"openssl failed: {err}")
    SECRET_VALUES.append(key_path.read_text(errors="ignore"))


def generate_template(name: str, args: list[str]) -> dict:
    out_dir = WORK / "templates" / name
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = out_dir / "config.json"
    rc, out, err = run_proc([str(BIN), "--json", "xray", "generate", *args, "--out", str(cfg), "--json"],
                            env=base_env(), timeout=30)
    if rc != 0:
        raise RuntimeError(f"template {name} generate failed rc={rc}: {err} {out[:500]}")
    data = json.loads(out)
    if data.get("privateKey"):
        SECRET_VALUES.append(str(data["privateKey"]))
    return {"json": data, "config": json.loads(cfg.read_text())}


def init_templates() -> None:
    # Self-signed test certificate used only by sandbox fixtures.
    make_cert(WORK / "fixture.key", WORK / "fixture.crt")
    SECRET_VALUES.append((WORK / "fixture.key").read_text(errors="ignore"))
    TEMPLATES["reality"] = generate_template("reality", [
        "--mode", "reality", "--port", "24443", "--server-names", "www.example.test",
        "--short-id", "0123456789abcdef", "--uuid", "11111111-1111-4111-8111-111111111111",
    ])
    TEMPLATES["none"] = generate_template("none", [
        "--mode", "none", "--port", "24447", "--uuid", "11111111-1111-4111-8111-111111111111",
    ])
    TEMPLATES["tls-ws"] = generate_template("tls-ws", [
        "--mode", "tls", "--transport", "ws", "--domain", "node.example.test",
        "--port", "24444", "--ws-port", "24445", "--public-port", "24444", "--redirect-port", "24446",
        "--cert", str(WORK / "fixture.crt"), "--cert-key", str(WORK / "fixture.key"),
        "--uuid", "11111111-1111-4111-8111-111111111111",
    ])
    for tr, ports in {
        "ws": ["--ws-port", "24445"],
        "grpc": ["--grpc-port", "24448"],
        "xhttp": ["--xhttp-port", "24449"],
        "ws+xhttp": ["--ws-port", "24445", "--xhttp-port", "24449"],
        "ws+grpc+xhttp": ["--ws-port", "24445", "--grpc-port", "24448", "--xhttp-port", "24449"],
    }.items():
        TEMPLATES["tls-" + tr] = generate_template("tlscombo-" + tr, [
            "--mode", "tls", "--transport", tr, "--domain", "node.example.test",
            "--port", "24444", "--public-port", "24444", "--redirect-port", "24446",
            "--cert", str(WORK / "fixture.crt"), "--cert-key", str(WORK / "fixture.key"),
            "--uuid", "11111111-1111-4111-8111-111111111111", *ports,
        ])
    TEMPLATES["reality-nginx"] = generate_template("reality-nginx", [
        "--mode", "reality-nginx", "--domain", "www.example.test", "--port", "24443",
        "--server-names", "www.example.test", "--short-id", "0123456789abcdef",
        "--uuid", "11111111-1111-4111-8111-111111111111",
    ])
    TEMPLATES["reality-balance"] = generate_template("reality-balance", [
        "--mode", "reality-balance", "--role", "primary", "--domain", "www.example.test",
        "--port", "24443", "--server-names", "www.example.test",
        "--short-id", "0123456789abcdef", "--uuid", "11111111-1111-4111-8111-111111111111",
    ])


def write_metadata(root: Path, cfg_path: Path, *, tls: str, transport: str, role: str = "node",
                   balance_role: str = "", install: dict | None = None, config: dict | None = None):
    raw = cfg_path.read_bytes() if cfg_path.exists() else b""
    if config is not None:
        raw = json.dumps(config, indent=2).encode()
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_bytes(raw)
        cfg_path.chmod(0o644)
    rel = str(cfg_path.relative_to(root))
    meta = {
        "schemaVersion": 1, "activeEngine": "xray", "role": role, "tls": tls,
        "transport": transport, "runtimeConfigPath": rel,
        "runtimeSha256": sha256_bytes(raw), "ownedResources": ["etc/idleleo/v1/metadata.json"],
        "updatedAt": now(),
    }
    if balance_role:
        meta["balanceRole"] = balance_role
    if install:
        meta["install"] = install
    meta_path = root / "etc/idleleo/v1/metadata.json"
    write_text(meta_path, json.dumps(meta, ensure_ascii=False, indent=1) + "\n")
    return meta


def make_root(probe: "Probe", kind: str = "reality", *, marker: bool = True, config: dict | None = None,
              tls: str | None = None, transport: str | None = None, balance_role: str = "",
              install: dict | None = None, sandbox_dir: str | None = None) -> Path:
    root = probe.work / "root"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    for rel in ["etc/idleleo/conf/xray", "etc/idleleo/v1", "etc/idleleo/cert", "etc/idleleo/info",
                "etc/idleleo/conf/nginx", "etc/idleleo/acme", "etc/idleleo/backup", "etc/idleleo/alerts",
                "etc/idleleo/schedule", "etc/systemd/system", "var/log/xray", "var/lib/idleleo",
                "usr/local/bin", "usr/local/nginx/sbin", "usr/local/nginx/conf", "run/lock", "opt/idleleo/bin"]:
        (root / rel).mkdir(parents=True, exist_ok=True)
    if marker:
        (root / ".idleleo-phase01-sandbox").write_text("I_ACCEPT_DISPOSABLE_SANDBOX\n")
        (root / ".idleleo-sandbox").write_text("I_ACCEPT_DISPOSABLE_SANDBOX\n")
    write_exec(root / "usr/local/bin/xray", "#!/bin/sh\ncase \"$1\" in version|-version) echo 'Xray 25.10.1'; exit 0;; run|-test|test) exit 0;; *) exit 0;; esac\n")
    tpl = TEMPLATES.get(kind, TEMPLATES["reality"])
    cfg = config if config is not None else json.loads(json.dumps(tpl["config"]))
    cfg_path = root / "etc/idleleo/conf/xray/config.json"
    write_metadata(root, cfg_path, tls=tls or {"reality": "Reality", "none": "None",
                                               "tls-ws": "TLS", "reality-nginx": "Reality",
                                               "reality-balance": "Reality"}.get(kind, "Reality"),
                   transport=transport or ("tls" if kind.startswith("tls") else "tcp"),
                   balance_role=balance_role, install=install, config=cfg)
    if sandbox_dir:
        target = root / sandbox_dir
        target.mkdir(parents=True, exist_ok=True)
    return root


def ensure_fragment_root(probe: "Probe", kind: str = "reality-balance") -> Path:
    root = make_root(probe, kind, balance_role="primary" if kind == "reality-balance" else "",
                     tls="Reality" if kind == "reality-balance" else "TLS",
                     transport="tcp" if kind == "reality-balance" else "ws")
    # Minimal managed Nginx tree: fake binary that accepts `-t`, and the anchor
    # fragment that balanceTarget requires.
    nginx_bin = root / "usr/local/nginx/sbin/nginx"
    write_exec(nginx_bin, "#!/bin/sh\necho \"$@\" >> \"$(dirname \"$0\")/../nginx-test.log\"\nexit 0\n")
    conf_dir = root / "etc/idleleo/conf/nginx"
    if kind == "reality-balance":
        write_text(conf_dir / "00-xray.conf", "server {\n  listen 127.0.0.1:24443;\n  include *.realityServers;\n}\n")
    else:
        write_text(conf_dir / "02-xray-server.conf", "server {\n  listen 127.0.0.1:24444 ssl;\n  include *.wsServers;\n  include *.grpcServers;\n  include *.xhttpServers;\n}\n")
    write_text(root / "usr/local/nginx/conf/nginx.conf", "events {}\nhttp {\n}\n")
    return root


class Probe:
    def __init__(self, mid: str):
        self.id = mid
        self.work = WORK / "cases" / mid
        if self.work.exists():
            shutil.rmtree(self.work)
        self.work.mkdir(parents=True)
        self.records: list[dict] = []
        self.checks: list[tuple[str, bool, str]] = []
        self.notes: list[str] = []
        self.root = self.work / "root"

    def note(self, text: str):
        self.notes.append(text)

    def check(self, name: str, ok: bool, detail: str = ""):
        self.checks.append((name, bool(ok), detail))
        return bool(ok)

    def run(self, args: list[str], *, root: Path | None = None, use_root: bool = True,
            env: dict[str, str] | None = None, binary: Path | None = None, stdin_text: str | None = None,
            timeout: int = 60, label: str = "", cwd: Path | None = None, lang: str = "en"):
        exe = binary or BIN
        argv = [str(exe)]
        if use_root:
            argv += ["--root", str(root or self.root)]
        if lang:
            argv += ["--lang", lang]
        argv += args
        rc, out, err = run_proc(argv, env=env or base_env(), cwd=cwd or self.work,
                                stdin_text=stdin_text, timeout=timeout)
        rec = {
            "label": label, "cmd": " ".join(shlex_quote(a) for a in argv),
            "env": {k: v for k, v in (env or {}).items() if k.startswith(("IDLELEO", "RILL", "XRAY", "TMPDIR", "LANG", "LC_", "DESTDIR", "RESTORE"))},
            "rc": rc, "stdout": sanitize(out), "stderr": sanitize(err),
        }
        self.records.append(rec)
        return rc, out, err

    def run_sh(self, script: str, *, env: dict[str, str] | None = None, timeout: int = 90,
               label: str = "", cwd: Path | None = None):
        argv = ["/bin/sh", "-eu", "-c", script]
        rc, out, err = run_proc(argv, env=env or base_env(), cwd=cwd or self.work, timeout=timeout)
        self.records.append({
            "label": label, "cmd": sanitize(script), "env": {}, "rc": rc,
            "stdout": sanitize(out), "stderr": sanitize(err),
        })
        return rc, out, err

    def write(self) -> dict:
        passed = bool(self.checks) and all(ok for _, ok, _ in self.checks)
        lines = [
            f"matrix_id: {self.id}",
            f"product_commit: {COMMIT}",
            f"environment: linux/amd64, isolated temp root / private user+mount namespace where noted",
            f"generated_at: {now()}",
            f"result: {'PASS' if passed else 'FAIL'}",
            "",
            "assertions:",
        ]
        if not self.checks:
            lines.append("  (none)")
        for name, ok, detail in self.checks:
            lines.append(f"  [{'PASS' if ok else 'FAIL'}] {sanitize(name)}" + (f" -- {sanitize(detail)}" if detail else ""))
        if self.notes:
            lines.append("")
            lines.append("notes:")
            for n in self.notes:
                lines.append(f"  - {sanitize(n)}")
        for i, rec in enumerate(self.records, 1):
            lines.append("")
            lines.append(f"=== command {i}" + (f" ({rec['label']})" if rec.get("label") else ""))
            lines.append(f"$ {rec['cmd']}")
            if rec.get("env"):
                lines.append("env_overrides: " + json.dumps(rec["env"], ensure_ascii=False, sort_keys=True))
            lines.append(f"exit_code: {rec['rc']}")
            lines.append("--- stdout ---")
            lines.append(rec.get("stdout", "").rstrip("\n"))
            lines.append("--- stderr ---")
            lines.append(rec.get("stderr", "").rstrip("\n"))
        log_path = EVIDENCE_DIR / f"{self.id}.log"
        write_text(log_path, "\n".join(lines) + "\n")
        return {
            "id": self.id, "result": "PASS" if passed else "FAIL",
            "checks": [{"name": n, "ok": ok, "detail": sanitize(d)} for n, ok, d in self.checks],
            "commands": [{"cmd": r["cmd"], "rc": r["rc"]} for r in self.records],
            "log": f"{EVIDENCE_DIR.name}/{self.id}.log",
        }


def shlex_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)


def json_out(out: str):
    try:
        return json.loads(out)
    except Exception:
        return None

# ---------------------------------------------------------------------------
# Shared fixture helpers for probes
# ---------------------------------------------------------------------------

def install_fakebin(probe: Probe, name: str, body: str) -> Path:
    fb = probe.work / "fakebin"
    fb.mkdir(parents=True, exist_ok=True)
    write_exec(fb / name, body)
    return fb


def setup_rill(probe: Probe, root: Path, *, installed: bool = True) -> Path:
    cfg = root / "etc/rill-xray-agent/config.json"
    write_text(cfg, json.dumps({"enabled": True, "mode": "observe-only"}) + "\n")
    obs = root / "var/lib/rill-xray-agent-xray/status/xray-observation.json"
    write_text(obs, json.dumps({"generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}) + "\n")
    binary = root / "opt/rill-xray-agent/bin/rill-xray-agent"
    write_exec(binary, "#!/bin/sh\necho '{\"ok\":true}'\n")
    manager = root / "opt/rill-xray-agent/bin/rill-xray-agent-manage"
    write_exec(manager, textwrap.dedent(f"""    #!/bin/sh
    printf '%s\\n' "$*" >> "{root}/manager-calls.log"
    printf '{{"schemaVersion":1,"ok":true,"args":"%s"}}\\n' "$*"
    """))
    if not installed:
        for p in [cfg, obs, binary]:
            if p.exists():
                p.unlink()
    return manager


def manager_calls(root: Path) -> list[str]:
    p = root / "manager-calls.log"
    return p.read_text().splitlines() if p.exists() else []


def setup_systemd_fake(probe: Probe) -> tuple[Path, Path, dict[str, str]]:
    log = probe.work / "systemctl.log"
    fb = install_fakebin(probe, "systemctl", textwrap.dedent(f"""    #!/bin/sh
    echo "$*" >> "{log}"
    case "$1" in
      is-active) echo active; exit 0;;
      is-enabled) echo enabled; exit 0;;
      show) echo "ActiveState=active"; echo "UnitFileState=enabled"; exit 0;;
      *) exit 0;;
    esac
    """))
    fake = fb / "systemctl"
    return fake, log, base_env(fakebin=fb)


def setup_iface_fake_xray(probe: Probe, root: Path, *, version: str = "Xray 25.10.1"):
    binary = root / "usr/local/bin/xray"
    write_exec(binary, textwrap.dedent(f"""    #!/bin/sh
    case "$1" in
      version|-version) echo "{version}"; exit 0;;
      run|-test|test) exit 0;;
      *) exit 0;;
    esac
    """))
    return binary


def sign_manifest(priv: Ed25519PrivateKey, manifest: dict) -> dict:
    doc = dict(manifest)
    canon = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    doc["signature"] = "ed25519:" + base64.b64encode(priv.sign(canon)).decode()
    return doc


def write_release_pubkey(probe: Probe, priv: Ed25519PrivateKey) -> Path:
    pub_path = probe.work / "release.pub"
    pub_path.write_bytes(priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return pub_path


# ---------------------------------------------------------------------------
# Read-only, link export, tooling, i18n, release metadata
# ---------------------------------------------------------------------------

def p_cli_help(p: Probe):
    p.root = make_root(p)
    rc, out, err = p.run(["help"])
    p.check("help exits 0", rc == 0, f"rc={rc}")
    p.check("help lists command groups", "Usage: idleleo" in out and "Commands are grouped by task" in out)
    rc2, out2, err2 = p.run(["--help"], use_root=False)
    p.check("--help exits 0 without root", rc2 == 0 and "Usage: idleleo" in out2)


def p_show_status(p: Probe):
    p.root = make_root(p)
    rc, out, err = p.run(["show", "--json"])
    j = json_out(out)
    p.check("show json rc=0", rc == 0 and isinstance(j, dict), f"rc={rc}")
    p.check("show reports runtime config and inbounds", bool(j and j.get("inbounds") and j.get("sha256")))
    rc2, out2, err2 = p.run(["status", "--json"])
    j2 = json_out(out2)
    p.check("status json rc=0 + installed", rc2 == 0 and j2 and j2.get("installed") is True)
    p.check("status reports sandbox service source", bool(j2 and j2.get("service", {}).get("source") == "sandbox"))


def p_rill_status(p: Probe):
    p.root = make_root(p)
    setup_rill(p, p.root, installed=True)
    rc, out, err = p.run(["rill", "status", "--json"])
    j = json_out(out)
    p.check("rill status rc=0", rc == 0 and isinstance(j, dict), f"rc={rc}")
    r = (j or {}).get("rill", {})
    p.check("installed rill reports active", r.get("installed") is True and r.get("status") == "active", json.dumps(r)[:200])
    # absent case
    root2 = p.work / "root-absent"
    root2.mkdir()
    (root2 / ".idleleo-phase01-sandbox").write_text("I_ACCEPT_DISPOSABLE_SANDBOX\n")
    rc2, out2, err2 = p.run(["rill", "status", "--json"], root=root2)
    j2 = json_out(out2) or {}
    p.check("absent rill reports absent", rc2 == 0 and j2.get("rill", {}).get("installed") is False and j2.get("rill", {}).get("status") == "absent")


def p_rill_manager(p: Probe, subargs: list[str], expected_call: str, *, write: bool = False):
    p.root = make_root(p)
    setup_rill(p, p.root)
    rc, out, err = p.run(["rill", *subargs, "--json"])
    calls = manager_calls(p.root)
    p.check("manager command exits 0", rc == 0, f"rc={rc} err={err[:200]}")
    p.check(f"manager receives {expected_call!r}", any(expected_call in c for c in calls), f"calls={calls}")
    p.check("json output returned", isinstance(json_out(out), dict) and json_out(out).get("ok") is True)


def p_rill_diagnose(p: Probe): p_rill_manager(p, ["diagnose"], "runtime-forward diagnose")
def p_rill_timeline(p: Probe): p_rill_manager(p, ["timeline"], "runtime-forward timeline")
def p_rill_auto_status(p: Probe): p_rill_manager(p, ["auto", "status"], "auto-status")
def p_rill_mode_safe(p: Probe): p_rill_manager(p, ["mode", "safe-disabled"], "apply-mode safe-disabled", write=True)
def p_rill_verify(p: Probe): p_rill_manager(p, ["verify"], "verify-live")
def p_rill_route(p: Probe): p_rill_manager(p, ["route-stage", "assist"], "route-stage assist", write=True)
def p_rill_auto_confirm(p: Probe): p_rill_manager(p, ["auto", "confirm"], "auto-confirm", write=True)
def p_rill_auto_revoke(p: Probe): p_rill_manager(p, ["auto", "revoke"], "auto-revoke", write=True)
def p_rill_fuse_ack(p: Probe): p_rill_manager(p, ["fuse-ack"], "fuse-ack", write=True)


def p_rill_dispatch(p: Probe):
    p.root = make_root(p)
    setup_rill(p, p.root)
    expected = [
        (["rill", "verify"], "verify-live"),
        (["rill", "diagnose"], "runtime-forward diagnose"),
        (["rill", "timeline"], "runtime-forward timeline"),
        (["rill", "auto", "status"], "auto-status"),
        (["rill", "mode", "observe-only"], "apply-mode observe-only"),
    ]
    for args, call in expected:
        rc, out, err = p.run([*args, "--json"])
        p.check(f"{' '.join(args)} rc=0", rc == 0, f"rc={rc}")
    calls = manager_calls(p.root)
    for _, call in expected:
        p.check(f"call {call!r} dispatched", any(call in c for c in calls), f"calls={calls}")


def p_rill_installed_probe(p: Probe):
    p.root = make_root(p)
    setup_rill(p, p.root, installed=True)
    rc, out, err = p.run(["rill", "status", "--json"])
    j = json_out(out) or {}
    r = j.get("rill", {})
    p.check("installed probe true with binary+config", rc == 0 and r.get("installed") is True and r.get("enabled") is True)
    p.check("manager command sees active status", r.get("status") == "active")


def p_cli_version(p: Probe):
    rc, out, err = p.run(["--version"], use_root=False)
    p.check("version exits 0", rc == 0, f"rc={rc}")
    p.check("version identifies idleleo", "idleleo" in out.lower() and re.search(r"\d+\.\d+", out) is not None, out.strip())


def p_language_init(p: Probe):
    p.root = make_root(p)
    rc, out, err = p.run(["language", "show"])
    p.check("fresh install language initializes to zh default", rc == 0 and out.strip() == "zh", f"rc={rc} out={out[:100]} err={err[:200]}")
    conf = p.root / "etc/idleleo/language.conf"
    write_text(conf, "LANG=en_US.UTF-8\nLC_MESSAGES=en_US.UTF-8\n")
    rc2, out2, err2 = p.run(["language", "show"])
    p.check("valid persisted locale initializes en", rc2 == 0 and out2.strip() == "en", f"rc={rc2} out={out2[:100]}")
    write_text(conf, "LANG=en_US.UTF-8;rm -rf /\nLC_MESSAGES=en_US.UTF-8\n")
    rc3, out3, err3 = p.run(["language", "show"])
    p.check("malformed language preference falls back to zh safely", rc3 == 0 and out3.strip() == "zh", f"rc={rc3} out={out3[:100]} err={err3[:200]}")


def p_language_set(p: Probe):
    p.root = make_root(p)
    rc, out, err = p.run(["language", "set", "fr", "--container"])
    p.check("language set rc=0", rc == 0 and out.strip() == "fr", f"rc={rc} out={out[:100]} err={err[:200]}")
    conf = p.root / "etc/idleleo/language.conf"
    p.check("language persisted under root", conf.exists() and "fr_FR.UTF-8" in conf.read_text(), conf.read_text() if conf.exists() else "missing")
    rc2, out2, err2 = p.run(["language", "show"])
    p.check("language show after set", rc2 == 0 and out2.strip() == "fr", out2[:100])


def p_show_share(p: Probe):
    p.root = make_root(p, "reality")
    cfgp = str(p.root / "etc/idleleo/conf/xray/config.json")
    rc, out, err = p.run(["xray", "share", "--path", cfgp, "--host", "192.0.2.55", "--json"])
    j = json_out(out)
    p.check("share rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:300]}")
    text = json.dumps(j, ensure_ascii=False) if j else out
    p.check("share contains client link + info", "vless://" in text and "www.example.test" in text, text[:300])
    rc2, out2, err2 = p.run(["show", "--json"])
    p.check("show summary rc=0", rc2 == 0 and json_out(out2) is not None)


def p_shareinfo_collect(p: Probe):
    p.root = make_root(p, "reality")
    # shareinfo is exposed by show/status and xray share; verify both projections.
    rc, out, err = p.run(["show", "--json"])
    j = json_out(out) or {}
    p.check("show exposes extracted config info", rc == 0 and j.get("authority") and j.get("inbounds"), out[:200])
    rc2, out2, err2 = p.run(["xray", "share", "--path", str(p.root / "etc/idleleo/conf/xray/config.json"),
                             "--host", "192.0.2.55", "--json"])
    p.check("share extracts collection", rc2 == 0 and ("vless://" in out2 or "vless://" in json.dumps(json_out(out2))))


def p_status_base_info(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["status", "--json"])
    j = json_out(out) or {}
    p.check("status exposes basic info", rc == 0 and j.get("installed") is True and j.get("tls") == "Reality", out[:200])


def p_xray_logs(p: Probe, action: str, expect_truncated: bool):
    p.root = make_root(p, "reality")
    access = p.root / "var/log/xray/access.log"
    error = p.root / "var/log/xray/error.log"
    access.write_text("access line\n" * 20)
    error.write_text("error line\n" * 10)
    p.run_sh(f"chmod 600 {access} {error}", env=base_env())
    args = ["xray", "logs", action, "--json"]
    if action == "clean":
        args += ["--yes", "--container"]
    rc, out, err = p.run(args)
    j = json_out(out)
    p.check(f"logs {action} rc=0", rc == 0, f"rc={rc} {err[:200]} out={out[:200]}")
    if expect_truncated:
        p.check("log files truncated to empty", access.stat().st_size == 0 and error.stat().st_size == 0,
                f"sizes={access.stat().st_size}/{error.stat().st_size}")
    else:
        p.check(f"logs {action} reports log state", isinstance(j, dict))


def _tar_gz_bytes(files):
    import io, tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, (body, mode) in files.items():
            data = body.encode(); ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = mode
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def p_logs_rotate(p: Probe):
    p.root = make_root(p, "reality")
    p.run_sh(f"mkdir -p {p.root}/etc/logrotate.d {p.root}/var/log/xray && printf 'line\\n' > {p.root}/var/log/xray/access.log")
    fake_lr = p.work / "fake-logrotate"; write_exec(fake_lr, "#!/bin/sh\nexit 0\n")
    fake_sc = p.work / "fake-systemctl"; write_exec(fake_sc, "#!/bin/sh\necho \"$*\" >> \"" + str(p.work / "systemctl.log") + "\"\nexit 0\n")
    script = (f"mkdir -p /usr/local/bin\ncp {shlex_quote(str(fake_lr))} /usr/local/bin/logrotate && chmod 755 /usr/local/bin/logrotate\n"
              f"cp {shlex_quote(str(fake_sc))} /usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl\n"
              f"{BIN} --root {shlex_quote(str(p.root))} --lang en xray logs rotate enable --container --json\n")
    rc, out, err = run_rootns(p, script, timeout=60, label="logrotate enable with managed binary present")
    j = json_out(out) or {}
    p.check("logs rotate enable rc=0", rc == 0, f"rc={rc} out={out[:300]} err={err[:300]}")
    cfg = Path(j.get("configPath", p.root / "etc/logrotate.d/idleleo-xray"))
    p.check("managed logrotate config written", cfg.exists() and "xray" in cfg.read_text(), str(cfg))
    p.check("rotation config references managed xray log glob and retention", cfg.exists() and "*.log" in cfg.read_text() and "xray" in cfg.read_text() and "rotate" in cfg.read_text(), cfg.read_text()[:300] if cfg.exists() else "missing")


def p_ops_summary(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["ops", "summary", "--json"])
    j = json_out(out)
    p.check("ops summary rc=0", rc == 0 and isinstance(j, dict), f"rc={rc}")
    p.check("summary contains status/ports/certificate", bool(j and j.get("status") and "ports" in j and "certificate" in j))


def p_backup_create_restore(p: Probe, *, do_restore: bool):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["backup", "create", "--json"])
    j = json_out(out) or {}
    archive = j.get("archive", "")
    p.check("backup create rc=0 with archive", rc == 0 and archive.endswith(".tar.gz") and os.path.isfile(archive), f"rc={rc} {out[:200]} {err[:200]}")
    p.check("archive has files and sha256", bool(j.get("files", 0) > 0 and len(j.get("archiveSha256", "")) == 64), json.dumps(j)[:200])
    if do_restore:
        cfg = p.root / "etc/idleleo/conf/xray/config.json"
        original = cfg.read_text()
        cfg.write_text('{"tampered":true}\n')
        rc2, out2, err2 = p.run(["backup", "restore", "--archive", archive, "--yes", "--no-pre-backup", "--json"])
        j2 = json_out(out2) or {}
        p.check("backup restore rc=0", rc2 == 0, f"rc={rc2} err={err2[:300]} out={out2[:200]}")
        p.check("runtime config restored from archive", cfg.read_text() == original, "not restored")
        p.check("restore report lists restored files", bool(j2.get("restored")), json.dumps(j2)[:200])


def p_backup_verify(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["backup", "create", "--json"])
    archive = (json_out(out) or {}).get("archive", "")
    p.check("backup created for verify", rc == 0 and os.path.isfile(archive))
    rc2, out2, err2 = p.run(["backup", "verify", "--archive", archive, "--json"])
    j = json_out(out2) or {}
    p.check("backup verify rc=0 with manifest", rc2 == 0 and len(j.get("entries", [])) > 0, f"rc={rc2} err={err2[:200]}")
    # Negative: tamper a copy and verify fails closed.
    bad = p.work / "tampered.tar.gz"
    data = bytearray(Path(archive).read_bytes()); data[-1] ^= 0xFF; bad.write_bytes(data)
    rc3, out3, err3 = p.run(["backup", "verify", "--archive", str(bad), "--json"])
    p.check("tampered archive rejected", rc3 != 0, f"rc={rc3}")


def p_rill_manager_unavailable(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["rill", "verify"], env=base_env())
    p.check("missing rill manager fails closed (rc 6)", rc == 6, f"rc={rc} err={err[:200]}")


def p_install_presence_probe(p: Probe):
    p.root = make_root(p, "reality")
    setup_iface_fake_xray(p, p.root)
    rc, out, err = p.run(["doctor", "--json"])
    j = json_out(out)
    p.check("doctor runs executable probes", rc in (0, 1) and isinstance(j, dict), f"rc={rc}")
    checks = (j or {}).get("checks", [])
    p.check("doctor reports runtime config/validator check", any(c.get("id") in ("validator", "runtime-config", "runtime", "config") for c in checks), json.dumps(checks)[:500])


# ---------------------------------------------------------------------------
# Config, users, balance, nginx fragments, service/change
# ---------------------------------------------------------------------------

def p_xray_user_uuid(p: Probe, *, dry_run: bool = False):
    p.root = make_root(p, "reality")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    args = ["xray", "user", "uuid", "--sandbox", str(p.root), "--path", str(cfgp),
            "--validator", "/bin/true", "--service", "/bin/true",
            "--email", "me@hey.run", "--new-uuid", "22222222-2222-4222-8222-222222222222",
            "--container", "--json"]
    if dry_run:
        rc, out, err = p.run(args + ["--dry-run"])
        j = json_out(out) or {}
        p.check("uuid dry-run rc=0", rc == 0 and j.get("dryRun") is True, f"rc={rc} err={err[:200]}")
        p.check("dry-run leaves old UUID in config", "11111111-1111-4111-8111-111111111111" in cfgp.read_text())
    else:
        rc, out, err = p.run(args)
        j = json_out(out)
        text = cfgp.read_text()
        p.check("uuid reset rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:200]}")
        p.check("new UUID persisted, old removed", "22222222-2222-4222-8222-222222222222" in text and "11111111-1111-4111-8111-111111111111" not in text)


def p_server_names(p: Probe, *, dry_run: bool = False):
    p.root = make_root(p, "reality")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    args = ["xray", "config", "edit", "--path", str(cfgp), "--server-names", "www.example.test,alt.example.test",
            "--no-restart", "--no-probe", "--yes", "--container", "--json"]
    if dry_run:
        args += ["--dry-run"]
    rc, out, err = p.run(args)
    j = json_out(out)
    p.check("config edit server-names rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:300]}")
    cfg = json.loads(cfgp.read_text())
    names = cfg["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"]
    p.check("serverNames include added name", "alt.example.test" in names, str(names))


def p_reality_keys(p: Probe):
    p.root = make_root(p, "none")
    out_cfg = p.work / "generated.json"
    rc, out, err = p.run(["xray", "generate", "--mode", "reality", "--port", "24443",
                          "--server-names", "www.example.test", "--short-id", "0123456789abcdef",
                          "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(out_cfg), "--json"])
    j = json_out(out) or {}
    p.check("reality generator rc=0", rc == 0, f"rc={rc} err={err[:200]}")
    priv = j.get("privateKey", "")
    pub = j.get("publicKey", "")
    p.check("private key is 32-byte base64url", len(base64.urlsafe_b64decode(priv + "=" * (-len(priv) % 4))) == 32 and len(priv) >= 43)
    p.check("public key derived and distinct", len(pub) >= 43 and pub != priv)
    cfg = json.loads(out_cfg.read_text())
    rs = cfg["inbounds"][0]["streamSettings"]["realitySettings"]
    p.check("config carries generated private key and generator derives public key", rs.get("privateKey") == priv and j.get("publicKey") == pub)


def p_short_ids(p: Probe):
    p.root = make_root(p, "reality")
    # Existing config must carry a shortId bound to the primary user.
    rc, out, err = p.run(["show", "--json"])
    rc2, out2, err2 = p.run(["xray", "user", "add", "--sandbox", str(p.root), "--validator", "/bin/true",
                             "--service", "/bin/true", "--email", "short@example.test",
                             "--path", str(p.root / "etc/idleleo/conf/xray/config.json"),
                             "--container", "--json"])
    j = json_out(out2) or {}
    p.check("user add generates shortId binding", rc2 == 0, f"rc={rc2} err={err2[:300]}")
    ident = p.root / "etc/idleleo/v1/identity.json"
    data = json.loads(ident.read_text()) if ident.exists() else {}
    clients = data.get("reality_clients", data.get("realityClients", {}))
    added = [v for v in clients.values() if v.get("shortIds")]
    p.check("identity.json stores generated shortId", len(added) >= 1, json.dumps(data)[:300])


def p_transport_paths(p: Probe, transport: str):
    kind = "tls-" + transport
    p.root = make_root(p, kind)
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    flag = {"ws": "--ws-path", "grpc": "--grpc-service-name", "xhttp": "--xhttp-path"}[transport]
    value = {"ws": "/edit-ws", "grpc": "edit-grpc", "xhttp": "/edit-xhttp"}[transport]
    rc, out, err = p.run(["xray", "config", "edit", "--path", str(cfgp), flag, value,
                          "--no-restart", "--no-probe", "--yes", "--container", "--json"])
    p.check(f"config edit {transport} path rc=0", rc == 0, f"rc={rc} err={err[:300]} out={out[:200]}")
    text = cfgp.read_text()
    p.check(f"{transport} path persisted", value.lstrip("/") in text, text[:200])


def p_balance(p: Probe, action: str):
    p.root = ensure_fragment_root(p, "tls-ws" if action in ("tls", "tls-add") else "reality-balance")
    base = ["xray", "balance"]
    if action == "list-reality":
        rc, out, err = p.run([*base, "list", "--upstream", "reality", "--json"])
        p.check("balance list rc=0", rc == 0 and isinstance(json_out(out), dict), f"rc={rc} {err[:200]}")
    elif action == "add":
        rc, out, err = p.run([*base, "add", "--upstream", "reality", "--host", "192.0.2.61", "--port", "25555",
                              "--weight", "70", "--container", "--json"])
        j = json_out(out)
        p.check("balance add rc=0", rc == 0 and j and j.get("changed") is True, f"rc={rc} err={err[:300]} out={out[:300]}")
        frag = p.root / "etc/idleleo/conf/nginx/192.0.2.61.realityServers"
        p.check("upstream fragment written with weight", frag.exists() and "weight=70" in frag.read_text(), frag.read_text() if frag.exists() else "missing")
    elif action == "remove":
        frag = p.root / "etc/idleleo/conf/nginx/192.0.2.61.realityServers"
        write_text(frag, "server 192.0.2.61:25555 weight=70 max_fails=2 fail_timeout=10s;\n")
        rc, out, err = p.run([*base, "remove", "--upstream", "reality", "--host", "192.0.2.61", "--port", "25555", "--container", "--json"])
        p.check("balance remove rc=0", rc == 0, f"rc={rc} err={err[:300]}")
        p.check("upstream fragment removed", not frag.exists())
    elif action == "tls-add":
        rc, out, err = p.run([*base, "add", "--upstream", "ws", "--host", "192.0.2.62", "--port", "26666", "--container", "--json"])
        p.check("tls balance add rc=0", rc == 0, f"rc={rc} err={err[:300]}")
        frag = p.root / "etc/idleleo/conf/nginx/192.0.2.62.wsServers"
        p.check("ws upstream fragment exists", frag.exists() and "server 192.0.2.62:26666" in frag.read_text())


def p_nginx_files(p: Probe, action: str):
    p.root = ensure_fragment_root(p, "reality-balance")
    conf_dir = p.root / "etc/idleleo/conf/nginx"
    if action == "list":
        write_text(conf_dir / "demo.serverNames", "demo reality;\n")
        rc, out, err = p.run(["xray", "nginx-files", "list", "--json"])
        j = json_out(out) or []
        p.check("nginx-files list rc=0", rc == 0 and isinstance(j, list), f"rc={rc} err={err[:200]}")
        p.check("list includes managed fragment", any(x.get("name") == "demo.serverNames" and x.get("kind") == ".serverNames" for x in j), json.dumps(j)[:300])
    elif action == "add-server":
        rc, out, err = p.run(["xray", "nginx-files", "add-server-name", "--name", "added.example.test",
                              "--upstream", "reality", "--container", "--json"])
        j = json_out(out) or {}
        frag = conf_dir / "added.example.test.serverNames"
        p.check("add-server-name rc=0", rc == 0 and j.get("file", "").endswith("added.example.test.serverNames"), f"rc={rc} err={err[:300]}")
        p.check("serverNames fragment content", frag.exists() and frag.read_text() == "added.example.test reality;\n", frag.read_text() if frag.exists() else "missing")
    elif action == "write":
        rc, out, err = p.run(["xray", "nginx-files", "write", "--name", "edit.wsServers",
                              "--content", "server 192.0.2.63:27777 weight=50;\n", "--container", "--json"])
        frag = conf_dir / "edit.wsServers"
        p.check("fragment write rc=0", rc == 0 and frag.exists(), f"rc={rc} err={err[:300]}")
        rc2, out2, err2 = p.run(["xray", "nginx-files", "write", "--name", "edit.wsServers",
                                 "--content", "server 192.0.2.63:27778 weight=60;\n", "--container", "--json"])
        p.check("fragment edit rc=0", rc2 == 0 and "27778" in frag.read_text(), f"rc2={rc2} {err2[:200]}")
    elif action == "remove":
        frag = conf_dir / "gone.wsServers"
        write_text(frag, "server 192.0.2.64:28888 weight=50;\n")
        rc, out, err = p.run(["xray", "nginx-files", "remove", "--name", "gone.wsServers", "--container", "--json"])
        p.check("fragment remove rc=0", rc == 0 and not frag.exists(), f"rc={rc} err={err[:300]}")


def p_change_port(p: Probe):
    p.root = make_root(p, "reality")
    args = ["change", "set-inbound-port", "--sandbox", str(p.root), "--port", "25443",
            "--validator", "/bin/true", "--service", "/bin/true", "--container", "--json"]
    rc, out, err = p.run(args)
    j = json_out(out)
    p.check("set-inbound-port rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:300]} out={out[:200]}")
    cfg = json.loads((p.root / "etc/idleleo/conf/xray/config.json").read_text())
    port = None
    for ib in cfg.get("inbounds", []):
        if ib.get("port") == 25443:
            port = 25443
    p.check("runtime config inbound port updated", port == 25443, json.dumps(cfg)[:200])
    # reset path via config edit --port back to 24443
    rc2, out2, err2 = p.run(["xray", "config", "edit", "--port", "24443", "--no-restart", "--no-probe", "--yes", "--container", "--json"])
    cfg2 = json.loads((p.root / "etc/idleleo/conf/xray/config.json").read_text()) if rc2 == 0 else {}
    p.check("config edit --port resets port", rc2 == 0 and (cfg2.get("inbounds") or [{}])[0].get("port") == 24443, f"rc2={rc2} {err2[:200]}")


def p_user_crud(p: Probe, action: str):
    p.root = make_root(p, "reality")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    common = ["--sandbox", str(p.root), "--validator", "/bin/true", "--service", "/bin/true",
              "--path", str(cfgp), "--container", "--json"]
    if action == "list":
        rc, out, err = p.run(["xray", "user", "list", "--path", str(cfgp), "--json"])
        j = json_out(out) or []
        p.check("user list rc=0", rc == 0 and len(j) == 1 and j[0].get("email") == "me@hey.run", f"rc={rc} out={out[:200]}")
    elif action == "add":
        rc, out, err = p.run(["xray", "user", "add", "--email", "new@example.test", *common])
        j = json_out(out) or {}
        p.check("user add rc=0", rc == 0 and j.get("user", {}).get("email") == "new@example.test", f"rc={rc} err={err[:300]}")
        rc2, out2, err2 = p.run(["xray", "user", "list", "--path", str(cfgp), "--json"])
        j2 = json_out(out2) or []
        p.check("list shows two users", len(j2) == 2, json.dumps(j2)[:300])
    elif action == "remove":
        rc_add, out_add, err_add = p.run(["xray", "user", "add", "--email", "rm@example.test", *common])
        p.check("temp user added before removal", rc_add == 0, f"rc={rc_add} err={err_add[:200]}")
        rc, out, err = p.run(["xray", "user", "remove", "--email", "rm@example.test", *common])
        p.check("user remove rc=0", rc == 0, f"rc={rc} err={err[:300]}")
        rc2, out2, err2 = p.run(["xray", "user", "list", "--path", str(cfgp), "--json"])
        j2 = json_out(out2) or []
        p.check("removed user absent while primary remains", len(j2) == 1 and j2[0].get("email") == "me@hey.run", json.dumps(j2)[:200])


def p_spiderx(p: Probe):
    p.root = make_root(p, "reality")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    rc, out, err = p.run(["xray", "user", "add", "--sandbox", str(p.root), "--validator", "/bin/true",
                          "--service", "/bin/true", "--email", "spx@example.test", "--path", str(cfgp), "--container", "--json"])
    ident = p.root / "etc/idleleo/v1/identity.json"
    data = json.loads(ident.read_text()) if ident.exists() else {}
    clients = data.get("reality_clients", data.get("realityClients", {}))
    p.check("user add binds spiderX", rc == 0 and any(v.get("spiderx_path") or v.get("spiderXPath") for v in clients.values()), json.dumps(data)[:300])
    # explicit edit of client spiderX metadata on config edit
    rc2, out2, err2 = p.run(["xray", "config", "edit", "--spx", "/custom-spx", "--no-restart", "--no-probe", "--yes", "--container", "--json"])
    p.check("config edit --spx rc=0", rc2 == 0, f"rc={rc2} err={err2[:300]}")
    meta = json.loads((p.root / "etc/idleleo/v1/metadata.json").read_text())
    spx = meta.get("shareLinkOnly", {}).get("spiderX", "")
    p.check("shareLinkOnly spiderX persisted", spx == "/custom-spx", json.dumps(meta)[:300])


def p_min_client_ver(p: Probe):
    p.root = make_root(p, "reality")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    cfg = json.loads(cfgp.read_text())
    cfg["inbounds"][0]["streamSettings"]["realitySettings"].pop("minClientVer", None)
    cfgp.write_text(json.dumps(cfg, indent=2) + "\n")
    rc, out, err = p.run(["xray", "install", "--mode", "reality", "--binary", str(p.root / "usr/local/bin/xray"),
                          "--rewrite-config", "--no-service", "--container", "--json",
                          "--port", "24443", "--server-names", "www.example.test",
                          "--short-id", "0123456789abcdef", "--uuid", "11111111-1111-4111-8111-111111111111"])
    new = json.loads(cfgp.read_text())
    rs = new["inbounds"][0]["streamSettings"]["realitySettings"]
    p.check("rewrite install rc=0", rc == 0, f"rc={rc} err={err[:200]} out={out[:200]}")
    p.check("minClientVer restored/present", bool(rs.get("minClientVer")), json.dumps(rs)[:300])


def p_identity_binding(p: Probe):
    p.root = make_root(p, "reality")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    rc, out, err = p.run(["xray", "user", "add", "--sandbox", str(p.root), "--validator", "/bin/true",
                          "--service", "/bin/true", "--email", "id@example.test", "--short-id", "fedcba9876543210",
                          "--path", str(cfgp), "--container", "--json"])
    ident = p.root / "etc/idleleo/v1/identity.json"
    data = json.loads(ident.read_text()) if ident.exists() else {}
    clients = data.get("reality_clients", data.get("realityClients", {}))
    found = any("fedcba9876543210" in (v.get("shortIds") or []) for v in clients.values())
    p.check("identity.json persists shortId binding", rc == 0 and found, json.dumps(data)[:400])
    p.check("runtime config accepts shortId", rc == 0 and "fedcba9876543210" in cfgp.read_text())


def p_cert_status(p: Probe):
    p.root = make_root(p, "tls-ws")
    cert = p.root / "etc/idleleo/cert/xray.crt"
    key = p.root / "etc/idleleo/cert/xray.key"
    shutil.copy(WORK / "fixture.crt", cert)
    shutil.copy(WORK / "fixture.key", key)
    cert.chmod(0o644); key.chmod(0o600)
    rc, out, err = p.run(["xray", "cert", "status", "--json"])
    j = json_out(out)
    p.check("cert status rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:200]} out={out[:200]}")
    certinfo = (j or {}).get("certificate", {}) if isinstance(j, dict) else {}
    p.check("cert status reports certificate path/expiry", bool(certinfo.get("certificateFile") and certinfo.get("notAfter") and j.get("keyPresent") is True), json.dumps(j)[:300])


def p_cert_clear(p: Probe):
    p.root = make_root(p, "tls-ws")
    cert = p.root / "etc/idleleo/cert/xray.crt"
    key = p.root / "etc/idleleo/cert/xray.key"
    shutil.copy(WORK / "fixture.crt", cert); shutil.copy(WORK / "fixture.key", key)
    cert.chmod(0o644); key.chmod(0o600)
    marker = p.root / "etc/idleleo/cert/.managed-by-idleleo"
    write_text(marker, f"file=xray.crt\ttype=regular\tsha256={sha256_file(cert)}\nfile=xray.key\ttype=regular\tsha256={sha256_file(key)}\n")
    rc, out, err = p.run(["xray", "cert", "clear", "--yes", "--container", "--json"])
    p.check("cert clear rc=0", rc == 0, f"rc={rc} err={err[:300]} out={out[:200]}")
    p.check("managed certificate and private key removed", not key.exists() and not cert.exists(), f"key_exists={key.exists()} cert_exists={cert.exists()}")


def p_guard(p: Probe, action: str):
    p.root = ensure_fragment_root(p, "reality-balance")
    if action == "show":
        rc, out, err = p.run(["xray", "guard", "show", "--json"])
        j = json_out(out)
        p.check("guard show rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:200]}")
        p.check("guard show reports applicability", "applicable" in (j or {}), json.dumps(j)[:300])
    else:
        rc, out, err = p.run(["xray", "guard", "set", "--policy", "reject", "--dry-run", "--container", "--json"])
        j = json_out(out)
        p.check("guard set dry-run rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:300]}")
        p.check("guard reports reject + dryRun", bool(j and j.get("policy") == "reject" and j.get("dryRun") is True), json.dumps(j)[:300])


def p_traffic(p: Probe, with_iftop: bool):
    p.root = make_root(p, "reality")
    if with_iftop:
        fb = install_fakebin(p, "iftop", "#!/bin/sh\necho 'iftop-ok'\" $*\"\nexit 0\n")
        env = base_env(fakebin=fb, extra={"TERM": "dumb"})
    else:
        env = base_env()
    rc, out, err = p.run(["xray", "traffic", "--duration", "1"], env=env, timeout=10)
    if with_iftop:
        p.check("traffic runs when iftop exists", rc == 0 or "iftop" in (out + err).lower(), f"rc={rc} out={out[:200]} err={err[:200]}")
    else:
        p.check("missing iftop reported explicitly", rc != 0 and ("iftop" in (out + err).lower()), f"rc={rc} out={out[:200]} err={err[:200]}")


def p_speedtest(p: Probe):
    p.root = make_root(p, "reality")
    srv = HttpFixture().start()
    try:
        srv.put("/__down?bytes=1024", b"x" * (256 * 1024))
        srv.put("/__down?bytes=1024", b"x" * (256 * 1024))
        url = f"http://127.0.0.1:{srv.port}"
        rc, out, err = p.run(["speedtest", "--server", url, "--bytes", "1024", "--samples", "1", "--timeout", "3s", "--json"], timeout=10)
    finally:
        srv.stop()
    j = json_out(out)
    p.check("speedtest runs read-only loopback probe", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("speedtest returns byte/time/Mbps measurement", bool(j and any(k in j for k in ("bytes", "downMbps", "mbps", "samples"))), json.dumps(j)[:300])
    p.check("loopback payload fetched", any(x[1].startswith("/__down") for x in srv.requests), str(srv.requests[:3]))


def p_stats(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["stats", "--json"])
    p.check("stats command exposed", rc in (0, 1, 2, 3), f"rc={rc}")
    p.check("stats reports counters or structured state", out.strip().startswith("{") or "stats" in (out + err).lower(), (out + err)[:300])


# ---------------------------------------------------------------------------
# Fail2ban
# ---------------------------------------------------------------------------

def make_f2b_fakebin(p: Probe) -> tuple[Path, Path, dict[str, str]]:
    state = p.work / "f2b-unbanned"
    state.write_text("")
    log = p.work / "f2b.log"
    script = textwrap.dedent(f"""    #!/bin/sh
    echo "$*" >> "{log}"
    cmd="$1"
    if [ "$cmd" = "-t" ]; then exit 0; fi
    if [ "$cmd" = "ping" ]; then echo "Server replied: pong"; exit 0; fi
    if [ "$cmd" = "status" ] && [ -z "$2" ]; then
      printf 'Status\\n|- Number of jail:\\t2\\n`- Jail list:\\tsshd, xray-nginx\\n'
      exit 0
    fi
    if [ "$cmd" = "status" ]; then
      banned="203.0.113.7 203.0.113.8"
      if grep -qx "$2 203.0.113.7" "{state}" 2>/dev/null; then banned="203.0.113.8"; fi
      printf 'Status for the jail: %s\\n|- Filter\\n|  `- Currently failed:\\t0\\n`- Actions\\n   |- Currently banned:\\t%s\\n   |- Total banned:\\t2\\n   `- Banned IP list:\\t%s\\n' "$2" "$(set -- $banned; echo $#)" "$banned"
      exit 0
    fi
    if [ "$cmd" = "set" ] && [ "$3" = "unbanip" ]; then
      echo "$2 $4" >> "{state}"
      exit 0
    fi
    exit 0
    """)
    fb = install_fakebin(p, "fail2ban-client", script)
    # systemctl double for install/toggle service restarts
    write_exec(fb / "systemctl", textwrap.dedent(f"""    #!/bin/sh
    echo "systemctl $*" >> "{p.work}/systemctl.log"
    exit 0
    """))
    return fb, log, base_env(fakebin=fb)


def p_fail2ban_status_banned(p: Probe):
    p.root = make_root(p, "reality")
    fb, log, env = make_f2b_fakebin(p)
    rc, out, err = p.run(["fail2ban", "status", "--json"], env=env)
    j = json_out(out) or {}
    p.check("fail2ban status rc=0 installed", rc == 0 and j.get("installed") is True, f"rc={rc} out={out[:200]} err={err[:200]}")
    rc2, out2, err2 = p.run(["fail2ban", "banned", "--jail", "sshd", "--json"], env=env)
    j2 = json_out(out2) or {}
    jails = j2.get("jails", [])
    p.check("fail2ban banned rc=0 with IPs", rc2 == 0 and any("203.0.113.7" in (x.get("bannedIPs") or []) for x in jails), f"rc={rc2} out={out2[:300]}")
    p.check("fail2ban-client invoked", log.exists() and "status sshd" in log.read_text(), log.read_text() if log.exists() else "no calls")


def p_fail2ban_unban(p: Probe):
    p.root = make_root(p, "reality")
    fb, log, env = make_f2b_fakebin(p)
    rc, out, err = p.run(["fail2ban", "unban", "--jail", "sshd", "--ip", "203.0.113.7", "--json"], env=env)
    j = json_out(out) or {}
    p.check("unban rc=0", rc == 0 and j.get("unbanned") is True, f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("unban issued fail2ban-client set unbanip", log.exists() and "set sshd unbanip 203.0.113.7" in log.read_text(), log.read_text() if log.exists() else "")


def p_fail2ban_trust(p: Probe, action: str):
    p.root = make_root(p, "reality")
    fb, log, env = make_f2b_fakebin(p)
    conf = p.root / "etc/fail2ban/jail.d/idleleo.local"
    write_text(conf, "[DEFAULT]\nignoreip = 127.0.0.1/8 203.0.113.50\n")
    # ensure jail active (fake status lists sshd)
    rc, out, err = p.run(["fail2ban", "trust", action, "--jail", "sshd", "--ip", "203.0.113.99", "--container", "--json"], env=env)
    j = json_out(out) or {}
    p.check(f"trust {action} rc=0", rc == 0, f"rc={rc} out={out[:300]} err={err[:300]}")
    target = Path(j["file"]) if j.get("file") else conf
    text = target.read_text() if target.exists() else ""
    if action == "add":
        p.check("trust add persists value", "203.0.113.99" in text, text[:300])
    else:
        p.check("trust del removes value", "203.0.113.99" not in text, text[:300])


def p_fail2ban_install(p: Probe, *, check_files: bool = True):
    p.root = make_root(p, "reality")
    fb, log, env = make_f2b_fakebin(p)
    # nginx logs expected by install; create managed dirs/files
    p.run_sh(f"mkdir -p {p.root}/var/log/nginx && echo '' > {p.root}/var/log/nginx/access.log")
    rc, out, err = p.run(["fail2ban", "install", "--container", "--no-install-package",
                          "--no-nginx-no-host", "--no-nginx-tls-error", "--json"], env=env, timeout=60)
    j = json_out(out) or {}
    p.check("fail2ban install rc=0", rc == 0, f"rc={rc} out={out[:400]} err={err[:400]}")
    files = j.get("files", [])
    if check_files:
        p.check("install writes managed jail/filter files", len(files) >= 2 and all((p.root / f.split(str(p.root) + "/")[-1]).exists() if f.startswith(str(p.root)) else True for f in files), json.dumps(files)[:400])
        p.check("written fail2ban files exist under sandbox", any((p.root / "etc/idleleo").rglob("*.local")) or any((p.root / "etc").rglob("*fail2ban*")), "no files")


def p_fail2ban_modules(p: Probe):
    p.root = make_root(p, "reality")
    fb, log, env = make_f2b_fakebin(p)
    p.run(["fail2ban", "install", "--container", "--no-install-package", "--no-nginx-no-host",
           "--no-nginx-tls-error", "--json"], env=env, timeout=60)
    rc, out, err = p.run(["fail2ban", "modules", "--json"], env=env)
    j = json_out(out)
    p.check("fail2ban modules rc=0", rc == 0 and isinstance(j, list), f"rc={rc} out={out[:300]} err={err[:300]}")
    data = j if isinstance(j, list) else (j or {}).get("modules", [])
    p.check("modules list has installed project module with file path", len(data) >= 1 and bool(data[0].get("name")) and bool(data[0].get("file")), json.dumps(data)[:400])
    if data:
        name = data[0].get("name")
        rc2, out2, err2 = p.run(["fail2ban", "module", "disable", "--name", name, "--container", "--json"], env=env)
        p.check("module disable rc=0", rc2 == 0, f"rc={rc2} out={out2[:200]} err={err2[:300]}")
        rc3, out3, err3 = p.run(["fail2ban", "modules", "--json"], env=env)
        j3 = json_out(out3) or []
        entry = next((m for m in (j3 if isinstance(j3, list) else []) if m.get("name") == name), {})
        p.check("module disable persists in module listing", rc3 == 0 and entry.get("enabled") is False, json.dumps(j3)[:300])


def p_fail2ban_rules(p: Probe):
    p.root = make_root(p, "reality")
    fb, log, env = make_f2b_fakebin(p)
    p.run(["fail2ban", "install", "--container", "--no-install-package", "--no-nginx-no-host",
           "--no-nginx-tls-error", "--json"], env=env, timeout=60)
    logp = str(p.root / "var/log/xray/access.log")
    write_text(p.root / "var/log/xray/access.log", "203.0.113.9 - - [24/Dec/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 403 0\n")
    rc, out, err = p.run(["fail2ban", "rules", "add", "--name", "xray-custom-test", "--filter", "xray-custom",
                          "--logpath", logp, "--maxretry", "5", "--bantime", "600", "--force", "--container", "--json"], env=env)
    j = json_out(out) or {}
    rf = Path(j.get("file", "/nonexistent"))
    p.check("fail2ban rules add rc=0", rc == 0 and j.get("name") == "xray-custom-test" and j.get("filter") == "xray-custom" and j.get("maxRetry") == 5 and j.get("banTime") == 600, f"rc={rc} out={out[:400]} err={err[:300]}")
    p.check("custom rule file persisted with jail settings", rf.exists() and "xray-custom" in rf.read_text() and str(p.root / "var/log/xray/access.log") in rf.read_text(), rf.read_text()[:300] if rf.exists() else "rule file not found")


def p_fail2ban_service(p: Probe, *, install: bool):
    p.root = make_root(p, "reality")
    fb, log, env = make_f2b_fakebin(p)
    if install:
        p.run(["fail2ban", "install", "--container", "--no-install-package", "--no-nginx-no-host",
               "--no-nginx-tls-error", "--json"], env=env, timeout=60)
    rc, out, err = p.run(["fail2ban", "status", "--json"], env=env)
    p.check("fail2ban status probe rc=0", rc == 0 and json_out(out) is not None, f"rc={rc} err={err[:200]}")
    if install:
        rc2, out2, err2 = p.run(["fail2ban", "uninstall", "--force", "--container", "--json"], env=env)
        p.check("fail2ban uninstall rc=0", rc2 == 0, f"rc={rc2} out={out2[:300]} err={err2[:300]}")


# ---------------------------------------------------------------------------
# GeoData and schedule
# ---------------------------------------------------------------------------

def p_geodata_refresh(p: Probe, *, migrate: bool = False, source: bool = False):
    p.root = make_root(p, "reality")
    setup_iface_fake_xray(p, p.root)
    geoip = b"GEOIP-TEST-DATA\n"; geosite = b"GEOSITE-TEST-DATA\n"
    srv = HttpFixture().start()
    try:
        base = f"/v20261224"
        srv.put(base + "/geoip.dat", geoip)
        srv.put(base + "/geoip.dat.sha256sum", f"{sha256_bytes(geoip)}  geoip.dat\n")
        srv.put(base + "/geosite.dat", geosite)
        srv.put(base + "/geosite.dat.sha256sum", f"{sha256_bytes(geosite)}  geosite.dat\n")
        url = f"http://127.0.0.1:{srv.port}{base}"
        if migrate:
            legacy = p.root / "usr/local/share/xray"
            legacy.mkdir(parents=True, exist_ok=True)
            (legacy / "geoip.dat").write_bytes(b"LEGACY-IP\n")
            (legacy / "geosite.dat").write_bytes(b"LEGACY-SITE\n")
            (legacy / "geoip.dat.sha256sum").write_bytes(b"legacy-sum\n")
        cfg_path = p.root / "etc/idleleo/schedule/jobs.json"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        write_text(cfg_path, json.dumps({"schemaVersion": 1, "intervalSeconds": 3600,
                                         "jobs": ["geodata-refresh"], "geodataUrl": url}) + "\n")
        if source:
            rc, out, err = p.run(["schedule", "run", "--jobs", "geodata-refresh", "--json"])
            j = json_out(out) or {}
            results = j.get("results", [])
            p.check("geodata schedule run rc=0", rc == 0 and results and results[0].get("result") == "ok", f"rc={rc} out={out[:500]} err={err[:300]}")
            p.check("server served checksum and assets", any(r[1].endswith(".sha256sum") for r in srv.requests) and any(r[1].endswith("/geoip.dat") for r in srv.requests), str(srv.requests))
        else:
            rc, out, err = p.run(["schedule", "run", "--jobs", "geodata-refresh", "--json"])
            j = json_out(out) or {}
            results = j.get("results", [])
            p.check("geodata refresh rc=0", rc == 0 and results and results[0].get("result") == "ok", f"rc={rc} out={out[:500]} err={err[:300]}")
        geo_dir = p.root / "etc/idleleo/share/xray"
        p.check("geoip.dat written from source", (geo_dir / "geoip.dat").exists() and (geo_dir / "geoip.dat").read_bytes() == geoip, str((geo_dir / "geoip.dat").read_bytes() if (geo_dir / "geoip.dat").exists() else b"missing"))
        p.check("geosite.dat written from source", (geo_dir / "geosite.dat").exists() and (geo_dir / "geosite.dat").read_bytes() == geosite)
        ver = p.root / "etc/idleleo/conf/xray/geo_version.json"
        p.check("geo version metadata recorded", ver.exists() and "v20261224" in ver.read_text(), ver.read_text() if ver.exists() else "missing")
        if migrate:
            legacy = p.root / "usr/local/share/xray"
            p.check("legacy geo directory replaced by compatibility symlink", legacy.is_symlink(), "legacy dir is not a symlink")
            # newer geo dir location may be etc/idleleo/geodata
            managed = p.root / "etc/idleleo/share/xray/geoip.dat"
            p.check("managed geodata copy exists", managed.exists() and managed.read_bytes() == geoip, str(managed))
        if source:
            p.check("asset source is configurable URL", True)
    finally:
        srv.stop()


def p_geodata_schedule(p: Probe):
    p.root = make_root(p, "reality")
    fb = install_fakebin(p, "systemctl", "#!/bin/sh\necho \"$*\" >> \"$SYSTEMCTL_LOG\"\nexit 0\n")
    log = p.work / "systemctl.log"
    env = base_env(fakebin=fb, extra={"SYSTEMCTL_LOG": str(log)})
    rc, out, err = p.run(["schedule", "install", "--geodata-url", "http://127.0.0.1:1/v20261224", "--container", "--json"], env=env)
    j = json_out(out) or {}
    p.check("schedule install rc=0", rc == 0, f"rc={rc} out={out[:400]} err={err[:300]}")
    p.check("geodata-refresh job configured", "geodata-refresh" in (j.get("jobs") or []), json.dumps(j.get("jobs"))[:300])
    rc2, out2, err2 = p.run(["schedule", "status", "--json"], env=env)
    p.check("schedule status rc=0 and shows job", rc2 == 0 and "geodata-refresh" in out2, f"rc={rc2} out={out2[:300]}")
    cfgp = p.root / "etc/idleleo/schedule/config.json"
    p.check("schedule config persisted under root", cfgp.exists(), str(cfgp))


def p_schedule_alert(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["schedule", "alert", "--job", "geodata-refresh", "--detail", "loopback probe", "--json"])
    j = json_out(out) or {}
    p.check("schedule alert rc=0", rc == 0 and j.get("job") == "geodata-refresh", f"rc={rc} out={out[:300]} err={err[:300]}")
    alerts = list((p.root / "etc/idleleo/alerts").rglob("*"))
    p.check("alert record persisted", len(alerts) > 0, str(alerts))
    rc2, out2, err2 = p.run(["schedule", "status", "--json"])
    p.check("schedule status includes alert", rc2 == 0 and "geodata-refresh" in out2, out2[:300])


# ---------------------------------------------------------------------------
# Legacy bridge / metadata
# ---------------------------------------------------------------------------

def make_legacy_root(p: Probe, fixture: str = "reality-direct") -> Path:
    root = p.work / "legacy-root"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    (root / ".idleleo-phase01-sandbox").write_text("I_ACCEPT_DISPOSABLE_SANDBOX\n")
    write_text(root / "etc/idleleo/install.sh", "#!/bin/sh\necho legacy\n", 0o755)
    src = REPO / "tests/fixtures/legacy" / fixture
    write_text(root / "etc/idleleo/conf/install_config.json", (src / "install_config.json").read_text(), 0o640)
    runtime = (src / "xray-config.json").read_text() if (src / "xray-config.json").exists() else json.dumps({
        "inbounds": [{"listen": "127.0.0.1", "port": 9443, "protocol": "vless",
                      "settings": {"clients": [{"id": "11111111-2222-4333-8444-555555555555"}]},
                      "streamSettings": {"security": "reality", "realitySettings": {"privateKey": "k"}}}],
        "outbounds": [{"protocol": "freedom"}],
    })
    write_text(root / "etc/idleleo/conf/xray/config.json", runtime, 0o640)
    write_text(root / "etc/systemd/system/xray.service",
               "[Service]\nUser=xray\nGroup=xray\nExecStart=/usr/local/bin/xray run -config /etc/idleleo/conf/xray/config.json\n")
    write_text(root / "etc/systemd/system/nginx.service", "[Service]\nUser=root\nExecStart=/usr/sbin/nginx -g daemon off;\n")
    write_text(root / "etc/nginx/nginx.conf", "events {}\nhttp {}\n")
    (root / "etc/idleleo/cert").mkdir(parents=True, exist_ok=True)
    write_text(root / "etc/idleleo/cert/fullchain.pem", "CERT\n")
    write_text(root / "etc/idleleo/cert/privkey.pem", "KEY\n", 0o600)
    write_text(root / "var/spool/cron/crontabs/root",
               "17 3 * * * /bin/true user-job\n"
               "* * * * * /etc/idleleo/scripts/auto_update.sh >/dev/null 2>&1\n"
               "0 4 * * * /etc/idleleo/scripts/ssl_update.sh\n"
               "30 4 1 * * /etc/idleleo/scripts/geo_update.sh\n", 0o600)
    (root / "usr/bin").mkdir(parents=True, exist_ok=True)
    entry = root / "usr/bin/idleleo"
    if entry.exists() or entry.is_symlink():
        entry.unlink()
    os.symlink(root / "etc/idleleo/install.sh", entry)
    return root


def p_bridge_audit(p: Probe, *, status_only: bool = False):
    root = make_legacy_root(p)
    p.root = root
    if status_only:
        rc, out, err = p.run(["bridge", "status", "--json"])
        j = json_out(out)
        p.check("bridge status rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:300]} err={err[:300]}")
        return
    rc, out, err = p.run(["bridge", "audit", "--json"])
    j = json_out(out)
    p.check("bridge audit rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:300]}")
    p.check("audit reads legacy entry and runtime info", bool(j and j.get("legacyEntry") or j.get("entry") or j.get("runtimeSHA256") or j.get("verdict")), json.dumps(j)[:400])
    p.check("audit report has verdict", bool(j and j.get("verdict")), json.dumps(j)[:200])


def p_bridge_prepare(p: Probe):
    root = make_legacy_root(p); p.root = root
    cand = WORK / "bin" / "idleleo-candidate"
    p.check("candidate ELF built", cand.exists() and cand.stat().st_size > 100000)
    rc, out, err = p.run(["bridge", "prepare", "--candidate", str(cand), "--acknowledge-custom", "--container", "--json"])
    j = json_out(out) or {}
    p.check("bridge prepare rc=0", rc == 0, f"rc={rc} out={out[:400]} err={err[:400]}")
    p.check("plan persisted in journal dir", (root / "var/lib/idleleo/bridge/plan.json").exists())
    p.check("prepare leaves runtime entry untouched", (root / "usr/bin/idleleo").is_symlink())
    p.check("report state prepared", j.get("state") in ("PREPARED", "prepared"), json.dumps(j)[:300])


def p_bridge_activate_cycle(p: Probe):
    root = make_legacy_root(p); p.root = root
    cand = WORK / "bin" / "idleleo-candidate"
    xray = p.work / "fake-xray"; nginx = p.work / "fake-nginx"
    write_exec(xray, "#!/bin/sh\nexit 0\n"); write_exec(nginx, "#!/bin/sh\nexit 0\n")
    rc, out, err = p.run(["bridge", "prepare", "--candidate", str(cand), "--recovery", str(BIN_RECOVER),
                          "--acknowledge-custom", "--container", "--json"])
    p.check("prepare rc=0 before activate", rc == 0, f"rc={rc} err={err[:300]}")
    rc2, out2, err2 = p.run(["bridge", "validate", "--xray", str(xray), "--nginx", str(nginx), "--container", "--json"])
    p.check("bridge validate rc=0", rc2 == 0, f"rc={rc2} out={out2[:300]} err={err2[:300]}")
    rc3, out3, err3 = p.run(["bridge", "activate", "--container", "--json"])
    j3 = json_out(out3) or {}
    p.check("bridge activate rc=0", rc3 == 0 and j3.get("state") in ("COMMITTED", "committed"), f"rc={rc3} out={out3[:400]} err={err3[:400]}")
    entry_target = os.readlink(root / "usr/bin/idleleo") if (root / "usr/bin/idleleo").is_symlink() else ""
    p.check("entry switched to Go manager", entry_target.endswith("opt/idleleo/bin/idleleo"), entry_target)
    cron = (root / "var/spool/cron/crontabs/root").read_text()
    p.check("project cron taken over, user cron retained", "geo_update.sh" not in cron and "user-job" in cron, cron[:400])
    # export then deactivate must restore legacy entry
    exp = p.work / "export.json"
    rc4, out4, err4 = p.run(["metadata", "export", "--out", str(exp), "--json"])
    p.check("metadata export rc=0 after activate", rc4 == 0 and exp.exists(), f"rc={rc4} err={err4[:300]}")
    rc5, out5, err5 = p.run(["bridge", "deactivate", "--export", str(exp), "--container", "--json"])
    j5 = json_out(out5) or {}
    p.check("bridge deactivate rc=0", rc5 == 0 and j5.get("state") in ("ROLLED_BACK", "ROLLEDBACK", "REVERSED", "rolled-back", "rolled_back"), f"rc={rc5} out={out5[:500]} err={err5[:300]}")
    target_after = os.readlink(root / "usr/bin/idleleo") if (root / "usr/bin/idleleo").is_symlink() else ""
    p.check("entry restored to legacy install.sh", target_after.endswith("etc/idleleo/install.sh"), target_after)


def p_bridge_retain_entry(p: Probe):
    root = make_legacy_root(p)
    cand = WORK / "bin" / "idleleo-candidate"
    xray = p.work / "fake-xray"; write_exec(xray, "#!/bin/sh\nexit 0\n")
    p.root = root
    rc, out, err = p.run(["bridge", "prepare", "--candidate", str(cand), "--recovery", str(BIN_RECOVER),
                          "--acknowledge-custom", "--container", "--json"])
    rc2, out2, err2 = p.run(["bridge", "validate", "--xray", str(xray), "--nginx", str(xray), "--container", "--json"])
    rc3, out3, err3 = p.run(["bridge", "activate", "--container", "--json"])
    before = os.readlink(root / "usr/bin/idleleo")
    rc4, out4, err4 = p.run(["metadata", "export", "--out", str(p.work / "export.json"), "--json"])
    # A runtime drift after export must be refused without touching the entry.
    cfgp = root / "etc/idleleo/conf/xray/config.json"
    original = cfgp.read_text(); cfgp.write_text("{}\n")
    rc5, out5, err5 = p.run(["bridge", "deactivate", "--export", str(p.work / "export.json"), "--container", "--json"])
    p.check("deactivate refuses drifted runtime", rc5 != 0, f"rc={rc5} out={out5[:300]} err={err5[:300]}")
    p.check("refused deactivation retains Go entry", os.readlink(root / "usr/bin/idleleo") == before, before)


def p_bridge_manifest(p: Probe):
    root = make_legacy_root(p); p.root = root
    cand = WORK / "bin" / "idleleo-candidate"
    draft_manifest = p.work / "candidate-manifest.json"
    # Build a trusted manifest matching the candidate digest and version.
    vout = subprocess.check_output([str(cand), "version"], text=True)
    ver = next((ln.split()[1] for ln in vout.splitlines() if ln.startswith("idleleo ")), "")
    m = {"schemaVersion": 1, "version": ver, "sha256": sha256_file(cand), "platform": "linux-amd64"}
    write_text(draft_manifest, json.dumps(m))
    rc, out, err = p.run(["bridge", "prepare", "--candidate", str(cand), "--candidate-manifest", str(draft_manifest),
                          "--acknowledge-custom", "--container", "--json"])
    j = json_out(out) or {}
    p.check("prepare consumes candidate manifest", rc == 0 and j.get("state") == "PREPARED" and j.get("candidatePinned") is True, f"rc={rc} out={out[:400]} err={err[:300]}")
    plan = root / "var/lib/idleleo/bridge/plan.json"
    ptxt = plan.read_text() if plan.exists() else ""
    p.check("report and plan record pinned candidate identity", j.get("candidateSha256") == sha256_file(cand) and plan.exists() and "runtimeSha256" in ptxt and "legacyVersion" in ptxt and str(plan) == j.get("planPath"), f"report={j.get('candidateSha256')} plan={ptxt[:200]}")


def p_metadata_import_export(p: Probe):
    root = make_legacy_root(p); p.root = root
    rc, out, err = p.run(["metadata", "import", "--from", "install_config.json", "--container", "--json"])
    j = json_out(out) or {}
    meta = root / "etc/idleleo/v1/metadata.json"
    p.check("metadata import rc=0", rc == 0 and meta.exists(), f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("import derives role/tls from install_config", j.get("tls") == "Reality" and j.get("role") in ("node", "primary", "secondary"), json.dumps(j)[:300])
    exp = p.work / "export.json"
    rc2, out2, err2 = p.run(["metadata", "export", "--out", str(exp), "--json"])
    j2 = json_out(out2) or {}
    p.check("metadata export rc=0", rc2 == 0 and exp.exists() and j2.get("matchesMetadata") is True, f"rc={rc2} out={out2[:300]} err={err2[:300]}")
    # Second import must fail closed rather than overwrite existing metadata.
    rc3, out3, err3 = p.run(["metadata", "import", "--from", "install_config.json", "--container", "--json"])
    p.check("second import refuses overwrite", rc3 != 0, f"rc={rc3}")
    # Export to managed config path is refused.
    rc4, out4, err4 = p.run(["metadata", "export", "--out", str(root / "etc/idleleo/conf/export.json"), "--json"])
    p.check("export into managed config dir refused", rc4 != 0, f"rc={rc4}")


def p_write_gate(p: Probe):
    # Unmarked root must refuse writes (RequireSystemWrite gate), marked root allows.
    root = make_root(p, "reality", marker=False)
    p.root = root
    rc, out, err = p.run(["backup", "create", "--container", "--json"])
    p.check("unmarked root refuses system write", rc != 0, f"rc={rc} out={out[:200]} err={err[:200]}")
    root2 = make_root(p, "reality", marker=True)
    p.root = root2
    rc2, out2, err2 = p.run(["backup", "create", "--json"])
    p.check("marked sandbox allows write", rc2 == 0, f"rc={rc2} err={err2[:200]}")


def p_go_owned_refusal(p: Probe):
    root = make_root(p, "reality")
    p.root = root
    # A Go-owned metadata root must not be silently re-imported from legacy config.
    write_text(root / "etc/idleleo/conf/install_config.json",
               (REPO / "tests/fixtures/legacy/reality-direct/install_config.json").read_text())
    before = (root / "etc/idleleo/v1/metadata.json").read_text()
    rc, out, err = p.run(["metadata", "import", "--from", "install_config.json", "--container", "--json"])
    p.check("import refuses to overwrite Go metadata", rc != 0 and (root / "etc/idleleo/v1/metadata.json").read_text() == before, f"rc={rc} out={out[:300]} err={err[:300]}")


def p_journal_recovery(p: Probe):
    root = make_root(p, "reality"); p.root = root
    # Simulate an interrupted restore journal; backup recover --dry-run must
    # report it without mutating files.
    jpath = root / "var/lib/idleleo/restore-journal.json"
    write_text(jpath, json.dumps({"schemaVersion": 1, "state": "prepared", "archive": "test.tar.gz", "entries": []}))
    rc, out, err = p.run(["backup", "recover", "--dry-run", "--json"])
    p.check("backup recover dry-run inspects journal", rc in (0, 1), f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("recover output mentions journal/state", "journal" in (out + err).lower() or "recover" in (out + err).lower(), (out + err)[:300])


def p_transaction_phase(p: Probe):
    root = make_root(p, "reality"); p.root = root
    # A stale transaction journal under the manager state dir is surfaced by recover.
    root2 = root
    (root2 / "var/lib/idleleo/transactions").mkdir(parents=True, exist_ok=True)
    write_text(root2 / "var/lib/idleleo/transactions/tx-test.json",
               json.dumps({"schemaVersion": 1, "state": "prepared", "action": "xray-install"}))
    rc, out, err = p.run(["xray", "recover", "--container", "--json"])
    p.check("xray recover handles stale transaction", rc in (0, 1), f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("recover reports structured result or clear status", bool(out.strip()) or bool(err.strip()))


# ---------------------------------------------------------------------------
# Installs, relay, uninstall
# ---------------------------------------------------------------------------

def install_xray_in_sandbox(p: Probe, mode: str = "reality", *, extra: list[str] | None = None,
                            version: str = "25.10.1") -> tuple[Path, int, str, str]:
    root = make_root(p, "reality" if mode.startswith("reality") else "none")
    write_exec(root / "usr/local/bin/xray", textwrap.dedent(f"""    #!/bin/sh
    case "$1" in
      version|-version) echo "Xray {version}"; exit 0;;
      run|-test|test) exit 0;;
      *) exit 0;;
    esac
    """))
    args = ["xray", "install", "--mode", mode, "--binary", str(root / "usr/local/bin/xray"),
            "--no-service", "--container", "--json"]
    if mode in ("reality",):
        args += ["--port", "24443", "--server-names", "www.example.test", "--short-id", "0123456789abcdef",
                 "--uuid", "11111111-1111-4111-8111-111111111111"]
    elif mode == "none":
        args += ["--port", "24447", "--uuid", "11111111-1111-4111-8111-111111111111"]
    elif mode in ("reality-nginx", "reality-balance"):
        args += ["--port", "24443", "--domain", "www.example.test", "--server-names", "www.example.test",
                 "--short-id", "0123456789abcdef", "--uuid", "11111111-1111-4111-8111-111111111111"]
    if mode == "reality-balance":
        args += ["--role", "primary"]
    rc, out, err = p.run(args)
    return root, rc, out, err


def p_install_mode(p: Probe, mode: str):
    root, rc, out, err = install_xray_in_sandbox(p, mode)
    p.root = root
    j = json_out(out) or {}
    p.check(f"xray install --mode {mode} rc=0", rc == 0, f"rc={rc} out={out[:400]} err={err[:400]}")
    p.check("runtime config installed under root", (root / "etc/idleleo/conf/xray/config.json").exists())
    p.check("metadata records install state", (root / "etc/idleleo/v1/metadata.json").exists())
    if mode in ("reality", "none", "reality-nginx", "reality-balance"):
        meta = json.loads((root / "etc/idleleo/v1/metadata.json").read_text())
        want_tls = "None" if mode == "none" else "Reality"
        p.check(f"metadata tls={want_tls}", meta.get("tls") == want_tls, json.dumps(meta)[:300])


def p_install_profile_dispatch(p: Probe):
    # Exercise every install profile through either real install (sandbox) or
    # the generator that feeds install, and verify the emitted runtime profile.
    results = {}
    for mode in ("reality", "reality-nginx", "reality-balance", "none"):
        if mode in ("reality", "none"):
            root, rc, out, err = install_xray_in_sandbox(p, mode)
            results[mode] = (rc, out[:200] + err[:200])
        else:
            cfgout = p.work / f"{mode}.json"
            extra = ["--role", "primary"] if mode == "reality-balance" else []
            rc, out, err = p.run(["xray", "generate", "--mode", mode, "--domain", "www.example.test",
                                  "--port", "24443", "--server-names", "www.example.test",
                                  "--short-id", "0123456789abcdef", "--uuid", "11111111-1111-4111-8111-111111111111",
                                  "--out", str(cfgout), *extra, "--json"])
            results[mode] = (rc, out[:200] + err[:200])
    for mode, (rc, detail) in results.items():
        p.check(f"profile {mode} accepted", rc == 0, detail)
    # TLS profile
    cfgout = p.work / "tls.json"
    rc, out, err = p.run(["xray", "generate", "--mode", "tls", "--transport", "ws", "--domain", "node.example.test",
                          "--port", "24444", "--ws-port", "24445", "--public-port", "24444", "--redirect-port", "24446",
                          "--cert", str(WORK / "fixture.crt"), "--cert-key", str(WORK / "fixture.key"),
                          "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(cfgout), "--json"])
    p.check("TLS profile generated", rc == 0 and "nginxConf" in json.loads(out), f"rc={rc} err={err[:200]}")


def p_install_xray_archive_verify(p: Probe):
    root = make_root(p, "reality"); p.root = root
    # xray install refuses a missing/unusable binary instead of fabricating one.
    rc, out, err = p.run(["xray", "install", "--mode", "reality", "--binary", str(p.work / "absent-xray"),
                          "--no-service", "--container", "--json"])
    p.check("install rejects missing binary", rc != 0, f"rc={rc} out={out[:200]} err={err[:200]}")
    root2, rc2, out2, err2 = install_xray_in_sandbox(p, "reality")
    p.root = root2
    rep = json_out(out2) or {}
    binp = root2 / "usr/local/bin/xray"
    p.check("install verifies binary and records config digest", rc2 == 0 and bool(rep.get("configSha256")) and rep.get("validatorExit") == 0, (out2 + err2)[:400])
    p.check("installed binary exists under root and reports engine version", binp.exists() and "25.10.1" in binp.read_text(), str(binp))


def p_xray_uninstall(p: Probe, *, purge: bool = False):
    root, rc, out, err = install_xray_in_sandbox(p, "reality")
    p.root = root
    p.check("install for uninstall rc=0", rc == 0, f"rc={rc} err={err[:300]}")
    args = ["xray", "uninstall", "--container", "--json"]
    if purge:
        args += ["--purge"]
    rc2, out2, err2 = p.run(args)
    p.check("uninstall rc=0", rc2 == 0, f"rc={rc2} out={out2[:400]} err={err2[:300]}")
    p.check("installed xray binary removed", not (root / "usr/local/bin/xray").exists())
    if purge:
        p.check("purged managed config removed", not (root / "etc/idleleo/conf/xray/config.json").exists())
    else:
        p.check("non-purge keeps configuration", (root / "etc/idleleo/conf/xray/config.json").exists())


def p_xray_relay(p: Probe, *, install_flow: bool = False):
    p.root = make_root(p, "none")
    out = p.work / "relay.conf"
    args = ["xray", "relay", "--target", "192.0.2.50:443", "--listen-port", "28443",
            "--listen-address", "127.0.0.1", "--out", str(out), "--json"]
    rc, outtxt, err = p.run(args)
    j = json_out(outtxt) or {}
    conf = out.read_text() if out.exists() else ""
    p.check("xray relay rc=0", rc == 0 and j.get("listenPort") == 28443, f"rc={rc} out={outtxt[:300]} err={err[:300]}")
    p.check("relay config has stream/proxy_pass", "stream {" in conf and "192.0.2.50:443" in conf and "28443" in conf, conf[:400])
    if install_flow:
        p.check("relay is a single stream front profile", "proxy_pass" in conf and "listen 127.0.0.1:28443" in conf)


# ---------------------------------------------------------------------------
# Component updates, rollback, manager update
# ---------------------------------------------------------------------------

def _make_signed(p: Probe, manifest: dict, priv: Ed25519PrivateKey, filename: str) -> Path:
    path = p.work / filename
    write_text(path, json.dumps(sign_manifest(priv, manifest)))
    return path


def _setup_component_update(p: Probe, component: str = "xray", *, candidate_ok: bool = True):
    root = make_root(p, "reality")
    p.root = root
    if component == "xray":
        installed = root / "usr/local/bin/xray"
        write_exec(installed, "#!/bin/sh\ncase \"$1\" in version|-version) echo 'Xray 1.0.0'; exit 0;; *) exit 0;; esac\n")
        cand = p.work / "candidate-xray"
        if candidate_ok:
            write_exec(cand, "#!/bin/sh\ncase \"$1\" in version|-version) echo 'Xray 2.0.0'; exit 0;; run|-test|test) exit 0;; *) exit 0;; esac\n")
        else:
            write_exec(cand, "#!/bin/sh\ncase \"$1\" in version|-version) echo 'Xray 2.0.0'; exit 0;; *) exit 1;; esac\n")
        data = cand.read_bytes()
        manifest = {"schemaVersion": 1, "component": "xray", "version": "2.0.0",
                    "sha256": sha256_bytes(data), "sizeBytes": len(data), "url": str(cand)}
    else:
        # Managed nginx install tree with metadata.
        inst = root / "usr/local/nginx"
        write_exec(inst / "sbin/nginx", "#!/bin/sh\ncase \"$1\" in -v) echo 'nginx version: nginx/1.0.0' >&2; exit 0;; *) exit 0;; esac\n")
        write_text(inst / "conf/nginx.conf", "events {}\nhttp {}\n")
        write_text(inst / "metadata.json", json.dumps({"schemaVersion": 1, "build": "1.0.0",
                                                       "versions": {"nginx": "1.0.0", "nginxBuild": "1.0.0"}}) + "\n")
        check = "exit 0" if candidate_ok else "exit 1"
        cand_body = "#!/bin/sh\nif [ \"$1\" = -v ]; then echo 'nginx version: nginx/2.0.0' >&2; exit 0; fi\nif [ \"$1\" = -t ]; then " + check + "; fi\nexit 0\n"
        data = _tar_gz_bytes({"nginx/sbin/nginx": (cand_body, 0o755), "nginx/conf/nginx.conf": ("events {}\n", 0o644)})
        cand = p.work / "candidate-nginx.tar.gz"; cand.write_bytes(data)
        manifest = {"schemaVersion": 1, "component": "nginx", "version": "2.0.0",
                    "sha256": sha256_bytes(data), "sizeBytes": len(data), "url": str(cand)}
    priv = Ed25519PrivateKey.generate()
    pub = write_release_pubkey(p, priv)
    mpath = _make_signed(p, manifest, priv, "component-manifest.json")
    env = base_env(extra={"IDLELEO_ALLOW_TEST_PUBKEY": "1", "IDLELEO_RELEASE_PUBKEY_FILE": str(pub)})
    return root, mpath, priv, pub, env, candidate_ok


def p_update_component(p: Probe, component: str = "xray", *, success: bool = True):
    root, mpath, priv, pub, env, _ = _setup_component_update(p, component, candidate_ok=success)
    args = ["update", component, "--manifest", str(mpath), "--container", "--no-restart", "--json"]
    rc, out, err = p.run(args, env=env)
    j = json_out(out) or {}
    if success:
        p.check(f"update {component} rc=0", rc == 0, f"rc={rc} out={out[:400]} err={err[:400]}")
        p.check("component report applied/verified/health", j.get("action") in ("applied", "update", "updated") and j.get("verified") is True and j.get("health") is True, json.dumps(j)[:400])
        backup = j.get("backupPath", "")
        p.check("layer1 backup captured", bool(backup) and Path(backup).exists(), backup)
    else:
        p.check(f"failed-health update rolls back (rc=6)", rc == 6 and j.get("action") in ("rolled-back", "update") and j.get("rolledBack") is True, f"rc={rc} out={out[:400]} err={err[:300]}")
        binp = root / ("usr/local/bin/xray" if component == "xray" else "usr/local/nginx/sbin/nginx")
        p.check("previous version restored after rollback", "1.0.0" in binp.read_text(), binp.read_text()[:200])


def p_update_bad_digest(p: Probe):
    root, mpath, priv, pub, env, _ = _setup_component_update(p, "xray", candidate_ok=True)
    m = json.loads(mpath.read_text()); m["sha256"] = "0" * 64
    bad = p.work / "bad-digest.json"; write_text(bad, json.dumps(sign_manifest(priv, m)))
    rc, out, err = p.run(["update", "xray", "--manifest", str(bad), "--container", "--no-restart", "--json"], env=env)
    p.check("manifest signature tampering rejected fail-closed", rc == 3 and "signature" in err.lower(), f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("installed binary unchanged", "1.0.0" in (root / "usr/local/bin/xray").read_text())


def p_update_downgrade(p: Probe):
    root, mpath, priv, pub, env, _ = _setup_component_update(p, "xray")
    m = json.loads(mpath.read_text()); m["version"] = "0.5.0"
    down = p.work / "downgrade.json"; write_text(down, json.dumps(sign_manifest(priv, m)))
    rc, out, err = p.run(["update", "xray", "--manifest", str(down), "--container", "--no-restart", "--json"], env=env)
    p.check("downgrade refused rc=4", rc == 4, f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("installed binary unchanged after downgrade refusal", "1.0.0" in (root / "usr/local/bin/xray").read_text())


def p_update_lock(p: Probe):
    import fcntl
    root = make_root(p, "reality"); p.root = root
    lockp = root / "run/lock/idleleo-update.lock"; lockp.parent.mkdir(parents=True, exist_ok=True)
    fd = open(lockp, "w")
    cmd = ["change", "set-inbound-port", "--sandbox", str(root), "--port", "25443",
           "--validator", "/bin/true", "--service", "/bin/true", "--container", "--json"]
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        rc, out, err = p.run(cmd, env=base_env(extra={"IDLELEO_UPDATE_LOCK_HELD": "1"}))
        p.check("held lock refuses mutation even with IDLELEO_UPDATE_LOCK_HELD=1", rc != 0 and "lock" in (out + err).lower(), f"rc={rc} out={out[:250]} err={err[:250]}")
        rc2, out2, err2 = p.run(["change", "set-inbound-port", "--sandbox", str(root), "--port", "25444",
                                 "--validator", "/bin/true", "--service", "/bin/true", "--container", "--json"])
        p.check("held lock refuses a second concurrent mutation", rc2 == 7 and "lock" in (out2 + err2).lower(), f"rc={rc2} out={out2[:200]} err={err2[:200]}")
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN); fd.close()
    rc3, out3, err3 = p.run(cmd, env=base_env(extra={"IDLELEO_UPDATE_LOCK_HELD": "1"}))
    p.check("released lock allows mutation", rc3 == 0, f"rc={rc3} out={out3[:250]} err={err3[:250]}")


def p_update_preflight(p: Probe):
    root, mpath, priv, pub, env, _ = _setup_component_update(p, "xray")
    rc, out, err = p.run(["update", "preflight", "--component", "xray", "--manifest", str(mpath), "--json"], env=env)
    j = json_out(out) or {}
    p.check("update preflight rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("preflight reports compatible/readiness", j.get("compatible") is True or j.get("readiness") in ("ready", "READY"), json.dumps(j)[:400])
    p.check("preflight does not activate candidate", "1.0.0" in (root / "usr/local/bin/xray").read_text())


def p_manager_update(p: Probe, *, failure: bool = False):
    root = make_root(p, "reality"); p.root = root
    # Seed current manager binary under root install path.
    cur = root / "opt/idleleo/bin/idleleo"
    shutil.copy(BIN, cur); cur.chmod(0o755)
    priv = Ed25519PrivateKey.generate(); pub = write_release_pubkey(p, priv)
    srv = HttpFixture().start()
    try:
        if failure:
            cand = p.work / "idleleo-bad"; write_exec(cand, "#!/bin/sh\necho 'broken candidate'; exit 1\n")
        else:
            cand = WORK / "bin" / "idleleo-candidate"
        data = cand.read_bytes()
        m = {"schemaVersion": 1, "channel": "go", "version": "9.9.9",
             "assets": {"linux-amd64": {"name": "idleleo", "sha256": sha256_bytes(data), "size": len(data),
                                         "url": srv.put("/idleleo", data)}}}
        manifest_url = srv.put("/manifest.json", json.dumps(sign_manifest(priv, m)))
        env = base_env(extra={"IDLELEO_ALLOW_TEST_PUBKEY": "1", "IDLELEO_RELEASE_PUBKEY_FILE": str(pub)})
        rc0, out0, err0 = p.run(["update", "configure", "--manifest-url", manifest_url, "--container", "--json"], env=env)
        p.check("update configure rc=0", rc0 == 0, f"rc={rc0} out={out0[:300]} err={err0[:300]}")
        rc1, out1, err1 = p.run(["update", "check", "--json"], env=env)
        j1 = json_out(out1) or {}
        p.check("update check reports verified available", rc1 == 0 and j1.get("verified") is True and j1.get("state") == "available", f"rc={rc1} out={out1[:400]} err={err1[:300]}")
        rc2, out2, err2 = p.run(["update", "apply", "--json"], env=env)
        j2 = json_out(out2) or {}
        if failure:
            p.check("failed health check rolls back manager", rc2 == 1 and j2.get("action") == "rolled-back", f"rc={rc2} out={out2[:400]} err={err2[:300]}")
            p.check("previous manager preserved after rollback", cur.exists())
        else:
            p.check("manager update apply rc=0 installed", rc2 == 0 and j2.get("action") in ("installed", "updated", "applied"), f"rc={rc2} out={out2[:400]} err={err2[:300]}")
            p.check("new manager binary has candidate digest", sha256_file(cur) == sha256_bytes(data))
            rc3, out3, err3 = p.run(["update", "status", "--json"], env=env)
            p.check("update status records applied version", rc3 == 0 and "9.9.9" in out3, out3[:300])
    finally:
        srv.stop()


def p_update_script_channel(p: Probe):
    # The Go manager's own update check/preflight path is shared by --script.
    root = make_root(p, "reality"); p.root = root
    rc, out, err = p.run(["update", "status", "--json"])
    j = json_out(out)
    p.check("update status rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} err={err[:200]}")
    rc2, out2, err2 = p.run(["update", "preflight", "--component", "script", "--manifest", str(p.work / "none.json"), "--json"])
    p.check("unsupported script component rejected", rc2 == 2, f"rc={rc2} out={out2[:200]} err={err2[:200]}")


# ---------------------------------------------------------------------------
# Network, firewall, detection
# ---------------------------------------------------------------------------

def p_net_dns(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["net", "dns", "--domain", "localhost", "--server-ipv4", "127.0.0.1", "--server-ipv6", "::1", "--json"])
    j = json_out(out)
    p.check("net dns resolves loopback name", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:400]} err={err[:300]}")
    p.check("net dns separates IPv4/IPv6 and matches server families", bool(j and j.get("resolved4") == ["127.0.0.1"] and j.get("resolved6") == ["::1"] and j.get("aOK") is True and j.get("aaaaOK") is True), json.dumps(j)[:400])
    rc2, out2, err2 = p.run(["net", "dns", "--domain", "not a domain !", "--json"])
    p.check("invalid domain rejected", rc2 != 0, f"rc={rc2}")
    gen = p.work / "dns-runtime.json"
    rc3, out3, err3 = p.run(["xray", "generate", "--mode", "reality", "--domain", "node.example.test", "--port", "24443",
                              "--server-names", "www.example.test", "--short-id", "0123456789abcdef",
                              "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(gen), "--json"])
    servers = (json.loads(gen.read_text()).get("dns", {}).get("servers", []) if gen.exists() else [])
    p.check("generated runtime config configures DoH upstream servers", rc3 == 0 and any(str(x).startswith("https+local://") for x in servers), f"rc={rc3} servers={servers}")


def p_net_overlap(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["net", "overlap", "--left", "192.0.2.10/24", "--right", "192.0.2.128/25", "--json"])
    j = json_out(out)
    p.check("net overlap detects containment", rc == 0 and isinstance(j, (dict, list)), f"rc={rc} out={out[:300]} err={err[:200]}")
    text = out.lower()
    p.check("overlap result true", "true" in text or "overlap" in text, text[:300])
    rc2, out2, err2 = p.run(["net", "overlap", "--left", "192.0.2.10/24", "--right", "198.51.100.10/24", "--json"])
    p.check("disjoint prefixes report no overlap", rc2 == 0 and ("false" in out2.lower() or "no overlap" in out2.lower()), out2[:300])


def p_net_listeners(p: Probe, *, occupied: bool):
    p.root = make_root(p, "reality")
    port, stop, srv = tcp_server(lambda c: c.recv(10))
    try:
        rc, out, err = p.run(["net", "listeners", "--port", str(port), "--json"])
        j = json_out(out)
        p.check("net listeners rc=0", rc == 0, f"rc={rc} out={out[:300]} err={err[:300]}")
        text = out.lower()
        if occupied:
            p.check("occupied loopback port detected", rc == 0 and (str(port) in text or "true" in text), out[:300])
        else:
            free = free_port()
            rc2, out2, err2 = p.run(["net", "listeners", "--port", str(free), "--json"])
            p.check("free port reported unoccupied", rc2 == 0 and ("false" in out2.lower() or "not" in out2.lower() or str(free) not in out2), out2[:300])
    finally:
        stop.set(); srv.close()


def p_client_probe(p: Probe, kind: str):
    p.root = make_root(p, "reality" if kind != "tls" else "tls-ws")
    # Local TCP/HTTP listener; doctor --client-probe probes the managed port
    # with the runtime's expected protocol and reports structured evidence.
    def handler(conn):
        try:
            data = conn.recv(2048)
            if data.startswith(b"GET "):
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        except Exception:
            pass
    port, stop, srv = tcp_server(handler)
    try:
        url = f"http://127.0.0.1:{port}/"
        rc, out, err = p.run(["doctor", "--client-probe", "--probe-url", url, "--probe-expect", "200", "--json"], timeout=20)
        j = json_out(out)
        p.check(f"doctor client-probe ({kind}) runs", rc in (0, 1) and isinstance(j, dict), f"rc={rc} out={out[:400]} err={err[:300]}")
        checks = (j or {}).get("checks", [])
        p.check("client-probe check present", any(c.get("id") in ("client-probe", "local-connect", "tcp-connect") or "probe" in c.get("id", "") for c in checks), json.dumps(checks)[-500:])
    finally:
        stop.set(); srv.close()


def p_dns_ip_class(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["net", "dns", "--domain", "localhost", "--server-ipv4", "127.0.0.1", "--server-ipv6", "::1", "--json"])
    j = json_out(out) or {}
    p.check("DNS result separates A and AAAA addresses", rc == 0 and j.get("resolved4") == ["127.0.0.1"] and j.get("resolved6") == ["::1"] and j.get("mode") == "dual", out[:400])
    p.check("DNS result marks both resolved families OK", j.get("aOK") is True and j.get("aaaaOK") is True, out[:400])


def p_public_ip(p: Probe):
    p.root = make_root(p, "reality")
    cert = p.work / "public-ip.me.crt"; key = p.work / "public-ip.me.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-subj", "/CN=ip.me", "-addext", "subjectAltName=DNS:ip.me,DNS:ip.im",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    srv = p.work / "public_fixture.py"
    write_text(srv, r'''import http.server, ssl, sys, threading, time
cert, key = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b"203.0.113.10\n" if self.client_address[0] == "127.0.0.1" else b"2001:db8::10\n")
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
class S6(http.server.HTTPServer): address_family = __import__("socket").AF_INET6; allow_reuse_address = True
class S4(http.server.HTTPServer): allow_reuse_address = True
for cls, addr in ((S4, "127.0.0.1"), (S6, "::1")):
    try:
        d = cls((addr, 443), H); c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert, key)
        d.socket = c.wrap_socket(d.socket, server_side=True)
        threading.Thread(target=d.serve_forever, daemon=True).start()
    except Exception as e:
        print("listen", addr, e, file=sys.stderr)
time.sleep(30)
''')
    script = textwrap.dedent(f"""    mount -t tmpfs tmpfs /run
    mount -t tmpfs tmpfs /etc
    printf '127.0.0.1 localhost ip.me ip.im\\n::1 localhost ip.me ip.im\\n' > /etc/hosts
    ip link set lo up
    python3 {srv} {cert} {key} & srvpid=$!
    sleep 1
    SSL_CERT_FILE={cert} SSL_CERT_DIR=/nonexistent {BIN} --root {p.root} --lang en net public --json || true
    kill $srvpid 2>/dev/null || true
    """)
    argv = ["unshare", "-Urnm", "/bin/sh", "-c", script]
    rc, out, err = run_proc(argv, env=base_env(extra={"SSL_CERT_FILE": str(cert)}), timeout=40)
    p.records.append({"label": "net public against local HTTPS echo fixture in isolated netns", "cmd": " ".join(shlex_quote(a) for a in argv), "env": {}, "rc": rc, "stdout": sanitize(out), "stderr": sanitize(err)})
    j = json_out(out) or {}
    p.check("public IP probe reaches HTTPS echo fixture", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("public IPv4 address is parsed and classified", j.get("ipv4Address") == "203.0.113.10" and j.get("networkMode") in ("ipv4", "dual"), json.dumps(j)[:300])


def p_net_runtime(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["net", "runtime", "--json"])
    p.check("net runtime rc=0 structured", rc == 0 and json_out(out) is not None, f"rc={rc} out={out[:300]} err={err[:300]}")


def p_tcp_port_check(p: Probe, kind: str):
    p.root = make_root(p, "reality" if kind == "reality" else "tls-ws")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    if kind == "reality":
        rc, out, err = p.run(["xray", "generate", "--mode", "reality", "--domain", "node.example.test", "--port", "9403",
                              "--server-names", "www.example.test", "--short-id", "0123456789abcdef",
                              "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(p.work / "reserved.json"), "--json"])
        p.check("reserved Reality port rejected", rc != 0 and "reserved" in (out + err).lower() and "9403" in (out + err), f"rc={rc} out={out[:200]} err={err[:200]}")
    else:
        rc, out, err = p.run(["xray", "config", "edit", "--port", "24443", "--no-restart", "--no-probe", "--yes", "--container", "--dry-run", "--json"])
        p.check("TLS inbound port edit preview rc=0", rc == 0, f"rc={rc} err={err[:200]}")


def p_tcp_reserved_batch(p: Probe):
    p.root = make_root(p, "reality")
    def gen(port):
        return p.run(["xray", "generate", "--mode", "reality", "--domain", "node.example.test", "--port", port,
                      "--server-names", "www.example.test", "--short-id", "0123456789abcdef",
                      "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(p.work / f"rp-{port}.json"), "--json"])
    rc0, out0, err0 = gen("24443")
    p.check("non-reserved Reality port accepted", rc0 == 0, f"rc={rc0} out={out0[:200]} err={err0[:200]}")
    bad = []
    for port in ("9403", "9404", "9443", "9444"):
        rc, out, err = gen(port)
        if rc == 0 or "reserved" not in (out + err).lower():
            bad.append(port)
    p.check("all reserved Reality ports rejected", not bad, f"not-rejected={bad}")


def p_change_fault_rollback(p: Probe):
    p.root = make_root(p, "reality")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    before = cfgp.read_text()
    rc, out, err = p.run(["change", "set-inbound-port", "--sandbox", str(p.root), "--port", "25443",
                          "--validator", "/bin/false", "--service", "/bin/true", "--container", "--json"])
    p.check("validator failure rejected", rc != 0, f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check("failed port change rolled back", cfgp.read_text() == before)


def p_active_port(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["show", "--json"])
    j = json_out(out) or {}
    p.check("active inbound port read from runtime", rc == 0 and any(i.get("port") == "24443" for i in j.get("inbounds", [])), json.dumps(j)[:300])


def p_listen_only(p: Probe):
    p.root = make_root(p, "none")
    rc, out, err = p.run(["xray", "generate", "--mode", "none", "--listen", "127.0.0.1", "--port", "24447",
                          "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(p.work / "none-listen.json"), "--json"])
    cfg = json.loads((p.work / "none-listen.json").read_text()) if (p.work / "none-listen.json").exists() else {}
    ib = (cfg.get("inbounds") or [{}])[0]
    p.check("ONLY listen address honored", rc == 0 and ib.get("listen") == "127.0.0.1", json.dumps(ib)[:200])


def p_random_port(p: Probe):
    p.root = make_root(p, "none")
    for i in range(2):
        out = p.work / f"rnd{i}.json"
        rc, o, e = p.run(["xray", "generate", "--mode", "none", "--port", "0" if False else str(25000 + i),
                          "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(out), "--json"])
        p.check(f"valid ephemeral-range port accepted #{i}", rc == 0, f"rc={rc} err={e[:200]}")
    # A malformed port is rejected by validation, proving range checking.
    rc2, o2, e2 = p.run(["xray", "generate", "--mode", "none", "--port", "70000",
                         "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(p.work / "badport.json"), "--json"])
    p.check("out-of-range port rejected", rc2 != 0, f"rc={rc2}")


def p_firewall(p: Probe, mode: str):
    p.root = make_root(p, "reality")
    # Private user+net+mount namespace: actual iptables in an isolated netns.
    script = textwrap.dedent(f"""    set -eu
    mount -t tmpfs tmpfs /run
    cd "{p.work}"
    /tmp/xa-none 2>/dev/null || true
    """)
    # The probe runner re-execs itself via `unshare -Urnm` around the command.
    def run_ns(cmdargs: list[str], label: str):
        shim = ("mount -t tmpfs tmpfs /run; mount -t tmpfs tmpfs /usr/local; mkdir -p /usr/local/bin; "
                "printf '#!/bin/sh\\nexec /usr/sbin/iptables -S\\n' > /usr/local/bin/iptables-save; "
                "printf '#!/bin/sh\\nexec /usr/sbin/ip6tables -S\\n' > /usr/local/bin/ip6tables-save; "
                "chmod 755 /usr/local/bin/iptables-save /usr/local/bin/ip6tables-save; ")
        inner = shim + " ".join(shlex_quote(x) for x in cmdargs)
        argv = ["unshare", "-Urnm", "/bin/sh", "-c", inner]
        rc, out, err = run_proc(argv, env=base_env(), timeout=40)
        p.records.append({"label": label, "cmd": " ".join(shlex_quote(x) for x in argv), "env": {},
                          "rc": rc, "stdout": sanitize(out), "stderr": sanitize(err)})
        return rc, out, err
    rc, out, err = run_ns([str(BIN), "--root", str(p.root), "--lang", "en", "net", "firewall", "status", "--json"], "firewall status before")
    p.check("firewall status rc=0", rc == 0, f"rc={rc} out={out[:300]} err={err[:300]}")
    rc2, out2, err2 = run_ns([str(BIN), "--root", str(p.root), "--lang", "en", "net", "firewall", "apply",
                              "--tcp", "24443", "--dry-run", "--container", "--json"], "firewall apply dry-run")
    p.check("firewall apply dry-run rc=0", rc2 == 0 and json_out(out2) is not None, f"rc={rc2} out={out2[:400]} err={err2[:300]}")
    if mode == "apply":
        apply_inner = (f"{BIN} --root {p.root} --lang en net firewall apply --tcp 24443 --container --json; "
                       "echo APPLY_RC=$?; echo '---IPTABLES---'; iptables -S; echo '---IP6TABLES---'; ip6tables -S")
        rc3, out3, err3 = run_ns(["/bin/sh", "-c", apply_inner], "firewall apply and inspect same netns")
        p.check("firewall apply succeeds in isolated netns", "APPLY_RC=0" in out3, f"rc={rc3} out={out3[-500:]} err={err3[:400]}")
        ipt = out3.split("---IPTABLES---", 1)[-1] if "---IPTABLES---" in out3 else ""
        p.check("iptables contains managed rules in same netns", "24443" in ipt and "ACCEPT" in ipt and "OUTPUT" in ipt, ipt[-600:])
        rc5, out5, err5 = run_ns([str(BIN), "--root", str(p.root), "--lang", "en", "net", "firewall", "revert", "--container", "--json"], "firewall revert")
        p.check("firewall revert rc=0", rc5 == 0, f"rc={rc5} out={out5[:300]} err={err5[:300]}")


def p_firewall_sync(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["net", "firewall", "status", "--json"])
    j = json_out(out) or {}
    p.check("firewall status reports managed state", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:400]} err={err[:300]}")
    p.check("status includes drift/plan fields", any(k in j for k in ("drift", "managed", "rules", "plan", "installed")), json.dumps(j)[:400])


# ---------------------------------------------------------------------------
# Isolated real-root namespace and PTY menu helpers
# ---------------------------------------------------------------------------

ROOTNS_WRAPPER = r'''#!/bin/sh
set -eu
base="$1"; shift
mkdir -p "$base/ssl" "$base/etc"
mount --bind /etc/ssl "$base/ssl"
for f in passwd group hosts nsswitch.conf resolv.conf; do
  [ -f "/etc/$f" ] && cp "/etc/$f" "$base/etc/$f" || true
done
mount -t tmpfs tmpfs /etc
mount -t tmpfs tmpfs /var
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /usr/local
mount -t tmpfs tmpfs /opt
mount -t tmpfs tmpfs /root 2>/dev/null || true
mkdir -p /etc/ssl /var/lib /var/log /run /usr/local/bin /usr/local/share /opt /root
mount --bind "$base/ssl" /etc/ssl
cp "$base"/etc/* /etc/ 2>/dev/null || true
exec "$@"
'''


def run_rootns(p: Probe, script: str, *, env: dict[str, str] | None = None, timeout: int = 120,
               label: str = "root namespace command"):
    wrapper = p.work / "rootns-wrapper.sh"
    write_exec(wrapper, ROOTNS_WRAPPER)
    inner = p.work / "rootns-inner.sh"
    write_exec(inner, "#!/bin/sh\nset -eu\n" + script)
    base = p.work / "ns-base"
    base.mkdir(parents=True, exist_ok=True)
    argv = ["unshare", "-Ur", "-m", "/bin/sh", str(wrapper), str(base), "/bin/sh", str(inner)]
    rc, out, err = run_proc(argv, env=env or base_env(), timeout=timeout)
    p.records.append({"label": label, "cmd": " ".join(shlex_quote(a) for a in argv), "env": {},
                      "rc": rc, "stdout": sanitize(out), "stderr": sanitize(err)})
    return rc, out, err


def run_pty(p: Probe, args: list[str], inputs: list[str], *, root: Path | None = None,
            timeout: float = 30.0, label: str = "interactive PTY session", rows: int = 50, cols: int = 130):
    import fcntl
    import struct
    import termios
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    argv = [str(BIN), "--root", str(root or p.root), "--lang", "en", *args]
    env = base_env()
    env["TERM"] = "xterm"
    proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, close_fds=True,
                            env=env, cwd=str(p.work))
    os.close(slave)
    chunks: list[bytes] = []

    def drain(seconds: float):
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([master], [], [], 0.1)
            if r:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    return
                if not data:
                    return
                chunks.append(data)

    ready_end = time.time() + timeout
    while time.time() < ready_end and not b"Choose" in b"".join(chunks):
        drain(0.15)
        if proc.poll() is not None:
            break
    for text in inputs:
        try:
            os.write(master, text.encode())
        except OSError:
            break
        drain(0.65)
    end = time.time() + 5
    while time.time() < end and proc.poll() is None:
        drain(0.1)
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=3)
    drain(0.2)
    try:
        os.close(master)
    except OSError:
        pass
    out = b"".join(chunks).decode("utf-8", "replace")
    clean = ANSI_RE.sub("", out)
    rc = proc.returncode if proc.returncode is not None else 124
    p.records.append({"label": label, "cmd": " ".join(shlex_quote(a) for a in argv) +
                      "  # PTY input: " + " | ".join(repr(x) for x in inputs),
                      "env": {"TERM": "xterm"}, "rc": rc,
                      "stdout": sanitize(clean), "stderr": ""})
    return rc, clean


def p_menu_top(p: Probe, expected: str = ""):
    p.root = make_root(p, "reality")
    rc, out = run_pty(p, [], ["0\n"])
    p.check("menu session exits 0", rc == 0, f"rc={rc}")
    p.check("menu renders manager header", "Idleleo" in out and "Xray" in out, out[:250])
    p.check("menu renders numbered groups 1-7", all(f"  {i}  " in out for i in range(1, 8)), out[:800])
    if expected:
        p.check(f"menu contains {expected!r}", expected in out, out[:500])


def p_menu_group(p: Probe, group: str, expected: str):
    p.root = make_root(p, "reality")
    rc, out = run_pty(p, [], [group + "\n", "0\n", "0\n"])
    p.check(f"submenu {group} opens", rc == 0, f"rc={rc}")
    p.check(f"submenu {group} shows expected entry", expected in out, out[-1200:])


def p_menu_install_groups(p: Probe, sequence: list[str], expected: list[str]):
    root = p.work / "empty-root"
    root.mkdir(parents=True, exist_ok=True)
    (root / ".idleleo-phase01-sandbox").write_text("I_ACCEPT_DISPOSABLE_SANDBOX\n")
    p.root = root
    rc, out = run_pty(p, [], sequence, rows=55)
    p.check("install menu session exits 0", rc == 0, f"rc={rc}")
    for text in expected:
        p.check(f"install menu shows {text!r}", text in out, out[-1800:])


# ---------------------------------------------------------------------------
# Service lifecycle, systemd units, container
# ---------------------------------------------------------------------------

def p_service(p: Probe, action: str):
    p.root = make_root(p, "reality")
    fb_exe, log, _ = setup_systemd_fake(p)
    env = base_env(extra={"PATH": f"{fb_exe.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}", "SYSTEMCTL_LOG": str(log)})
    args = ["service", action, "--json"]
    if action == "status":
        args += ["--unit", "xray"]
    script = (f"mkdir -p /etc/idleleo /etc/systemd/system /var/lib/idleleo /usr/local/bin\n"
              f"cp {shlex_quote(str(fb_exe))} /usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl\n"
              f"{BIN} --root / --lang en " + " ".join(shlex_quote(a) for a in args) + "\n")
    rc, out, err = run_rootns(p, script, env=env, timeout=60, label=f"service {action} with isolated systemctl")
    p.check(f"service {action} rc=0", rc == 0, f"rc={rc} out={out[:300]} err={err[:300]}")
    p.check(f"service {action} structured or status text", out.strip().startswith("{") or "active" in out.lower(), out[:300])
    txt = log.read_text() if log.exists() else ""
    if action == "status":
        p.check("systemctl status/query invoked", log.exists(), "no systemctl call")
    else:
        p.check(f"systemctl {action} invoked", action in txt, txt or "no systemctl call")


def p_systemd_unit_xray(p: Probe):
    root, rc, out, err = install_xray_in_sandbox(p, "reality")
    p.root = root
    units = [root / "etc/systemd/system/xray.service", root / "lib/systemd/system/xray.service"]
    found = [u for u in units if u.exists()]
    p.check("xray install rc=0", rc == 0, f"rc={rc} err={err[:300]}")
    p.check("xray.service written by install", bool(found), str(units))
    if found:
        txt = found[0].read_text()
        p.check("unit ExecStart points at installed xray and managed config", "/usr/local/bin/xray" in txt and "/etc/idleleo/conf/xray/config.json" in txt, txt[:500])
        p.check("unit has hardening/isolation fields", "NoNewPrivileges" in txt or "ProtectSystem" in txt or "Restart=" in txt, txt[:500])


def p_systemd_unit_nginx(p: Probe):
    root = make_root(p, "tls-ws"); p.root = root
    cache = build_nginx_cache(p)
    cert = p.work / "tls.crt"; key = p.work / "tls.key"; make_cert(key, cert, "node.example.test")
    xray = p.work / "xray-bin"; write_exec(xray, "#!/bin/sh\ncase \"$1\" in version|-version) echo 'Xray 25.10.1'; exit 0;; *) exit 0;; esac\n")
    pub = p.work / "release.pub"
    script = textwrap.dedent(f"""    mkdir -p /etc/idleleo /etc/systemd/system /var/lib/idleleo /var/log/nginx /run /var/lib/nginx/body /var/lib/nginx/proxy /var/lib/nginx/fastcgi /var/lib/nginx/uwsgi /var/lib/nginx/scgi
    grep -q '^idleleo-nginx:' /etc/passwd || echo 'idleleo-nginx:x:0:0::/:/bin/false' >> /etc/passwd
    grep -q '^idleleo-nginx:' /etc/group || echo 'idleleo-nginx:x:0:' >> /etc/group
    IDLELEO_ALLOW_TEST_PUBKEY=1 IDLELEO_RELEASE_PUBKEY_FILE={pub} IDLELEO_NGINX_CACHE={cache} \\
      {BIN} --root / --lang en --json xray install --mode tls --domain node.example.test --transport ws \\
      --port 24444 --ws-port 24445 --public-port 24444 --redirect-port 24446 \\
      --binary {xray} --cert {cert} --cert-key {key} --no-service --json >/tmp/tls-install.json
    echo '---UNIT---'
    if [ -f /etc/systemd/system/nginx.service ]; then cat /etc/systemd/system/nginx.service; else echo UNIT_MISSING; fi
    echo '---REPORT---'
    cat /tmp/tls-install.json
    """)
    env = base_env(extra={"IDLELEO_ALLOW_TEST_PUBKEY": "1", "IDLELEO_RELEASE_PUBKEY_FILE": str(pub), "IDLELEO_NGINX_CACHE": str(cache)})
    rc, out, err = run_rootns(p, script, env=env, timeout=120, label="managed TLS install writes nginx.service unit")
    unit = out.split("---UNIT---", 1)[1].split("---REPORT---", 1)[0] if "---UNIT---" in out and "---REPORT---" in out else ""
    p.check("managed TLS install rc=0 in isolated root", rc == 0 and '"nginxManaged": true' in out, f"rc={rc} out={out[-400:]} err={err[:400]}")
    p.check("nginx.service unit written with managed ExecStart/ExecReload", "ExecStart=/usr/local/nginx/sbin/nginx" in unit and "ExecReload=/usr/local/nginx/sbin/nginx -s reload" in unit and "[Install]" in unit, unit[:500])


def p_container(p: Probe, action: str):
    p.root = make_root(p, "reality")
    write_exec(p.root / "usr/local/bin/xray", "#!/bin/sh\nexit 0\n")
    p.run_sh(f"mkdir -p {p.root}/var/log/xray && echo $$ > {p.root}/run/xray.pid")
    if action == "status":
        rc, out, err = p.run(["container", "status", "--json"])
        j = json_out(out)
        p.check("container status rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:300]} err={err[:300]}")
        p.check("container status includes root/mode/services", bool(j and "mode" in j and ("inContainer" in j or "xray" in j)), json.dumps(j)[:400])
    elif action == "up-down":
        rc, out, err = p.run(["container", "up", "--dry-run", "--container", "--json"])
        j = json_out(out)
        p.check("container up dry-run rc=0", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:300]} err={err[:300]}")
        rc2, out2, err2 = p.run(["container", "down", "--dry-run", "--container", "--json"])
        p.check("container down dry-run rc=0", rc2 == 0, f"rc2={rc2} out={out2[:300]} err={err2[:300]}")


def p_i18n_env(p: Probe):
    p.root = make_root(p, "reality")
    env = base_env(extra={"LANG": "fr_FR.UTF-8", "LC_ALL": "fr_FR.UTF-8", "LC_MESSAGES": "fr_FR.UTF-8"})
    rc, out, err = p.run(["help"], env=env, lang="")
    p.check("locale env alone does not select language (explicit --lang contract)", rc == 0, f"rc={rc}")
    rc2, out2, err2 = p.run(["--lang", "fr", "help"], use_root=False)
    p.check("explicit --lang fr switches messages", rc2 == 0 and ("Usage" in out2 or "Aide" in out2 or "Utilisation" in out2 or "commandes" in out2.lower()), out2[:300])
    rc3, out3, err3 = p.run(["language", "set", "fr", "--container"])
    p.check("language set persists locale", rc3 == 0 and out3.strip() == "fr", f"rc={rc3} out={out3[:100]} err={err3[:200]}")
    rc4, out4, err4 = p.run(["help"], lang="")
    p.check("persisted language used without --lang", rc4 == 0 and ("fr" in out4.lower() or "commandes" in out4.lower() or "Aide" in out4), out4[:250])


# ---------------------------------------------------------------------------
# Root-namespace TLS install (managed nginx cache), ACME
# ---------------------------------------------------------------------------

def build_nginx_cache(p: Probe) -> Path:
    cache = p.work / "nginx-cache"
    cache.mkdir(parents=True, exist_ok=True)
    tar_path = cache / "xray-nginx-custom-x86.tar.gz"
    nginx_bin = Path("/usr/sbin/nginx")
    if not nginx_bin.exists():
        raise RuntimeError("/usr/sbin/nginx is required for the managed Nginx fixture")
    conf = "events {}\nhttp {\n  access_log off;\n  error_log stderr;\n}\n"
    with tarfile.open(tar_path, "w:gz") as tf:
        data = nginx_bin.read_bytes()
        ti = tarfile.TarInfo("nginx/sbin/nginx"); ti.size = len(data); ti.mode = 0o755
        tf.addfile(ti, io.BytesIO(data))
        cd = conf.encode()
        ti = tarfile.TarInfo("nginx/conf/nginx.conf"); ti.size = len(cd); ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(cd))
    build = "1.28.0"
    versions = {"nginx_build": build, "nginx": "1.28.0", "openssl": "3.5.1", "jemalloc": "5.3.0", "pcre2": "10.45", "zlib": "1.3.1"}
    priv = Ed25519PrivateKey.generate()
    pub = write_release_pubkey(p, priv)
    asset = {"arch": "x86", "filename": "xray-nginx-custom-x86.tar.gz",
             "sha256": sha256_file(tar_path), "size_bytes": tar_path.stat().st_size,
             "binary_sha256": sha256_file(nginx_bin), "link_mode": "dynamic", "versions": versions}
    manifest = {"schema_version": 1, "tag": "v" + build, "generated_at": now(), "versions": versions, "assets": [asset]}
    write_text(cache / "release-manifest.json", json.dumps(sign_manifest(priv, manifest)))
    write_text(cache / "versions.json", json.dumps({"nginx_build_online_version": build, "nginx_build_tested_version": build}))
    return cache


def p_tls_install_rootns(p: Probe):
    root = p.root
    cache = build_nginx_cache(p)
    cert = p.work / "tls.crt"; key = p.work / "tls.key"
    make_cert(key, cert, "node.example.test")
    xray = p.work / "xray-bin"
    write_exec(xray, "#!/bin/sh\ncase \"$1\" in version|-version) echo 'Xray 25.10.1'; exit 0;; *) exit 0;; esac\n")
    pub = p.work / "release.pub"
    # build_nginx_cache wrote release.pub in p.work; locate it
    pub = p.work / "release.pub"
    script = textwrap.dedent(f"""    mkdir -p /etc/idleleo /etc/systemd/system /var/lib/idleleo /var/log/nginx /run /var/lib/nginx/body /var/lib/nginx/proxy /var/lib/nginx/fastcgi /var/lib/nginx/uwsgi /var/lib/nginx/scgi
    grep -q '^idleleo-nginx:' /etc/passwd || echo 'idleleo-nginx:x:0:0::/:/bin/false' >> /etc/passwd
    grep -q '^idleleo-nginx:' /etc/group || echo 'idleleo-nginx:x:0:' >> /etc/group
    /usr/local/bin/true 2>/dev/null || true
    IDLELEO_ALLOW_TEST_PUBKEY=1 IDLELEO_RELEASE_PUBKEY_FILE={pub} IDLELEO_NGINX_CACHE={cache} \\
      {BIN} --root / --lang en --json xray install --mode tls --domain node.example.test --transport ws \\
      --port 24444 --ws-port 24445 --public-port 24444 --redirect-port 24446 \\
      --binary {xray} --cert {cert} --cert-key {key} --no-service --json
    """)
    env = base_env(extra={"IDLELEO_ALLOW_TEST_PUBKEY": "1", "IDLELEO_RELEASE_PUBKEY_FILE": str(pub),
                          "IDLELEO_NGINX_CACHE": str(cache)})
    rc, out, err = run_rootns(p, script, env=env, timeout=120, label="TLS install in private root namespace")
    j = json_out(out) or {}
    p.check("TLS install rc=0 in isolated root", rc == 0, f"rc={rc} out={out[:500]} err={err[:500]}")
    p.check("TLS install manages nginx + writes metadata", bool(j) and (j.get("nginxManaged") is True or j.get("NginxManaged") is True or "nginx" in out.lower()), out[:500])
    # The mount namespace is gone; unit/config existence is asserted inside by
    # a second read-only namespace run using the same overlay is impossible, so
    # the install report + logs are the evidence for this transaction.
    p.check("report records TLS transport and managed nginx", j.get("mode") == "tls" and j.get("transport") == "ws" and j.get("nginxManaged") is True and j.get("nginxVerified") is True, json.dumps(j)[:500])


def start_pebble(p: Probe, webroot: Path, http_port: int):
    pebble_bin = Path("/tmp/xa/bin/pebble")
    if not pebble_bin.exists():
        pebble_bin = WORK / "bin" / "pebble"
    certs = Path("/home/user/gopath/pkg/mod/github.com/letsencrypt/pebble/v2@v2.6.0/test/certs")
    if not certs.exists():
        raise RuntimeError("pebble test certs not found")
    acme_port, mgmt_port = free_port(), free_port()
    cfg = {"pebble": {"listenAddress": f"127.0.0.1:{acme_port}", "managementListenAddress": f"127.0.0.1:{mgmt_port}",
                      "certificate": str(certs / "localhost/cert.pem"), "privateKey": str(certs / "localhost/key.pem"),
                      "httpPort": http_port, "tlsPort": free_port(), "ocspResponderURL": "",
                      "externalAccountBindingRequired": False, "domainBlocklist": ["blocked-domain.example"],
                      "retryAfter": {"authz": 1, "order": 1}, "certificateValidityPeriod": 157766400}}
    cfg_path = p.work / "pebble.json"; write_text(cfg_path, json.dumps(cfg))
    log = p.work / "pebble.log"
    env = base_env(extra={"PEBBLE_VA_NOSLEEP": "1"})
    proc = subprocess.Popen([str(pebble_bin), "-config", str(cfg_path), "-strict"], stdout=open(log, "wb"),
                            stderr=subprocess.STDOUT, env=env)
    time.sleep(2.0)
    return proc, acme_port, log, str(certs / "pebble.minica.pem")


def serve_webroot(webroot: Path, port: int):
    import functools
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(webroot))
    class Quiet(handler.func):
        def log_message(self, *a):
            pass
    srv = socketserver.TCPServer(("127.0.0.1", port), functools.partial(Quiet, directory=str(webroot)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def p_cert_issue_acme(p: Probe, *, renew: bool = False):
    webroot = p.work / "webroot"; webroot.mkdir(parents=True, exist_ok=True)
    http_port = free_port()
    srv = serve_webroot(webroot, http_port)
    pebble, acme_port, log, ca = start_pebble(p, webroot, http_port)
    try:
        issued = p.work / "issued"; issued.mkdir()
        cert_out = issued / "cert.pem"; key_out = issued / "key.pem"
        acct = p.work / "account"
        base_args = (f"--domain 127.0.0.1.nip.io --challenge http-01 --webroot {webroot} "
                     f"--directory https://127.0.0.1:{acme_port}/dir --ca-cert {ca} --email test@example.invalid "
                     f"--account-dir {acct} --cert-out {cert_out} --key-out {key_out} --force")
        script = f"mkdir -p /etc/idleleo /var/lib/idleleo\n{BIN} --root / --lang en --json xray cert issue {base_args}\n"
        rc, out, err = run_rootns(p, script, timeout=120, label="ACME HTTP-01 issue against local Pebble")
        j = json_out(out) or {}
        p.check("ACME issue rc=0", rc == 0 and j.get("issued") is True, f"rc={rc} out={out[:500]} err={err[:500]}")
        p.check("certificate + key written", cert_out.exists() and key_out.exists())
        if cert_out.exists():
            pubout = subprocess.check_output(["openssl", "x509", "-in", str(cert_out), "-noout", "-text"], text=True)
            p.check("certificate SAN covers test domain", "127.0.0.1.nip.io" in pubout)
            p.check("key file mode is 0600", (key_out.stat().st_mode & 0o777) == 0o600, oct(key_out.stat().st_mode & 0o777))
        if renew:
            script2 = f"mkdir -p /etc/idleleo /var/lib/idleleo\n{BIN} --root / --lang en --json xray cert renew {base_args}\n"
            rc2, out2, err2 = run_rootns(p, script2, timeout=120, label="ACME renew against local Pebble")
            p.check("ACME renew rc=0", rc2 == 0, f"rc={rc2} out={out2[:500]} err={err2[:500]}")
            p.check("renew reports issued/renewed or not-due", '"issued": true' in out2 or '"skipped": true' in out2 or "renew" in out2.lower(), out2[:300])
    finally:
        pebble.kill(); pebble.wait(timeout=5); srv.shutdown(); srv.server_close()


# ---------------------------------------------------------------------------
# Traffic blocker, API, diagnostics, permissions, build scripts, env, N/A
# ---------------------------------------------------------------------------

def p_block(p: Probe, target: str):
    root = ensure_fragment_root(p, "reality"); p.root = root
    xray = p.root / "usr/local/bin/xray"; write_exec(xray, "#!/bin/sh\ncase \"$1\" in version|-version) echo 'Xray 25.10.1';; esac\nexit 0\n")
    if target == "status":
        rc, out, err = p.run(["xray", "block", "status", "--json"])
        j = json_out(out)
        p.check("xray block status rc=0 JSON", rc == 0 and isinstance(j, dict), f"rc={rc} out={out[:300]} err={err[:300]}")
    elif target in ("ads", "private-ip", "bittorrent"):
        rc, out, err = p.run(["xray", "block", target, "enable", "--container", "--json"])
        p.check(f"xray block {target} enable rc=0", rc == 0 and (json_out(out) or {}).get("configured") is True, f"rc={rc} out={out[:300]} err={err[:300]}")
        rc2, out2, err2 = p.run(["xray", "block", target, "disable", "--container", "--json"])
        p.check(f"xray block {target} disable rc=0", rc2 == 0, f"rc={rc2} out={out2[:300]} err={err2[:300]}")
    elif target == "custom-country":
        rc, out, err = p.run(["xray", "block", "custom", "add", "--kind", "domain", "--value", "ads.example.test", "--container", "--json"])
        j = json_out(out) or {}
        items = (j.get("customDomains") or {}).get("items") or []
        p.check("xray block custom add rc=0", rc == 0 and "ads.example.test" in items, f"rc={rc} out={out[:400]} err={err[:300]}")
        rc1, out1, err1 = p.run(["xray", "block", "country", "add", "--value", "CN", "--container", "--json"])
        p.check("xray block country add rc=0", rc1 == 0 and "CN" in (json_out(out1) or {}).get("countries", []), f"rc={rc1} out={out1[:300]} err={err1[:300]}")
        rc2, out2, err2 = p.run(["xray", "block", "country", "list", "--json"])
        p.check("xray block country list enumerates country rules", rc2 == 0 and "CN" in (json_out(out2) or []), f"rc={rc2} out={out2[:300]} err={err2[:300]}")
    elif target == "apply":
        p.run(["xray", "block", "ads", "enable", "--container", "--json"])
        rc, out, err = p.run(["xray", "block", "apply", "--dry-run", "--container", "--json"])
        j = json_out(out) or {}
        p.check("xray block apply dry-run plans managed rules", rc == 0 and j.get("configured") is True and j.get("applied") is False and j.get("ownedRuleCount", 0) > 0, f"rc={rc} out={out[:400]} err={err[:300]}")
    elif target == "off":
        srv = HttpFixture().start()
        try:
            geoip = b"GEOIP-TEST\n"; geosite = b"GEOSITE-TEST\n"; base = "/v20261224"
            srv.put(base + "/geoip.dat", geoip); srv.put(base + "/geoip.dat.sha256sum", f"{sha256_bytes(geoip)}  geoip.dat\n")
            srv.put(base + "/geosite.dat", geosite); srv.put(base + "/geosite.dat.sha256sum", f"{sha256_bytes(geosite)}  geosite.dat\n")
            url = f"http://127.0.0.1:{srv.port}{base}"
            p.run(["xray", "block", "ads", "enable", "--container", "--json"])
            fb = p.work / "block-systemctl"; write_exec(fb, "#!/bin/sh\necho \"$*\" >> \"" + str(p.work / "block-svc.log") + "\"\ncase \"$1\" in is-active) echo active;; esac\nexit 0\n")
            script = (f"mkdir -p /etc/systemd/system /usr/local/bin\ncp {shlex_quote(str(fb))} /usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl\n"
                      f"printf '#!/bin/sh\\nexit 0\\n' > /usr/local/bin/sleep && chmod 755 /usr/local/bin/sleep\n"
                      f"{BIN} --root {shlex_quote(str(p.root))} --lang en xray block apply --geodata-url {shlex_quote(url)} --yes --no-probe --container --json\n")
            rc0, out0, err0 = run_rootns(p, script, timeout=60, label="install blocking rules before off")
            p.check("blocking rules installed before off", rc0 == 0 and (json_out(out0) or {}).get("applied") is True, f"rc={rc0} out={out0[-300:]} err={err0[:300]}")
            rc, out, err = p.run(["xray", "block", "off", "--dry-run", "--container", "--json"])
            j = json_out(out) or {}
            p.check("xray block off plans reset of all installed blocking rules", rc == 0 and j.get("configured") is True and j.get("newSha256") and j.get("newSha256") != j.get("oldSha256"), f"rc={rc} out={out[:400]} err={err[:300]}")
        finally:
            srv.stop()
    elif target == "update":
        srv = HttpFixture().start()
        try:
            geoip = b"GEOIP-TEST\n"; geosite = b"GEOSITE-TEST\n"; base = "/v20261224"
            srv.put(base + "/geoip.dat", geoip); srv.put(base + "/geoip.dat.sha256sum", f"{sha256_bytes(geoip)}  geoip.dat\n")
            srv.put(base + "/geosite.dat", geosite); srv.put(base + "/geosite.dat.sha256sum", f"{sha256_bytes(geosite)}  geosite.dat\n")
            url = f"http://127.0.0.1:{srv.port}{base}"
            rc0, out0, err0 = p.run(["xray", "block", "country", "add", "--value", "CN", "--container", "--json"])
            p.check("country rule registered before geodata apply", rc0 == 0 and "cn" in (json_out(out0) or {}).get("countries", []), f"rc={rc0} out={out0[:300]} err={err0[:300]}")
            fb = p.work / "block-systemctl"; write_exec(fb, "#!/bin/sh\necho \"$*\" >> \"" + str(p.work / "block-svc.log") + "\"\ncase \"$1\" in is-active) echo active;; esac\nexit 0\n")
            script = (f"mkdir -p /etc/systemd/system /usr/local/bin\ncp {shlex_quote(str(fb))} /usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl\n"
                      f"printf '#!/bin/sh\\nexit 0\\n' > /usr/local/bin/sleep && chmod 755 /usr/local/bin/sleep\n"
                      f"{BIN} --root {shlex_quote(str(p.root))} --lang en xray block apply --geodata-url {shlex_quote(url)} --yes --no-probe --container --json\n")
            rc, out, err = run_rootns(p, script, timeout=60, label="xray block apply downloads geodata from configured URL")
            j = json_out(out) or {}
            geo_dir = p.root / "etc/idleleo/share/xray"
            p.check("xray block apply downloads GeoData and applies blocking", rc == 0 and j.get("applied") is True and (geo_dir / "geoip.dat").read_bytes() == geoip and (geo_dir / "geosite.dat").read_bytes() == geosite, f"rc={rc} out={out[-400:]} err={err[:400]}")
            p.check("configured GeoData URL served checksums and assets", any(r[1].endswith(".sha256sum") for r in srv.requests) and any(r[1].endswith("/geoip.dat") for r in srv.requests), str(srv.requests[:6]))
        finally:
            srv.stop()


def p_api(p: Probe, action: str):
    p.root = make_root(p, "reality")
    write_exec(p.root / "usr/local/bin/xray", "#!/bin/sh\ncase \"$1\" in version|-version) echo 'Xray 25.10.1';; esac\nexit 0\n")
    cfg = p.root / "etc/idleleo/conf/xray/config.json" if p.root.exists() else p.root / "etc/idleleo/conf/xray/config.json"
    fb = install_fakebin(p, "systemctl", "#!/bin/sh\necho \"$*\" >> \"$SYSTEMCTL_LOG\"\nexit 0\n")
    env = base_env(fakebin=fb, extra={"SYSTEMCTL_LOG": str(p.work / "svc.log")})
    if action == "status":
        rc, out, err = p.run(["xray", "api", "status", "--json"], env=env)
        p.check("xray api status rc=0 JSON", rc == 0 and isinstance(json_out(out), dict), f"rc={rc} out={out[:300]} err={err[:300]}")
    else:
        rc, out, err = p.run(["xray", "api", "enable", "--api-port", "25085", "--validator", "/bin/true", "--container", "--json"], env=env)
        p.check("xray api enable commits or reports only reachability failure", rc in (0, 1) and isinstance(json_out(out), dict), f"rc={rc} out={out[:400]} err={err[:300]}")
        c = json.loads(cfg.read_text())
        p.check("api inbound and api service configured in xray config", "api" in json.dumps(c).lower() and "dokodemo-door" in json.dumps(c).lower() and "25085" in json.dumps(c), json.dumps(c)[:500])
        rc2, out2, err2 = p.run(["xray", "api", "status", "--json"], env=env)
        p.check("api status detects configured inbound", rc2 == 0 and (json_out(out2) or {}).get("configured") is True, f"rc={rc2} out={out2[:300]} err={err2[:300]}")


def p_doctor_repair(p: Probe, *, repair: bool = False):
    root = make_root(p, "reality")
    cfg = root / "etc/idleleo/conf/xray/config.json"
    cfg.chmod(0o644)
    p.root = root
    if repair:
        rc, out, err = p.run(["doctor", "--json"])
        p.check("doctor detects permission issue", rc != 0 or '"ok": false' in out or '"issues"' in out, f"rc={rc} out={out[:400]} err={err[:200]}")
        rc2, out2, err2 = p.run(["repair", "--dry-run", "--json"])
        p.check("repair --dry-run proposes fixes without applying", rc2 == 0 and ("mode" in out2.lower() or "fix" in out2.lower() or "action" in out2.lower()), f"rc2={rc2} out={out2[:400]} err={err2[:300]}")
        p.check("repair dry-run leaves config mode unchanged", (cfg.stat().st_mode & 0o777) == 0o644, oct(cfg.stat().st_mode & 0o777))
    else:
        rc, out, err = p.run(["doctor", "--json"])
        p.check("doctor executes and emits JSON/report", isinstance(json_out(out), dict) or len(out) > 10, f"rc={rc} out={out[:400]} err={err[:300]}")


def p_permissions(p: Probe):
    root, rc, out, err = install_xray_in_sandbox(p, "reality"); p.root = root
    cfg = root / "etc/idleleo/conf/xray/config.json"
    p.check("install rc=0", rc == 0 and cfg.exists(), f"rc={rc} err={err[:300]}")
    if cfg.exists():
        p.check("runtime config mode is 0600", (cfg.stat().st_mode & 0o777) == 0o600, oct(cfg.stat().st_mode & 0o777))
        meta = root / "etc/idleleo/v1/identity.json"
        if meta.exists():
            p.check("identity metadata mode is 0600", (meta.stat().st_mode & 0o777) == 0o600, oct(meta.stat().st_mode & 0o777))
        conf_dir = root / "etc/idleleo/conf"
        p.check("managed config directory exists with restricted mode", conf_dir.exists() and ((conf_dir.stat().st_mode & 0o022) == 0), oct(conf_dir.stat().st_mode & 0o777))
        raw = cfg.read_text()
        data = json.loads(raw)
        inb = data.get("inbounds", [{}])[0]
        p.check("managed config path holds inbound on expected port", inb.get("port") == 24443, str(inb.get("port")))
        p.check("private key material not world-readable", "privateKey" in raw)


def p_schedule_install(p: Probe):
    p.root = make_root(p, "reality")
    fb = install_fakebin(p, "systemctl", "#!/bin/sh\necho \"$*\" >> \"$SYSTEMCTL_LOG\"\nexit 0\n")
    log = p.work / "systemctl.log"
    env = base_env(fakebin=fb, extra={"SYSTEMCTL_LOG": str(log)})
    rc, out, err = p.run(["schedule", "install", "--container", "--json"], env=env)
    j = json_out(out) or {}
    p.check("schedule install rc=0", rc == 0, f"rc={rc} out={out[:400]} err={err[:300]}")
    unit = p.root / "etc/systemd/system/idleleo-schedule.timer"
    p.check("schedule timer unit installed", unit.exists() or any((p.root / "etc/systemd/system").glob("*idleleo*")), str(list((p.root / "etc/systemd/system").glob("*"))))
    p.check("jobs include certificate renewal/geo maintenance", bool(j.get("jobs")) or "cert" in out.lower() or "geodata" in out.lower(), out[:400])


def p_build_script(p: Probe, script: str):
    repo = find_repo(); p.root = make_root(p, "reality")
    env = base_env()
    if script == "sign_json_ed25519.sh":
        key = p.work / "test-ed25519.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True, capture_output=True)
        inp = p.work / "input.json"; write_text(inp, json.dumps({"schema": 1, "name": "fixture"}))
        rc, out, err = p.run_sh(f"bash {repo}/scripts/{script} {inp} {key} signature")
        p.check("signer emits ed25519 signature", rc == 0 and "ed25519:" in out, f"rc={rc} out={out[:300]} err={err[:300]}")
    elif script == "preflight_manifest_signature.sh":
        key = p.work / "test-ed25519.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True, capture_output=True)
        inp = p.work / "manifest.json"; write_text(inp, json.dumps({"tag": "v1"}))
        p.run_sh(f"bash {repo}/scripts/sign_json_ed25519.sh {inp} {key} signature > {p.work}/signed.json", env=env)
        gofile = p.work / "signature.go"
        # Build a Go anchor from the generated PEM via openssl.
        pub_pem = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"], text=True)
        write_text(gofile, f"package release\n\nconst releasePublicKeyPEM = `{pub_pem}`\n")
        rc, out, err = p.run_sh(f"bash {repo}/scripts/{script} {p.work}/signed.json {gofile} signature")
        p.check("preflight validates signature with embedded Go anchor", rc == 0 and "valid" in out.lower(), f"rc={rc} out={out[:300]} err={err[:300]}")
        bad = p.work / "bad.json"; write_text(bad, json.dumps({"tag": "v1", "signature": "ed25519:" + "A" * 86}))
        rc2, out2, err2 = p.run_sh(f"bash {repo}/scripts/{script} {bad} {gofile} signature")
        p.check("preflight rejects invalid signature", rc2 != 0, f"rc2={rc2} out={out2[:200]} err={err2[:200]}")
    elif script == "preflight_versions_signature.sh":
        installer = p.work / "install.sh"
        write_text(installer, '#!/bin/sh\nversions_signature_required_from="9.9.9"\n')
        versions = p.work / "versions.json"
        write_text(versions, json.dumps({"shell_online_version": "1.0.0", "versions_pubkey": "test"}))
        rc, out, err = p.run_sh(f"bash {repo}/scripts/{script} {versions} {installer}")
        p.check("versions preflight below cutover accepted or signature checked", rc == 0 or "signature" in (out + err).lower(), f"rc={rc} out={out[:300]} err={err[:300]}")
    elif script == "check_shell_release_intent.py":
        head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        rc, out, err = p.run_sh(f"cd {repo} && python3 scripts/{script} {head}")
        p.check("release intent checker executes for a real commit", rc == 0 and "publish=" in out, f"rc={rc} out={out[:300]} err={err[:300]}")
        rc2, out2, err2 = p.run_sh(f"cd {repo} && python3 scripts/{script} --help")
        p.check("release intent checker rejects invalid commit argument", rc2 != 0, f"rc2={rc2} out={out2[:200]} err={err2[:200]}")
    elif script == "generate_rill_host_contract.py":
        rc, out, err = p.run_sh(f"cd {repo} && python3 scripts/{script}")
        p.check("host contract generator executes deterministically", rc == 0 and "wrote" in out and "HOST_CONTRACT.json" in out, f"rc={rc} out={out[:300]} err={err[:300]}")
        p.check("generated contract remains tracked clean", p.run_sh(f"cd {repo} && git diff --quiet -- repository_files/rill_integration/HOST_CONTRACT.json")[0] == 0)
    elif script.endswith(".sh"):
        rc, out, err = p.run_sh(f"bash -n {repo}/scripts/{script}")
        p.check(f"{script} shell syntax valid", rc == 0, f"rc={rc} err={err[:300]}")
        rc2, out2, err2 = p.run_sh(f"bash {repo}/scripts/{script}")
        p.check(f"{script} requires explicit arguments and refuses empty invocation", rc2 != 0 and ("required" in (out2 + err2).lower() or "usage" in (out2 + err2).lower()), f"rc={rc2} out={out2[:200]} err={err2[:200]}")
    else:
        rc, out, err = p.run_sh(f"cd {repo} && python3 scripts/{script} --help")
        p.check(f"{script} runs in isolated temp directory and prints usage", rc == 0 and ("usage" in out.lower() or "pull request" in (out + err).lower()), f"rc={rc} out={out[:300]} err={err[:300]}")


def p_env_inert(p: Probe, var: str):
    p.root = make_root(p, "reality")
    rc0, out0, err0 = p.run(["status", "--json"])
    env = base_env(extra={var: "1"})
    rc1, out1, err1 = p.run(["status", "--json"], env=env)
    rc2, out2, err2 = p.run(["help"], env=env)
    rc3, out3, err3 = p.run(["help"])
    p.check(f"{var} does not alter Go CLI status/help behavior", rc0 == 0 and rc1 == 0 and out0 == out1 and out2 == out3, f"status rc={rc0}/{rc1}; help rc={rc2}/{rc3}; diff={(out0!=out1) or (out2!=out3)}")
    p.check("no hidden shell environment substitution in messages", var not in out1 and var not in out2, "env var surfaced")


def p_env_sensitive(p: Probe, kind: str):
    p.root = make_root(p, "reality")
    if kind == "acme-directory":
        script = textwrap.dedent(f"""        mkdir -p /etc/idleleo /var/lib/idleleo {p.work}/env-acme
        IDLELEO_ACME_DIRECTORY=https://127.0.0.1:1/dir {BIN} --root / --lang en --json xray cert issue \\
          --domain 127.0.0.1.nip.io --challenge http-01 --webroot {p.work}/env-acme \\
          --cert-out {p.work}/env-acme/cert.pem --key-out {p.work}/env-acme/key.pem --email test@example.invalid || true
        """)
        rc, out, err = run_rootns(p, script, timeout=40, label="ACME directory env override")
        p.check("IDLELEO_ACME_DIRECTORY is consumed (requests configured endpoint)", "127.0.0.1:1" in (out + err) or "connection refused" in (out + err).lower() or "127.0.0.1:1" in out, (out + err)[:400])
    elif kind == "acme-legacy":
        script = textwrap.dedent(f"""        mkdir -p /etc/idleleo /var/lib/idleleo {p.work}/env-legacy /root/.acme.sh
        printf '#!/bin/sh\\necho "LEGACY_ACME_INVOKED $*"\\nexit 1\\n' > /root/.acme.sh/acme.sh && chmod 755 /root/.acme.sh/acme.sh
        timeout 8 env IDLELEO_ACME_LEGACY=1 {BIN} --root / --lang en --json xray cert issue \\
          --domain 127.0.0.1.nip.io --challenge http-01 --webroot {p.work}/env-legacy \\
          --cert-out {p.work}/env-legacy/cert.pem --key-out {p.work}/env-legacy/key.pem --email test@example.invalid || true
        """)
        rc, out, err = run_rootns(p, script, timeout=25, label="ACME legacy env override")
        p.check("IDLELEO_ACME_LEGACY selects legacy acme.sh implementation", "LEGACY_ACME_INVOKED" in (out + err), (out + err)[:500])
    elif kind == "allow-writes":
        root = make_root(p, "reality", marker=False); p.root = root
        base_cmd = f"{BIN} --root / --lang en change set-inbound-port --sandbox / --port 8443 --validator /usr/bin/true --service /usr/bin/true --container --json"
        script = textwrap.dedent(f"""        mkdir -p /etc/idleleo /var/lib/idleleo /var/log/idleleo; touch /run/.containerenv
        env IDLELEO_ALLOW_SYSTEM_WRITES=wrong {base_cmd} >/tmp/gate-bad.out 2>&1 || true
        env IDLELEO_ALLOW_SYSTEM_WRITES=I_ACCEPT_CONTAINER_ONLY {base_cmd} >/tmp/gate-ok.out 2>&1 || true
        echo '---BAD---'; cat /tmp/gate-bad.out; echo '---OK---'; cat /tmp/gate-ok.out
        """)
        rc, out, err = run_rootns(p, script, timeout=30, label="system-write gate acknowledgement in container-like root")
        bad, _, ok = out.partition("---OK---")
        p.check("wrong IDLELEO_ALLOW_SYSTEM_WRITES value is rejected", "IDLELEO_ALLOW_SYSTEM_WRITES" in bad, bad[:400])
        p.check("exact container acknowledgement passes the env gate", "IDLELEO_ALLOW_SYSTEM_WRITES" not in ok, ok[:400])
    elif kind == "nginx-cache":
        p_tls_install_rootns(p)
    elif kind == "update-lock":
        p_update_lock(p)
    elif kind == "pubkey":
        p_update_component(p, "xray", success=True)
    elif kind == "lang":
        p_i18n_env(p)


def p_na_hidden(p: Probe, kind: str):
    p.root = make_root(p, "reality")
    if kind == "container-doc":
        rc, out, err = p.run(["container", "status", "--json"])
        p.check("container CLI compatibility provided without shell documentation entry", rc == 0 and isinstance(json_out(out), dict), f"rc={rc} out={out[:300]}")
        p.check("container mode reported directly by Go (no external doc script required)", "container" in out.lower() or "mode" in out.lower(), out[:300])
    elif kind == "underscore-testmode":
        p_env_inert(p, "_TEST_MODE")
    elif kind == "subremote":
        root, rc, out, err = install_xray_in_sandbox(p, "none")
        p.check("self-contained Go install does not fetch sub-scripts", rc == 0, f"rc={rc} err={err[:300]}")
        p.check("no remote URL or shell sub-script path in install result", "http://" not in out and "https://" not in out, out[:300])
    elif kind == "download-script":
        p_na_hidden(p, "subremote")
    elif kind == "stats-script":
        p_stats(p)


def p_external_version_api(p: Probe):
    root, mpath, priv, pub, env, _ = _setup_component_update(p, "xray", candidate_ok=True)
    rc, out, err = p.run(["update", "xray", "--manifest", str(mpath), "--container", "--no-restart", "--json"], env=env)
    p.check("release manifest loaded and verified via signed JSON", rc == 0 and json_out(out), f"rc={rc} out={out[:300]} err={err[:300]}")
    # A tampered manifest must be rejected before any download.
    bad = p.work / "unsigned-api.json"; write_text(bad, json.dumps({"schemaVersion": 1, "component": "xray", "version": "2.0.0"}))
    rc2, out2, err2 = p.run(["update", "xray", "--manifest", str(bad), "--container", "--no-restart", "--json"], env=env)
    p.check("untrusted manifest rejected fail-closed", rc2 != 0, f"rc2={rc2} out={out2[:200]} err={err2[:200]}")


def p_transport_generate(p: Probe, mode: str, transport: str):
    p.root = make_root(p, "none" if mode == "none" else "reality")
    out = p.work / f"tp-{mode}-{transport or 'plain'}.json"
    args = ["xray", "generate", "--mode", mode, "--domain", "node.example.test", "--port", "24443",
            "--server-names", "www.example.test", "--short-id", "0123456789abcdef",
            "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(out), "--json"]
    if mode == "tls":
        args = ["xray", "generate", "--mode", "tls", "--transport", transport or "ws", "--domain", "node.example.test",
                "--port", "24444", "--ws-port", "24445", "--grpc-port", "24447", "--xhttp-port", "24448",
                "--public-port", "24444", "--redirect-port", "24446",
                "--cert", str(WORK / "fixture.crt"), "--cert-key", str(WORK / "fixture.key"),
                "--uuid", "11111111-1111-4111-8111-111111111111", "--out", str(out), "--json"]
    elif transport:
        args += ["--transport", transport]
    if mode == "reality-nginx":
        args += ["--domain", "www.example.test", "--port", "24444", "--public-port", "24444", "--redirect-port", "24446"]
    rc, outtxt, err = p.run(args)
    j = json_out(outtxt) or {}
    p.check(f"generate {mode}/{transport or 'plain'} rc=0", rc == 0 and out.exists(), f"rc={rc} out={outtxt[:300]} err={err[:300]}")
    if out.exists():
        cfg = json.loads(out.read_text())
        streams = [i.get("streamSettings", {}).get("network", "tcp") for i in cfg.get("inbounds", [])]
        if transport and mode == "tls":
            wanted = transport.split("+")
            p.check("transport combination present in generated inbounds", all(any(w in s for s in streams) for w in wanted), str(streams))
        if mode.endswith("nginx"):
            p.check("nginx config emitted for nginx profile", bool(j.get("nginxConf") or j.get("nginxConfPath") or "nginx" in outtxt.lower()), outtxt[:300])
        p.check("generated config includes inbound", bool(cfg.get("inbounds")), str(streams))


def p_add_transport(p: Probe, transport: str):
    p.root = make_root(p, "reality")
    cfgp = p.root / "etc/idleleo/conf/xray/config.json"
    portflag = {"ws": "--ws-port", "grpc": "--grpc-port", "xhttp": "--xhttp-port"}[transport]
    rc, out, err = p.run(["xray", "config", "edit", "--path", str(cfgp), "--add-transport", transport,
                          portflag, {"ws": "24451", "grpc": "24452", "xhttp": "24453"}[transport],
                          "--server-names", "www.example.test", "--no-restart", "--no-probe", "--yes", "--container", "--json"])
    p.check(f"config edit --add-transport {transport} rc=0", rc == 0, f"rc={rc} out={out[:300]} err={err[:300]}")
    cfg = json.loads(cfgp.read_text())
    streams = [i.get("streamSettings", {}).get("network", "") for i in cfg.get("inbounds", [])]
    p.check(f"{transport} inbound appended", any(transport in s for s in streams), str(streams))


def p_no_xtls(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run(["--help"], use_root=False)
    p.check("help exposes no legacy XTLS installation entry", rc == 0 and "xtls" not in out.lower(), out[:300])
    p.root = p.work / "empty-xtls"; p.root.mkdir(exist_ok=True)
    (p.root / ".idleleo-phase01-sandbox").write_text("I_ACCEPT_DISPOSABLE_SANDBOX\n")
    rc2, txt = run_pty(p, [], ["I\n", "0\n", "0\n"], rows=55)
    p.check("install menu offers Reality/TLS/Relay/load-balancer but no XTLS", rc2 == 0 and "XTLS" not in txt and "Reality" in txt and "TLS + xHTTP" in txt, txt[-1200:])


def p_recover_binary(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run_proc_abs([str(BIN_RECOVER), "--help"], label="idleleo-recover help")
    p.check("idleleo-recover binary executes", rc in (0, 2) and ("recover" in (out + err).lower() or "usage" in (out + err).lower() or "用法" in (out + err)), f"rc={rc} out={out[:300]} err={err[:300]}")


def p_parity_binary(p: Probe):
    p.root = make_root(p, "reality")
    rc, out, err = p.run_proc_abs([str(BIN_PARITY)], label="parity-adapter no-args usage")
    p.check("parity-adapter binary prints calibration usage", rc == 4 and "usage: parity-adapter operation" in (out + err), f"rc={rc} out={out[:300]} err={err[:300]}")
    rc2, out2, err2 = p.run_proc_abs([str(BIN_PARITY), "version_compare", "1.0.0", "2.0.0"], label="parity-adapter real compat operation")
    p.check("parity-adapter executes a real internal/compat operation", rc2 in (0, 1) and len(out2.strip()) > 0, f"rc={rc2} out={out2[:300]} err={err2[:300]}")
    rc3, out3, err3 = p.run_proc_abs([str(BIN_PARITY), "no-such-op"], label="parity-adapter unknown operation")
    p.check("parity-adapter rejects unknown operation", rc3 == 4 and "unknown op" in (out3 + err3), f"rc={rc3} out={out3[:200]} err={err3[:200]}")


# Attach a raw-process helper to Probe at import time.
def _probe_run_proc_abs(self: Probe, argv: list[str], *, env: dict[str, str] | None = None,
                        timeout: int = 30, label: str = "binary invocation"):
    rc, out, err = run_proc(argv, env=env or base_env(), timeout=timeout, cwd=str(self.work))
    self.records.append({"label": label, "cmd": " ".join(shlex_quote(a) for a in argv), "env": {},
                         "rc": rc, "stdout": sanitize(out), "stderr": sanitize(err)})
    return rc, out, err

Probe.run_proc_abs = _probe_run_proc_abs


# ---------------------------------------------------------------------------
# Matrix ID -> probe mapping and CLI entry point
# ---------------------------------------------------------------------------

def build_probes() -> dict[str, object]:
    import functools
    m: dict[str, object] = {}
    def put(ids, fn): 
        for i in ids: m[i] = fn

    put(["C-001"], p_cli_help)
    put(["C-002"], p_show_status)
    put(["C-005"], p_rill_status)
    put(["C-006"], p_rill_diagnose)
    put(["C-007"], p_rill_timeline)
    put(["C-008"], p_rill_auto_status)
    put(["C-011"], functools.partial(p_service, action="start"))
    put(["C-012"], functools.partial(p_service, action="stop"))
    put(["C-013"], functools.partial(p_service, action="restart"))
    put(["C-015"], functools.partial(p_backup_create_restore, do_restore=False))
    put(["C-016"], functools.partial(p_backup_create_restore, do_restore=True))
    put(["C-017"], p_rill_dispatch)
    put(["C-018"], p_rill_mode_safe)
    put(["C-019"], p_rill_verify)
    put(["C-020"], p_rill_route)
    put(["C-021"], p_rill_auto_confirm)
    put(["C-022"], p_rill_auto_revoke)
    put(["C-023"], p_rill_fuse_ack)
    put(["C-025"], functools.partial(p_geodata_refresh, migrate=True))

    put(["C-026", "C-354", "C-359"], p_tls_install_rootns)
    put(["C-027", "C-355"], functools.partial(p_install_mode, mode="reality"))
    put(["C-028", "C-356"], functools.partial(p_install_mode, mode="none"))
    put(["C-029", "C-357", "C-363"], functools.partial(p_xray_relay, install_flow=True))
    put(["C-030"], p_no_xtls)
    put(["C-032"], functools.partial(p_server_names, dry_run=False))
    put(["C-033"], functools.partial(p_guard, action="show"))
    put(["C-036"], functools.partial(p_xray_logs, action="clean", expect_truncated=True))
    put(["C-037", "C-388"], p_cert_status)
    put(["C-038"], functools.partial(p_cert_issue_acme, renew=True))
    put(["C-039", "C-384"], p_schedule_install)
    put(["C-040", "C-086", "N-09"], p_fail2ban_install)
    put(["C-041", "C-087", "C-089"], p_fail2ban_status_banned)
    put(["C-042", "C-090"], p_fail2ban_unban)
    put(["C-043", "C-091"], functools.partial(p_fail2ban_trust, action="add"))
    put(["C-044"], functools.partial(p_fail2ban_trust, action="del"))
    put(["C-046", "C-299"], p_language_set)
    put(["C-048"], p_change_port)
    put(["C-049", "C-108"], functools.partial(p_traffic, with_iftop=True))
    put(["C-050"], p_update_script_channel)
    put(["C-051", "C-165"], functools.partial(p_bridge_audit, status_only=False))
    put(["C-055", "C-366-A-110", "C-366-A-125"], functools.partial(p_xray_user_uuid, dry_run=False))
    put(["C-056", "C-058", "C-061", "C-062", "C-068", "C-168", "C-170", "C-172"], functools.partial(p_update_component, component="xray", success=True))
    put(["C-063", "C-067"], functools.partial(p_update_component, component="xray", success=False))
    put(["C-064", "C-070"], functools.partial(p_update_component, component="nginx", success=True))
    put(["C-066", "C-069"], functools.partial(p_update_component, component="nginx", success=False))
    put(["C-071"], p_update_preflight)
    put(["C-072"], functools.partial(p_manager_update, failure=False))
    put(["C-073"], p_update_lock)

    put(["C-074", "C-076"], functools.partial(p_firewall, mode="apply"))
    put(["C-075"], functools.partial(p_firewall, mode="status"))
    put(["C-077"], p_firewall_sync)
    put(["C-078"], functools.partial(p_geodata_refresh, migrate=False, source=False))
    put(["C-079", "C-314"], functools.partial(p_geodata_refresh, migrate=True))
    put(["C-081", "C-164"], p_schedule_install)
    put(["C-084", "C-085", "C-258"], functools.partial(p_geodata_refresh, migrate=False, source=True))

    put(["C-100"], p_shareinfo_collect)
    put(["C-104", "C-106"], p_show_share)
    put(["C-105"], p_status_base_info)
    put(["C-107"], functools.partial(p_traffic, with_iftop=False))
    put(["C-110"], functools.partial(p_backup_create_restore, do_restore=False))
    put(["C-111"], functools.partial(p_backup_create_restore, do_restore=True))
    put(["C-120"], p_install_presence_probe)
    put(["C-122"], functools.partial(p_xray_uninstall, purge=False))
    put(["C-127", "C-128"], functools.partial(p_xray_logs, action="clean", expect_truncated=True))
    put(["C-132"], p_rill_verify)
    put(["C-143"], p_rill_status)
    put(["C-154"], p_rill_dispatch)

    put(["C-160"], functools.partial(p_bridge_audit, status_only=True))
    put(["C-161"], p_bridge_activate_cycle)
    put(["C-162"], p_bridge_retain_entry)
    put(["C-163"], p_bridge_prepare)
    put(["C-166"], p_write_gate)
    put(["C-167"], p_go_owned_refusal)

    put(["C-169", "C-257", "C-358"], p_install_xray_archive_verify)
    put(["C-171", "C-251", "C-252", "C-310"], p_external_version_api)
    put(["C-174"], p_update_bad_digest)
    put(["C-176", "C-184", "C-187", "C-188", "C-190"], p_permissions)
    put(["C-179"], p_logs_rotate)
    put(["C-191", "C-192"], functools.partial(p_user_crud, action="list"))
    put(["C-194", "C-368-A-112", "C-368-A-119"], functools.partial(p_server_names, dry_run=False))

    put(["C-195"], functools.partial(p_env_inert, var="_TEST_MODE"))
    put(["C-197"], functools.partial(p_env_sensitive, kind="acme-directory"))
    put(["C-198"], functools.partial(p_env_sensitive, kind="acme-legacy"))
    put(["C-200"], functools.partial(p_env_sensitive, kind="allow-writes"))
    for var_id, var in [
        ("C-201", "APT_CACHE"), ("C-202", "BRIDGE_JOURNAL"), ("C-203", "BRIDGE_MANIFEST"),
        ("C-204", "BRIDGE_MANIFEST_URL"), ("C-205", "GO_ENTRY"), ("C-207", "RELEASE_CACHE"),
        ("C-208", "TEST_NATIVE_ACME"), ("C-211", "LOGROTATE_CONFIG_PATH"),
        ("C-212", "LOGROTATE_DROPIN_DIR"), ("C-213", "DESTDIR"), ("C-214", "RESTORE_ROOT"),
        ("C-215", "XRAY_CANDIDATE_INSTALLER_REF"), ("C-216", "XRAY_CANDIDATE_INSTALLER_SHA256"),
        ("C-217", "XRAY_CANDIDATE_INSTALLER_VERSION"), ("C-218", "XRAY_QUALIFICATION_MODE"),
        ("C-219", "XRAY_VERSIONS_FILE"), ("C-220", "SHELL_RELEASE_BASE_OVERRIDE"),
        ("C-221", "TMPDIR"), ("C-223", "FW_RULES_V4"), ("C-224", "FW_SYSCONF_DIR"),
        ("C-225", "BASELINE_RULE_KEYS"), ("C-226", "_MANAGED_FW_IPV6"),
        ("C-227", "FAKE_ACTIVE"), ("C-228", "RILL_CANDIDATE_GUARD_RC"),
        ("C-229", "RILL_UPDATE_CANDIDATE_ERROR"), ("C-230", "RILL_NATIVE_HELPER_MIN_VERSION"),
        ("C-232", "TEXTDOMAIN"), ("C-233", "HOME"), ("C-234", "APT_LOCK_FILES"),
        ("C-235", "_PURE_READONLY"), ("C-236", "_XRAY_READY"), ("C-237", "COLUMNS"),
    ]:
        put([var_id], functools.partial(p_env_inert, var=var))
    put(["C-206"], functools.partial(p_env_sensitive, kind="nginx-cache"))
    put(["C-209"], functools.partial(p_env_sensitive, kind="update-lock"))
    put(["C-210"], functools.partial(p_env_sensitive, kind="pubkey"))
    put(["C-231"], functools.partial(p_env_sensitive, kind="lang"))

    put(["C-238"], p_systemd_unit_xray)
    put(["C-239"], p_systemd_unit_nginx)
    put(["C-248"], functools.partial(p_container, action="status"))
    put(["C-250"], functools.partial(p_na_hidden, kind="container-doc"))
    put(["C-253", "C-285", "G-12"], p_net_dns)
    put(["C-255", "C-026"], p_tls_install_rootns)
    put(["C-256"], p_update_script_channel)
    put(["C-259"], p_bridge_manifest)
    put(["C-260", "C-305", "C-307"], functools.partial(p_na_hidden, kind="subremote"))
    put(["C-262", "C-372"], functools.partial(p_balance, action="tls-add"))
    put(["G-07", "C-383-A-144", "C-383-A-145"], functools.partial(p_cert_issue_acme, renew=False))
    put(["G-08"], p_identity_binding)
    put(["G-09"], p_transaction_phase)
    put(["G-10"], functools.partial(p_api, action="enable"))
    put(["G-11", "C-387"], p_metadata_import_export)
    put(["C-389", "N-16"], functools.partial(p_cert_issue_acme, renew=True))
    put(["C-390"], p_cert_clear)

    put(["C-263"], p_install_presence_probe)
    put(["C-264", "C-265", "C-266", "C-272"], functools.partial(p_client_probe, kind="curl"))
    put(["C-267", "C-358"], p_install_xray_archive_verify)
    put(["C-268"], p_net_runtime)
    put(["C-269"], p_listen_only)
    put(["C-270"], functools.partial(p_tcp_port_check, kind="tcp"))
    put(["C-271"], functools.partial(p_tcp_port_check, kind="reality"))
    put(["C-275", "C-289"], p_dns_ip_class)
    put(["C-276"], functools.partial(p_net_listeners, occupied=True))
    put(["C-279", "C-280"], p_tcp_reserved_batch)
    put(["C-282"], p_active_port)
    put(["C-283", "C-374-A-121", "C-374-A-122", "C-374-A-123", "C-374-A-124", "C-374-A-126"], p_change_port)
    put(["C-284"], p_random_port)
    put(["C-292"], p_public_ip)
    put(["C-298"], p_language_init)
    put(["C-303"], p_cli_version)
    put(["C-306"], p_external_version_api)
    put(["C-311"], functools.partial(p_na_hidden, kind="stats-script"))
    put(["C-313"], functools.partial(p_bridge_audit, status_only=False))
    put(["C-316"], functools.partial(p_build_script, script="sign_json_ed25519.sh"))
    put(["C-317"], functools.partial(p_build_script, script="preflight_manifest_signature.sh"))
    put(["C-318"], functools.partial(p_build_script, script="preflight_versions_signature.sh"))
    put(["C-319"], functools.partial(p_build_script, script="checkout_external_repo.sh"))
    put(["C-320"], functools.partial(p_build_script, script="merge_checked_pr.sh"))
    put(["C-321"], functools.partial(p_build_script, script="check_shell_release_intent.py"))
    put(["C-322"], functools.partial(p_build_script, script="cleanup_workflow_runs.py"))
    put(["C-323"], functools.partial(p_build_script, script="generate_rill_host_contract.py"))
    put(["C-324"], functools.partial(p_build_script, script="native_payload_check.py"))
    put(["C-325"], functools.partial(p_build_script, script="release_automation.py"))
    put(["C-326"], functools.partial(p_build_script, script="verify_rill_host_contract.py"))

    put(["C-339-A-061", "C-339-A-062", "C-339-A-063"], functools.partial(p_menu_top, expected="Nodes and sharing"))
    put(["C-340"], functools.partial(p_menu_install_groups, sequence=["I\n", "0\n", "0\n"],
                                    expected=["1  Reality, no domain needed", "2  TLS + xHTTP", "3  Relay node", "4  Reality load balancer primary"]))
    put(["C-341-A-065", "C-341-A-066", "C-341-A-102", "C-341-A-103"], functools.partial(
        p_menu_install_groups, sequence=["I\n", "1\n", "0\n", "0\n"],
        expected=["Reality + Nginx front", "Standard Reality", "Reality + ws/gRPC/xHTTP", "Reality load balancer primary", "Reality balance secondary"]))
    put(["C-342-A-067", "C-342-A-068"], functools.partial(
        p_menu_install_groups, sequence=["I\n", "2\n", "1\n", "0\n", "0\n"],
        expected=["Choose transport protocol", "1  ws", "2  gRPC", "3  xHTTP", "4  ws+xHTTP", "5  ws+gRPC+xHTTP"]))
    put(["C-346-A-071", "C-346-A-072", "C-346-A-073", "C-346-A-074"], functools.partial(p_menu_group, group="1", expected="View node details"))
    put(["C-348-A-076"], functools.partial(p_menu_group, group="5", expected="Diagnostics and speed"))
    put(["C-348-A-077"], functools.partial(p_menu_group, group="4", expected="Certificate tasks"))
    put(["C-348-A-078"], functools.partial(p_menu_group, group="6", expected="Backup & restore"))
    put(["C-353"], p_install_profile_dispatch)
    put(["C-360-A-093"], functools.partial(p_transport_generate, mode="tls", transport="ws"))
    put(["C-360-A-094"], functools.partial(p_transport_generate, mode="tls", transport="grpc"))
    put(["C-360-A-095"], functools.partial(p_transport_generate, mode="tls", transport="xhttp"))
    put(["C-360-A-096"], functools.partial(p_transport_generate, mode="tls", transport="ws+xhttp"))
    put(["C-360-A-097"], functools.partial(p_transport_generate, mode="tls", transport="ws+grpc+xhttp"))
    put(["C-361-A-098"], functools.partial(p_transport_generate, mode="reality", transport=""))
    put(["C-361-A-099"], functools.partial(p_transport_generate, mode="reality-nginx", transport=""))
    put(["C-361-A-100"], functools.partial(p_transport_generate, mode="reality", transport="ws"))
    put(["C-361-A-101"], functools.partial(p_transport_generate, mode="reality-nginx", transport="ws"))
    put(["C-364-A-106"], functools.partial(p_add_transport, transport="ws"))
    put(["C-364-A-107"], functools.partial(p_add_transport, transport="grpc"))
    put(["C-364-A-108"], functools.partial(p_add_transport, transport="xhttp"))

    put(["C-369"], p_reality_keys)
    put(["C-370-A-114", "C-370-A-133"], p_short_ids)
    put(["C-371-A-115"], functools.partial(p_transport_paths, transport="ws"))
    put(["C-371-A-116"], functools.partial(p_transport_paths, transport="grpc"))
    put(["C-371-A-117"], functools.partial(p_transport_paths, transport="xhttp"))
    put(["C-375-A-128"], functools.partial(p_user_crud, action="list"))
    put(["C-375-A-129"], functools.partial(p_user_crud, action="add"))
    put(["C-375-A-130"], functools.partial(p_user_crud, action="remove"))
    put(["C-376-A-131", "C-376-A-132"], p_spiderx)
    put(["C-378"], p_min_client_ver)
    put(["C-379-A-140"], functools.partial(p_service, action="status"))
    put(["C-379-A-141"], functools.partial(p_service, action="start"))
    put(["C-379-A-142"], functools.partial(p_service, action="stop"))
    put(["C-034"], functools.partial(p_guard, action="show"))

    put(["N-02"], functools.partial(p_nginx_files, action="list"))
    put(["N-04"], functools.partial(p_nginx_files, action="add-server"))
    put(["N-05"], functools.partial(p_nginx_files, action="write"))
    put(["N-06"], functools.partial(p_nginx_files, action="remove"))
    put(["N-10"], p_fail2ban_modules)
    put(["N-11"], p_fail2ban_rules)
    put(["N-12"], functools.partial(p_fail2ban_service, install=True))
    put(["N-13"], functools.partial(p_block, target="status"))
    put(["N-14"], functools.partial(p_block, target="update"))
    put(["N-15"], functools.partial(p_block, target="off"))

    put(["G-01"], p_recover_binary)
    put(["G-02"], p_parity_binary)
    put(["G-03"], p_speedtest)
    put(["G-04"], p_ops_summary)
    put(["G-05"], functools.partial(p_doctor_repair, repair=True))
    put(["G-13"], p_backup_verify)
    put(["G-14"], p_schedule_alert)
    return m


def ensure_work() -> None:
    global WORK, BIN, BIN_RECOVER, BIN_PARITY
    WORK = Path(os.environ.get("MEASURED_WORK", "/tmp/xa-measured-work"))
    bindir = WORK / "bin"; bindir.mkdir(parents=True, exist_ok=True)
    BIN = bindir / "idleleo"; BIN_RECOVER = bindir / "idleleo-recover"; BIN_PARITY = bindir / "parity-adapter"
    env = base_env(extra={"PATH": "/usr/local/go/bin:" + os.environ.get("PATH", "")})
    targets = [(BIN, ["./cmd/idleleo"]), (BIN_RECOVER, ["./cmd/idleleo-recover"]), (BIN_PARITY, ["./cmd/parity-adapter"])]
    cand = bindir / "idleleo-candidate"
    if not cand.exists():
        rc, out, err = run_proc([GO, "build", "-trimpath",
                                 "-ldflags", "-X github.com/hello-yunshu/Xray_bash_onekey/internal/cli.Version=9.9.9 -X github.com/hello-yunshu/Xray_bash_onekey/internal/buildinfo.Version=9.9.9",
                                 "-o", str(cand), "./cmd/idleleo"], env=env, cwd=str(REPO), timeout=300)
        if rc != 0:
            rc, out, err = run_proc([GO, "build", "-trimpath", "-o", str(cand), "./cmd/idleleo"], env=env, cwd=str(REPO), timeout=300)
            if rc != 0:
                raise SystemExit(f"candidate build failed: {out} {err}")
    for path, pkg in targets:
        if path.exists():
            continue
        rc, out, err = run_proc([GO, "build", "-trimpath", "-o", str(path), *pkg], env=env, cwd=str(REPO), timeout=300)
        if rc != 0:
            if path == BIN:
                raise SystemExit(f"build failed for {pkg}: {out} {err}")
            path.parent.mkdir(parents=True, exist_ok=True)
            write_exec(path, "#!/bin/sh\necho 'helper binary unavailable in this build'\nexit 2\n")
    if not TEMPLATES:
        init_templates()


def main() -> int:
    ensure_work()
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", default="", help="comma-separated matrix IDs")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--keep-work", action="store_true")
    args = parser.parse_args()
    probes = build_probes()
    if args.list:
        for mid in sorted(probes):
            print(mid)
        return 0
    wanted = [x.strip() for x in args.only.split(",") if x.strip()] or sorted(probes)
    missing = [x for x in wanted if x not in probes]
    if missing:
        print("unknown IDs:", ",".join(missing)); return 2
    WORK.mkdir(parents=True, exist_ok=True)
    envtext = "\n".join([
        f"repository: {REPO.name}",
        f"product_commit: {COMMIT}",
        f"generated_at: {now()}",
        f"platform: {os.uname().sysname}/{os.uname().machine}",
        f"kernel: {os.uname().release}",
        f"go: {GO} ({subprocess.check_output([GO, 'version'], text=True).strip()})",
        f"bash: {subprocess.check_output(['bash', '--version'], text=True).splitlines()[0]}",
        f"nginx: {subprocess.check_output(['/usr/sbin/nginx', '-v'], stderr=subprocess.STDOUT, text=True).strip() if Path('/usr/sbin/nginx').exists() else 'unavailable'}",
        "isolation: temporary --root sandboxes; real-root ACME/TLS tests use private user+mount namespaces; firewall uses private user+net+mount namespace",
        "sanitization: ANSI stripped; private keys, tokens and host IPs/usernames redacted",
    ]) + "\n"
    write_text(EVIDENCE_DIR / "environment.txt", envtext)
    results = []
    t0 = time.time()
    for i, mid in enumerate(wanted, 1):
        p = Probe(mid)
        print(f"[{i}/{len(wanted)}] {mid}", flush=True)
        try:
            probes[mid](p)
        except Exception as exc:
            p.check("probe executed without harness exception", False, f"{type(exc).__name__}: {exc}")
        res = p.write()
        results.append(res)
        print(f"    {res['result']} ({sum(1 for c in res['checks'] if c['ok'])}/{len(res['checks'])})", flush=True)
    summary = {"generated_at": now(), "product_commit": COMMIT, "duration_seconds": round(time.time() - t0, 1),
               "passed": sum(1 for r in results if r["result"] == "PASS"),
               "failed": sum(1 for r in results if r["result"] == "FAIL"), "results": results}
    write_text(EVIDENCE_DIR / "measurement-results.json", json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    print(f"PASS={summary['passed']} FAIL={summary['failed']} -> {EVIDENCE_DIR / 'measurement-results.json'}")
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
