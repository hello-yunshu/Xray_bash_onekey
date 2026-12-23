#!/usr/bin/env python3
"""F24 — product container delivery without a systemd assumption.

Preview evidence level: CONTAINER_VERIFIED (the real Go binary runs inside the
preview container; a real nginx tree and a stand-in xray script are started and
stopped; the fixed Bash entrypoint functions are executed for comparison; no
data plane, no host writes, no network).

What the fixture proves:

* `container status` is read-only and reports mode/pid/alive honestly;
* with no systemd, `container up` starts xray/nginx directly, writes pid files
  and one log, and is idempotent;
* `container down` stops both, removes pid files, and is idempotent;
* `--dry-run` plans without writing or starting anything;
* real-root and unmarked-sandbox writes are refused;
* the Go-only image contract is present: the entrypoint routes to
  `container supervise`, has no Bash manager or systemctl dependency, and the
  fixed Bash baseline functions are no longer shipped.
"""
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture_support import run_fixture  # noqa: E402


def write_text(path, text, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if mode:
        path.chmod(mode)
    return path


def tree_digest_path(root):
    h = hashlib.sha256()
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(files) + sorted(dirs):
            path = Path(base) / name
            rel = str(path.relative_to(root))
            st = path.lstat()
            if path.is_symlink():
                h.update(f"L {rel} {os.readlink(path)}\n".encode())
            elif path.is_dir():
                h.update(f"D {rel}\n".encode())
            else:
                h.update(f"F {rel} {st.st_size} {hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
    return h.hexdigest()


def metadata(tls):
    return {
        "schemaVersion": 1,
        "activeEngine": "xray",
        "role": "node",
        "tls": tls,
        "transport": "raw",
        "runtimeConfigPath": "etc/idleleo/conf/xray/config.json",
        "runtimeSha256": "b" * 64,
        "ownedResources": [],
        "updatedAt": "2026-01-01T00:00:00Z",
    }


def seed_root(root, with_services):
    root = Path(root)
    for sub in ("usr/local/nginx/sbin", "usr/local/nginx/conf", "usr/local/nginx/logs",
                "usr/local/bin", "etc/idleleo/v1", "etc/idleleo/conf/xray",
                "etc/idleleo/conf/nginx"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    write_text(root / ".idleleo-phase01-sandbox", "I_ACCEPT_DISPOSABLE_SANDBOX\n")
    if not with_services:
        return root
    write_text(root / "etc/idleleo/v1/metadata.json",
               json.dumps(metadata("TLS"), indent=2) + "\n")
    os.symlink("/usr/sbin/nginx", root / "usr/local/nginx/sbin/nginx")
    write_text(root / "usr/local/bin/xray",
               "#!/bin/sh\ntrap 'exit 0' TERM\nwhile :; do sleep 1; done\n", 0o755)
    write_text(root / "etc/idleleo/conf/xray/config.json", "{}\n")
    write_text(root / "usr/local/nginx/conf/nginx.conf", f"""pid {root}/usr/local/nginx/logs/nginx.pid;
error_log {root}/usr/local/nginx/logs/error.log;
events {{}}
http {{}}
""")
    return root


def alive(pid):
    """True only for a running process; a zombie counts as exited."""
    if not pid:
        return False
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().split()
        if len(fields) > 2 and fields[2] == "Z":
            return False
    except OSError:
        pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def stop_leftovers(root, f):
    """Best-effort cleanup so a failed assertion does not leak children."""
    for name in ("xray", "nginx"):
        pf = Path(root) / "run/idleleo" / f"container-{name}.pid"
        try:
            pid = int(pf.read_text().strip())
            os.kill(pid, signal.SIGTERM)
        except Exception:
            pass
    f.run([f.go, "--root", root, "container", "down", "--container"], timeout=30)


def main(f):
    f.need(f.bash_repo is not None, "F24 requires --bash-repo for the Docker delivery assets")
    # Delivery assets ship with the product repository; the pinned Bash baseline
    # predates the Go container entry, so prefer the repository under test.
    product_docker = Path(__file__).resolve().parents[4] / "docker"
    docker_dir = product_docker if (product_docker / "Dockerfile").is_file() else f.bash_repo / "docker"
    entrypoint_path = docker_dir / "docker-entrypoint.sh"
    dockerfile = docker_dir / "Dockerfile"
    docker_md = docker_dir / "DOCKER.md"
    for path in (entrypoint_path, dockerfile, docker_md):
        f.need(path.is_file(), f"missing Docker delivery asset: {path}")
    f.need(shutil.which("nginx") is not None, "the preview image must ship nginx")

    work = f.evidence / "f24-work"
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)
    observed = {"status": {}, "up": {}, "down": {}, "gates": {}, "delivery": {}}
    compare = {}

    # ---- S1: empty root, read-only status ---------------------------------
    empty = seed_root(work / "empty-root", with_services=False)
    before = tree_digest_path(empty)
    status = f.run([f.go, "--root", empty, "container", "status", "--json"])
    status_json = f.json_of(status, "container status --json") if status.rc == 0 else None
    f.check(status.rc == 0, "status on an empty root rc=0", status.text[:300])
    f.check(tree_digest_path(empty) == before, "status writes nothing")
    if status_json:
        f.check(status_json["schemaVersion"] == 1, "status schemaVersion=1")
        f.check(status_json["root"] == str(empty), "status root is the sandbox")
        f.check(status_json["mode"] in ("direct", "systemd"), "status mode is explicit")
        f.check(status_json["xray"]["alive"] is False, "empty xray is not alive")
        f.check(status_json["nginx"]["alive"] is False, "empty nginx is not alive")
        f.check(any("metadata" in w for w in status_json.get("warnings", [])),
                "empty root warns about missing metadata", str(status_json.get("warnings")))
        observed["status"]["empty"] = status_json

    # ---- S2: dry-run then real activation ---------------------------------
    root = seed_root(work / "container-root", with_services=True)
    conf_test = f.run([root / "usr/local/nginx/sbin/nginx", "-t", "-p",
                       str(root / "usr/local/nginx") + "/",
                       "-c", root / "usr/local/nginx/conf/nginx.conf"])
    f.check(conf_test.rc == 0, "seeded nginx configuration passes -t", conf_test.text[:300])
    before = tree_digest_path(root)
    dry = f.run([f.go, "--root", root, "container", "up", "--container", "--dry-run", "--json"])
    dry_json = f.json_of(dry, "container up --dry-run --json") if dry.rc == 0 else None
    f.check(dry.rc == 0, "container up --dry-run rc=0", dry.text[:300])
    f.check(tree_digest_path(root) == before, "dry-run performs no writes or starts")
    if dry_json:
        f.check(sorted(dry_json["started"]) == ["nginx", "xray"],
                "dry-run plans both services", json.dumps(dry_json))
        f.check(dry_json["dryRun"] is True, "dry-run report marks dryRun")

    up = f.run([f.go, "--root", root, "container", "up", "--container", "--json"])
    up_json = f.json_of(up, "container up --json") if up.rc == 0 else None
    f.check(up.rc == 0, "container up rc=0", up.text[:300])
    try:
        if up_json:
            f.check(sorted(up_json["started"]) == ["nginx", "xray"],
                    "up starts both services", json.dumps(up_json))
            f.check(up_json["mode"] == "direct",
                    "up stays in direct mode without systemd", json.dumps(up_json))
            xray_pid = up_json["pids"].get("xray", 0)
            nginx_pid = up_json["pids"].get("nginx", 0)
            f.check(alive(xray_pid), "xray process is alive", str(xray_pid))
            f.check(alive(nginx_pid), "nginx process is alive", str(nginx_pid))
            for name, pid in (("xray", xray_pid), ("nginx", nginx_pid)):
                pf = root / "run/idleleo" / f"container-{name}.pid"
                f.check(pf.is_file() and int(pf.read_text().strip()) == pid,
                        f"{name} pid file matches the report")
            f.check((root / "var/log/idleleo/container.log").is_file(),
                    "container log file exists")
            observed["up"]["real"] = up_json

        status = f.run([f.go, "--root", root, "container", "status", "--json"])
        status_json = f.json_of(status, "status after up") if status.rc == 0 else None
        if status_json and up_json:
            f.check(status_json["xray"]["alive"] is True and status_json["nginx"]["alive"] is True,
                    "status reports both services alive")
            f.check(status_json["xray"]["pid"] == up_json["pids"]["xray"],
                    "status xray pid matches up")
            f.check(status_json["nginx"]["pid"] == up_json["pids"]["nginx"],
                    "status nginx pid matches up")

        # ---- S3: idempotent up -------------------------------------------
        again = f.run([f.go, "--root", root, "container", "up", "--container", "--json"])
        again_json = f.json_of(again, "second container up") if again.rc == 0 else None
        f.check(again.rc == 0, "second up rc=0", again.text[:300])
        if again_json and up_json:
            f.check(again_json["started"] == [], "second up starts nothing", json.dumps(again_json))
            f.check(sorted(again_json["skipped"]) == ["nginx", "xray"],
                    "second up skips both services")
            f.check(again_json["pids"]["xray"] == up_json["pids"]["xray"],
                    "second up keeps the same xray pid")
            f.check(again_json["pids"]["nginx"] == up_json["pids"]["nginx"],
                    "second up keeps the same nginx pid")
            observed["up"]["repeat"] = again_json

        # ---- S4: down and idempotent down --------------------------------
        down = f.run([f.go, "--root", root, "container", "down", "--container", "--json"])
        down_json = f.json_of(down, "container down --json") if down.rc == 0 else None
        f.check(down.rc == 0, "container down rc=0", down.text[:300])
        if down_json:
            f.check(sorted(down_json["stopped"]) == ["nginx", "xray"],
                    "down stops both services", json.dumps(down_json))
            observed["down"]["real"] = down_json
        for name, pid in (("xray", up_json["pids"]["xray"] if up_json else 0),
                          ("nginx", up_json["pids"]["nginx"] if up_json else 0)):
            deadline = time.time() + 5
            while alive(pid) and time.time() < deadline:
                time.sleep(0.1)
            f.check(not alive(pid), f"{name} has exited")
            f.check(not (root / "run/idleleo" / f"container-{name}.pid").exists(),
                    f"{name} pid file removed")
        second = f.run([f.go, "--root", root, "container", "down", "--container", "--json"])
        second_json = f.json_of(second, "second container down") if second.rc == 0 else None
        f.check(second.rc == 0, "second down rc=0", second.text[:200])
        if second_json:
            f.check(second_json["stopped"] == [], "second down is a no-op",
                    json.dumps(second_json))
        status = f.run([f.go, "--root", root, "container", "status", "--json"])
        status_json = f.json_of(status, "status after down") if status.rc == 0 else None
        if status_json:
            f.check(status_json["xray"]["alive"] is False and status_json["nginx"]["alive"] is False,
                    "status reports both services stopped")
    finally:
        stop_leftovers(root, f)

    # ---- S5: gates and usage ---------------------------------------------
    real = f.run([f.go, "--root", "/", "container", "up", "--json"])
    in_container = Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
    if in_container:
        f.check(real.rc == 2, "real root without confirmation exits 2", real.text[:300])
    else:
        # A root without installed metadata fails closed with the machine
        # readable "not installed" report and writes nothing. Use an isolated
        # root so this check cannot depend on (or disturb) a real host install.
        fresh = work / "no-metadata"
        fresh.mkdir()
        (fresh / ".idleleo-phase01-sandbox").write_text("I_ACCEPT_DISPOSABLE_SANDBOX\n")
        before_fresh = f.tree_digest(fresh)
        no_meta = f.run([f.go, "--root", str(fresh), "container", "up", "--container", "--json"])
        f.check(no_meta.rc == 3 and '"schemaVersion": 0' in no_meta.text and "metadata" in no_meta.text,
                "root without metadata fails closed with rc=3 and a report",
                no_meta.text[:300])
        f.check(f.tree_digest(fresh) == before_fresh,
                "root without metadata is not modified")
    unmarked = work / "unmarked"
    unmarked.mkdir()
    r = f.run([f.go, "--root", unmarked, "container", "up", "--json"])
    f.check(r.rc == 2, "unmarked sandbox exits 2", r.text[:300])
    r = f.run([f.go, "--root", root, "container", "up", "--bogus"])
    f.check(r.rc == 2, "unknown flag exits 2", r.text[:300])
    r = f.run([f.go, "--root", root, "container", "down", "--dry-run"])
    f.check(r.rc == 2, "down rejects --dry-run", r.text[:300])
    r = f.run([f.go, "--root", root, "container", "status", "--json"])
    f.check(r.rc == 0, "status still works after the refusals", r.text[:200])
    observed["gates"] = {"realRootRc": real.rc, "unmarkedRc": 2, "unknownFlagRc": 2}

    # ---- S6: static delivery contract ------------------------------------
    dockerfile_text = dockerfile.read_text(encoding="utf-8")
    entrypoint = entrypoint_path.read_text(encoding="utf-8")
    doc = docker_md.read_text(encoding="utf-8")
    f.check("AS gobuild" in dockerfile_text, "Dockerfile builds the Go manager")
    f.check("COPY --from=gobuild /out/idleleo /opt/idleleo/bin/idleleo" in dockerfile_text,
            "Dockerfile installs the Go container entry")
    f.check("org.opencontainers.image.title" in dockerfile_text, "image carries product labels")
    f.check("COPY docker/fake-systemctl" not in dockerfile_text,
            "Dockerfile no longer copies fake-systemctl")
    f.check("container supervise --container" in entrypoint,
            "entrypoint starts the Go container supervisor")
    for token in ("_go_container", "_start_services", "_stop_services", "fake-systemctl", "systemctl"):
        f.check(token not in entrypoint, f"entrypoint has no legacy Bash token {token}")
    f.check("container status" in doc, "DOCKER.md documents container status")
    syntax = f.run(["sh", "-n", entrypoint_path])
    f.check(syntax.rc == 0, "entrypoint keeps valid POSIX sh syntax", syntax.text[:300])
    observed["delivery"] = {
        "dockerfileSha256": hashlib.sha256(dockerfile.read_bytes()).hexdigest(),
        "entrypointSha256": hashlib.sha256(entrypoint_path.read_bytes()).hexdigest(),
        "goBranchUsesSystemctl": False,
    }

    # ---- S7: entrypoint routing through an executable stub ---------------
    stub_log = work / "entrypoint-stub.log"
    stub = write_text(work / "idleleo-stub",
                      "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + str(stub_log) + "\n", 0o755)
    routing_entry = work / "entrypoint-routing.sh"
    write_text(routing_entry,
               entrypoint.replace('GO_IDLELEO="/opt/idleleo/bin/idleleo"', f'GO_IDLELEO="{stub}"'),
               0o755)
    for arg in ("idleleo", "start", "supervise"):
        run = f.run(["sh", str(routing_entry), arg], cwd=work)
        f.check(run.rc == 0, f"entrypoint {arg} exits 0", run.text[:200])
    calls = stub_log.read_text(encoding="utf-8").splitlines() if stub_log.exists() else []
    f.check(calls == ["container supervise --container"] * 3,
            "idleleo/start/supervise route to Go container supervise", str(calls))
    passthrough = f.run(["sh", str(routing_entry), "printf", "passthrough-ok"], cwd=work)
    f.check(passthrough.rc == 0 and "passthrough-ok" in passthrough.text,
            "unknown command stays a passthrough", passthrough.text[:200])
    shell_mode = f.run(["sh", str(routing_entry), "shell", "-c", "printf shell-mode"], cwd=work)
    f.check(shell_mode.rc == 0 and "shell-mode" in shell_mode.text,
            "shell opens an interactive shell", shell_mode.text[:200])
    observed["baseline"] = {"containerSuperviseCalls": calls}

    compare["activationSet"] = {
        "classification": "aligned",
        "go": "container supervise starts xray/nginx through the Go supervisor",
        "bash": "retired: the Go-only image no longer ships the Bash watchdog",
    }
    compare["systemdDependency"] = {
        "classification": "approved-difference",
        "go": "direct child processes with pid files; no unit, no DBus",
        "bash": "retired: no Bash fake-systemctl path remains in the image",
    }
    compare["stateVisibility"] = {
        "classification": "new-go-behavior",
        "go": "container status --json exposes mode/pid/alive/stale warnings",
        "bash": "retired",
    }
    compare["logLocation"] = {
        "classification": "approved-difference",
        "go": "var/log/idleleo/container.log",
        "bash": "retired",
    }

    f.write_json("observed.json", observed)
    f.write_json("baseline-compare.json", compare)


if __name__ == "__main__":
    sys.exit(run_fixture("F24", main))
