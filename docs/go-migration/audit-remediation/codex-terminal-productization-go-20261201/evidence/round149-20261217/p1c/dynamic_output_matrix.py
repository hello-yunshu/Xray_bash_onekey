"""Collect and validate real default human output in disposable roots."""
from __future__ import annotations

import argparse
import codecs
import fcntl
import gzip
import hashlib
import io
import json
import os
import platform
import pty
import select
import struct
import subprocess
import sys
import tarfile
import termios
import time
import unicodedata

import pyte


def snapshot(root: str) -> dict[str, dict]:
    records = {}
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            stat = os.lstat(path)
            if os.path.islink(path):
                kind, digest = "symlink", os.readlink(path)
            elif os.path.isdir(path):
                kind, digest = "directory", None
            else:
                kind = "file"
                with open(path, "rb") as handle:
                    digest = hashlib.sha256(handle.read()).hexdigest()
            records[rel] = {
                "type": kind,
                "sha256": digest,
                "mode": oct(stat.st_mode & 0o7777),
                "uid": stat.st_uid,
                "gid": stat.st_gid,
            }
    return records


def changed_paths(before: dict, after: dict) -> list[str]:
    return sorted(path for path in set(before) | set(after) if before.get(path) != after.get(path))


def snapshot_digest(value: dict) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def make_root(root: str) -> None:
    """Create a synthetic managed tree; no service or business transaction runs."""
    os.makedirs(root, exist_ok=True)
    if os.listdir(root):
        raise ValueError("fixture root must be empty")
    for rel in [
        "etc/idleleo/v1", "etc/idleleo/conf/xray", "etc/idleleo/backup",
        "etc/idleleo/share/xray", "var/log/xray",
    ]:
        os.makedirs(os.path.join(root, rel))
    config = b'{"inbounds":[],"outbounds":[{"protocol":"freedom","tag":"direct"}]}\n'
    config_path = os.path.join(root, "etc/idleleo/conf/xray/config.json")
    with open(config_path, "wb") as handle:
        handle.write(config)
    os.chmod(config_path, 0o600)
    metadata = {
        "schemaVersion": 1,
        "activeEngine": "xray",
        "role": "node",
        "tls": "Reality",
        "transport": "raw",
        "runtimeConfigPath": "etc/idleleo/conf/xray/config.json",
        "runtimeSha256": hashlib.sha256(config).hexdigest(),
        "ownedResources": [],
        "updatedAt": "2026-12-17T00:00:00Z",
        "install": {"port": 443},
    }
    with open(os.path.join(root, "etc/idleleo/v1/metadata.json"), "w", encoding="utf-8") as handle:
        json.dump(metadata, handle)
    with open(os.path.join(root, ".idleleo-phase01-sandbox"), "w", encoding="utf-8") as handle:
        handle.write("I_ACCEPT_DISPOSABLE_SANDBOX\n")


def run_command(binary: str, root: str, lang: str, command: list[str]) -> dict:
    before = snapshot(root)
    proc = subprocess.run(
        [binary, "--root", root, "--lang", lang] + command,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
        env=dict(os.environ, HOME=root, LC_ALL="C", LANG="C", TERM="dumb", NO_COLOR="1"),
    )
    after = snapshot(root)
    sanitize = lambda value: value.decode("utf-8", "replace").replace(root, "<sandbox-root>")
    return {
        "kind": "noninteractive-human-cli",
        "lang": lang,
        "argv": [os.path.basename(binary), "--root", "<sandbox-root>", "--lang", lang] + [
            item.replace(root, "<sandbox-root>") for item in command
        ],
        "rc": proc.returncode,
        "stdout": sanitize(proc.stdout),
        "stderr": sanitize(proc.stderr),
        "beforeSha256": snapshot_digest(before),
        "afterSha256": snapshot_digest(after),
        "changedPaths": changed_paths(before, after),
    }


class Terminal:
    def __init__(self, binary: str, root: str, lang: str):
        argv = [binary, "--root", root, "--lang", lang]
        self.argv = argv
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        self.pid = os.fork()
        if self.pid == 0:
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            os.dup2(slave, 0)
            os.dup2(slave, 1)
            os.dup2(slave, 2)
            os.close(self.master)
            os.close(slave)
            os.chdir(root)
            env = dict(os.environ, HOME=root, TERM="xterm-256color", LC_ALL="C", LANG="C")
            env.pop("NO_COLOR", None)
            os.execve(binary, argv, env)
        os.close(slave)
        self.raw = bytearray()
        self.screen = pyte.Screen(80, 24)
        self.stream = pyte.Stream(self.screen)
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    @property
    def text(self) -> str:
        return "\n".join(self.screen.display)

    def read_once(self, timeout: float = 0.1) -> None:
        ready, _, _ = select.select([self.master], [], [], timeout)
        if not ready:
            return
        try:
            chunk = os.read(self.master, 65536)
        except OSError:
            chunk = b""
        if chunk:
            self.raw.extend(chunk)
            text = self.decoder.decode(chunk)
            # pyte stops at a zero-width joiner and drops the rest of a Persian
            # word. Keep the original bytes in raw, but reproduce the zero-width
            # cell behavior used by the existing Round147 renderer.
            for zero_width in ("\u200c", "\u200d", "\u200b"):
                text = text.replace(zero_width, "")
            self.stream.feed(text)

    def settle(self, duration: float = 0.12) -> None:
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            self.read_once()

    def send(self, value: str) -> None:
        os.write(self.master, value.encode() + b"\r")
        self.settle()

    def wait(self, marker: str, timeout: float = 15.0) -> None:
        deadline = time.monotonic() + timeout
        expected = semantic_text(marker)
        while expected not in semantic_text(self.text):
            if time.monotonic() >= deadline:
                raise AssertionError(f"marker {marker!r} not found; screen={self.text!r}")
            self.read_once()

    def close(self, timeout: float = 15.0) -> int:
        deadline = time.monotonic() + timeout
        status = None
        while time.monotonic() < deadline:
            self.read_once(0.05)
            done, raw_status = os.waitpid(self.pid, os.WNOHANG)
            if done:
                status = raw_status
                break
        if status is None:
            os.kill(self.pid, 9)
            os.waitpid(self.pid, 0)
            raise AssertionError(f"process did not exit; screen={self.text!r}")
        os.close(self.master)
        if os.WIFSIGNALED(status):
            return 128 + os.WTERMSIG(status)
        return os.WEXITSTATUS(status)

    def abort(self) -> None:
        try:
            os.kill(self.pid, 9)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass
        os.close(self.master)


def run_pty(binary: str, root: str, lang: str, case: dict, out: str) -> dict:
    pty_dir = os.path.join(out, "pty")
    os.makedirs(pty_dir, exist_ok=True)
    stem = f"{lang}-{case['name']}"
    raw_path = os.path.join(pty_dir, stem + ".pty.log")
    screen_path = os.path.join(pty_dir, stem + ".screen.log")
    before = snapshot(root)
    terminal = Terminal(binary, root, lang)
    try:
        for value in case["inputs"]:
            terminal.send(value)
        terminal.wait(case["marker"])
        target_screen = terminal.text.replace(root, "<sandbox-root>")
        with open(screen_path, "w", encoding="utf-8") as handle:
            handle.write(target_screen + "\n")
        for value in case["finish"]:
            terminal.send(value)
        rc = terminal.close()
    except Exception:
        with open(raw_path, "wb") as handle:
            handle.write(terminal.raw)
        terminal.abort()
        raise
    after = snapshot(root)
    sanitized_raw = bytes(terminal.raw).replace(root.encode(), b"<sandbox-root>")
    with open(raw_path, "wb") as handle:
        handle.write(sanitized_raw)
    return {
        "kind": "real-pty-default-menu-page",
        "name": case["name"],
        "lang": lang,
        "argv": [os.path.basename(binary), "--root", "<sandbox-root>", "--lang", lang],
        "columns": 80,
        "rows": 24,
        "term": "xterm-256color",
        "noColor": False,
        "inputs": case["inputs"],
        "finishInputs": case["finish"],
        "rc": rc,
        "targetScreen": target_screen,
        "rawLog": "pty/" + stem + ".pty.log",
        "rawLogSha256": hashlib.sha256(sanitized_raw).hexdigest(),
        "screenLog": "pty/" + stem + ".screen.log",
        "beforeSha256": snapshot_digest(before),
        "afterSha256": snapshot_digest(after),
        "changedPaths": changed_paths(before, after),
    }


def make_archive(root: str, archive: str) -> None:
    """Build a deterministic one-file fixture without running backup create."""
    rel = "etc/idleleo/conf/xray/config.json"
    with open(os.path.join(root, rel), "rb") as handle:
        body = handle.read()
    entry = {
        "path": rel,
        "mode": 0o600,
        "size": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }
    manifest = {
        "schemaVersion": 1,
        "createdAt": "2026-12-17T00:00:00Z",
        "includeGeodata": False,
        "sourceArch": "amd64",
        "sourceVersion": "round149-synthetic-read-only-fixture",
        "managedResources": [
            "etc/idleleo/conf", "etc/idleleo/cert", "etc/idleleo/v1",
            "etc/idleleo/info", "etc/idleleo/alerts",
        ],
        "restoreLimits": [],
        "entries": [entry],
    }

    def add_bytes(tar: tarfile.TarFile, name: str, value: bytes, mode: int) -> None:
        info = tarfile.TarInfo(name)
        info.size = len(value)
        info.mode = mode
        info.mtime = 0
        tar.addfile(info, io.BytesIO(value))

    with open(archive, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                add_bytes(tar, rel, body, 0o600)
                manifest_body = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
                add_bytes(tar, "manifest.json", manifest_body, 0o600)
    os.chmod(archive, 0o600)


def semantic_text(value: str) -> str:
    """Ignore presentation whitespace/punctuation while retaining all scripts."""
    return "".join(char for char in value if unicodedata.category(char)[0] in {"L", "N"})


def semantic_failures(output: str, markers: dict[str, str]) -> dict[str, str]:
    normalized = semantic_text(output)
    return {name: marker for name, marker in markers.items() if semantic_text(marker) not in normalized}


LANGS = ["zh", "en", "fr", "fa", "ru", "ko"]
CLI_CASES = [
    {
        "name": "doctor", "command": ["doctor"], "rc": 0,
        "expectKeys": [
            "cli.doctor.check.layoutPresent", "cli.doctor.check.runtimeParsesNoValidator",
            "cli.doctor.limitationsTitle", "cli.doctor.limitation.external",
        ],
        "classification": "localized-human-report; status labels/details/summary fields remain stable machine data",
    },
    {
        "name": "service-status", "command": ["service", "status"], "rc": 2,
        "literalMarkers": ["service commands operate on the real system only (--root must be /)"],
        "classification": "STABLE_ENGLISH_PRODUCT_SAFETY_ERROR; localized menu summary checked separately",
    },
    {
        "name": "update-status", "command": ["update", "status"], "rc": 0,
        "literalMarkers": ["configured=false channel= manifest=", "installPath= current= sha256= appliedAt="],
        "classification": "stable CLI key=value fields; localized menu status checked separately",
    },
    {
        "name": "update-check", "command": ["update", "check"], "rc": 3,
        "literalMarkers": ["no Go release channel configured; run `idleleo update configure --manifest-url URL`"],
        "classification": "pinned legacy CLI error contract; localized menu reason checked separately",
    },
    {
        "name": "stats", "command": ["stats"], "rc": 3,
        "expectKeys": ["cli.stats.nolisten"],
        "classification": "localized human error summary; stats/api.listen is a stable field",
    },
    {
        "name": "logs", "command": ["xray", "logs", "show", "--kind", "access"], "rc": 1,
        "expectPrefixKeys": ["operation_failed"],
        "literalMarkers": ["no such file or directory"],
        "classification": "localized envelope plus original filesystem diagnostic",
    },
    {
        "name": "backup-verify", "command": ["backup", "verify", "--archive", "<archive>"], "rc": 0,
        "literalMarkers": ["files=1 createdAt=2026-12-17T00:00:00Z geodata=false"],
        "classification": "stable CLI archive fields; localized menu verification checked separately",
    },
    {
        "name": "restore-dry-run", "command": ["backup", "restore", "--dry-run", "--archive", "<archive>"], "rc": 0,
        "literalMarkers": ["unchanged etc/idleleo/conf/xray/config.json", "dry-run: files=1 archive="],
        "classification": "stable dry-run action/path/fields; no restore confirmation or mutation",
    },
    {
        "name": "backup-recover-dry-run", "command": ["backup", "recover", "--dry-run"], "rc": 0,
        "literalMarkers": ["recover action=none state= converged=true"],
        "classification": "stable recovery fields; localized menu no-op result checked separately",
    },
]
PTY_CASES = [
    {"name": "doctor", "inputs": ["5", "3"], "finish": ["0", "0", "0"],
     "markerKey": "menu.doctor.overallWarning", "expectKeys": ["menu.doctor.title", "menu.doctor.overallWarning"]},
    {"name": "service-status", "inputs": ["5", "7"], "finish": ["0", "0", "0"],
     "markerKey": "menu.service.statusUnavailable", "expectKeys": ["menu.action.services", "menu.service.statusUnavailable"],
     "classification": "localized safety summary plus first-party stable English ErrRealRootOnly detail; not a third-party diagnostic or complete localization claim"},
    {"name": "update-status", "inputs": ["6", "1", "1"], "finish": ["0", "0", "0", "0"],
     "markerKey": "menu.update.status.notConfigured", "expectKeys": ["menu.action.updateStatus", "menu.update.status.notConfigured"]},
    {"name": "update-check", "inputs": ["6", "1", "2"], "finish": ["0", "0", "0", "0"],
     "markerKey": "menu.update.status.notConfigured", "expectKeys": ["menu.update.error", "menu.update.status.notConfigured"]},
    {"name": "stats", "inputs": ["5", "4"], "finish": ["0", "0", "0"],
     "markerKey": "menu.stats.unavailable", "expectKeys": ["menu.action.stats", "menu.stats.unavailable"]},
    {"name": "logs-missing", "inputs": ["5", "5", "1"], "finish": ["0", "0", "0"],
     "markerKey": "menu.logs.missing", "expectKeys": ["menu.action.logs", "menu.logs.missing"]},
    {"name": "backup-verify", "inputs": ["6", "3", "2", "1"], "finish": ["0", "0", "0", "0"],
     "markerKey": "menu.maintenance.verify.ok", "expectKeys": ["menu.action.backupVerify", "menu.maintenance.verify.ok"]},
    {"name": "restore-preview-cancel", "inputs": ["6", "3", "3", "1"], "finish": ["0", "0", "0", "0"],
     "markerKey": "menu.restore.preview", "expectKeys": ["menu.action.backupRestore", "menu.restore.preview", "menu.restore.impactSandbox"]},
    {"name": "backup-recover-none", "inputs": ["6", "3", "4"], "finish": ["0", "0", "0", "0"],
     "markerKey": "menu.maintenance.recover.none", "expectKeys": ["menu.maintenance.recover.title", "menu.maintenance.recover.none"]},
]


def translated_markers(catalog: dict, lang: str, case: dict) -> dict[str, str]:
    messages = catalog["messages"]
    markers = {
        key: messages[key]["translations"][lang]
        for key in case.get("expectKeys", [])
    }
    for key in case.get("expectPrefixKeys", []):
        markers[key + ":prefix"] = messages[key]["translations"][lang].split("%", 1)[0]
    for index, marker in enumerate(case.get("literalMarkers", []), 1):
        markers[f"stable-literal-{index}"] = marker
    return markers


def evaluate_record(record: dict, case: dict, catalog: dict) -> dict:
    output = record.get("targetScreen", record["stdout"] + record["stderr"] if "stdout" in record else "")
    markers = translated_markers(catalog, record["lang"], case)
    failures = semantic_failures(output, markers)
    record.update({
        "expectedRc": case.get("rc", 0),
        "semanticClassification": case.get("classification", "localized default menu result; raw records/fields are not translated"),
        "semanticMarkers": markers,
        "semanticFailures": failures,
    })
    record["pass"] = (
        record["rc"] == record["expectedRc"] and not failures and not record["changedPaths"]
        and record["beforeSha256"] == record["afterSha256"]
    )
    return record


def message_inventory(catalog: dict, languages: list[str]) -> dict:
    usage = {}
    for case in CLI_CASES + PTY_CASES:
        for key in case.get("expectKeys", []) + case.get("expectPrefixKeys", []):
            usage.setdefault(key, set()).add(case["name"])
    translated = []
    for key, names in sorted(usage.items()):
        message = catalog["messages"][key]
        translated.append({
            "key": key,
            "meaning": message["source"],
            "context": message["context"],
            "usedBy": sorted(names),
            "translations": {lang: message["translations"][lang] for lang in languages},
            "class": "MUST_TRANSLATE_HUMAN_SUMMARY",
        })
    stable = [{
        "case": case["name"],
        "class": case["classification"],
        "markers": case.get("literalMarkers", []),
    } for case in CLI_CASES if case.get("literalMarkers")]
    return {
        "scope": "messages actually encountered by this default-output matrix, not a claim to enumerate every product message",
        "translated": translated,
        "stableContractsAndDiagnostics": stable,
        "dynamicDataPolicy": "JSON, flags, URIs, stable key=value fields, paths, status tokens, log records and original third-party/OS diagnostics remain untranslated; surrounding human summaries must translate.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True)
    parser.add_argument("--work", required=True, help="new disposable parent directory; must not exist")
    parser.add_argument("--out", required=True, help="new evidence directory; must not exist")
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--catalog", default="internal/i18n/catalog.json")
    parser.add_argument("--langs", default=",".join(LANGS), help="comma-separated debug subset; default all six")
    args = parser.parse_args()
    languages = args.langs.split(",")
    if any(lang not in LANGS for lang in languages):
        raise SystemExit("unsupported language subset")
    if os.path.exists(args.work) or os.path.exists(args.out):
        raise SystemExit("refusing to reuse an existing work or output directory")
    os.makedirs(args.work)
    os.makedirs(args.out)
    with open(args.catalog, encoding="utf-8") as handle:
        catalog = json.load(handle)
    root = os.path.join(args.work, "root")
    make_root(root)
    archive = os.path.join(root, "etc/idleleo/backup/fixture.tar.gz")
    make_archive(root, archive)
    initial = snapshot(root)
    records = []
    for lang in languages:
        for case in CLI_CASES:
            command = [archive if value == "<archive>" else value for value in case["command"]]
            record = run_command(args.bin, root, lang, command)
            record["name"] = case["name"]
            records.append(evaluate_record(record, case, catalog))
        for case in PTY_CASES:
            runtime_case = dict(case)
            runtime_case["marker"] = catalog["messages"][case["markerKey"]]["translations"][lang]
            record = run_pty(args.bin, root, lang, runtime_case, args.out)
            records.append(evaluate_record(record, case, catalog))
    final = snapshot(root)
    failures = [f"{r['lang']}:{r['kind']}:{r['name']}" for r in records if not r["pass"]]
    with open(args.bin, "rb") as handle:
        binary_sha = hashlib.sha256(handle.read()).hexdigest()
    with open(archive, "rb") as handle:
        archive_sha = hashlib.sha256(handle.read()).hexdigest()
    matrix = {
        "schemaVersion": 1,
        "kind": "real-current-binary-default-human-output-and-real-pty-semantic-matrix",
        "sourceHead": args.source_head,
        "binarySha256": binary_sha,
        "environment": {
            "platform": platform.platform(), "python": platform.python_version(), "uid": os.getuid(),
            "pyte": "0.8.2", "columns": 80, "rows": 24,
            "docker": "unavailable", "systemd": "not contacted", "root": "disposable synthetic managed tree",
        },
        "scope": {
            "languages": languages,
            "noninteractiveCasesPerLanguage": len(CLI_CASES),
            "ptyCasesPerLanguage": len(PTY_CASES),
            "businessTransactions": "NOT_RUN",
            "realSystemdState": "NOT_RUN",
            "clientDataPlane": "NOT_RUN",
            "healthyInstalledNodeOutput": "NOT_RUN; this is a synthetic config/archive fixture with missing stats API/log/geodata",
            "writes": "backup create/configure/apply/service lifecycle/real restore/recover were not executed; restore/recover stopped at dry-run or preview",
        },
        "messageInventory": message_inventory(catalog, languages),
        "archiveFixture": {
            "path": "<sandbox-root>/etc/idleleo/backup/fixture.tar.gz",
            "sha256": archive_sha,
            "kind": "hand-built deterministic one-file valid archive; backup create NOT_RUN; not a real node backup",
        },
        "rootBefore": initial,
        "rootAfter": final,
        "rootChangedPaths": changed_paths(initial, final),
        "records": records,
        "summary": {
            "records": len(records), "passed": len(records) - len(failures), "failed": len(failures),
            "failures": failures,
            "localizedSemanticAssertions": sum(len(r["semanticMarkers"]) for r in records if r["kind"] == "real-pty-default-menu-page"),
            "zeroWriteRecords": sum(not r["changedPaths"] for r in records),
        },
        "release": {"goal": "NO_GO / OPEN", "releaseAuthorized": "NO", "ownerVisualAcceptance": "NOT_GRANTED"},
    }
    output_path = os.path.join(args.out, "dynamic-output-matrix.json")
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(matrix, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(json.dumps({"records": len(records), "failures": failures, "rootChangedPaths": matrix["rootChangedPaths"]}, ensure_ascii=False))
    return 1 if failures or matrix["rootChangedPaths"] else 0


if __name__ == "__main__":
    sys.exit(main())
