#!/usr/bin/env python3
"""Exercise language preferences through the real CLI and real PTYs.

The fixture roots are disposable directories created by this script. The only
permitted write is the language preference inside each root; Xray, Nginx and
systemd are neither installed nor contacted. This is preference/UI evidence,
not business transaction evidence.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time

ESC = chr(27)
ANSI_RE = re.compile(ESC + r"\[[0-?]*[ -/]*[@-~]")
LOCALES = {
    "en": "en_US.UTF-8",
    "fr": "fr_FR.UTF-8",
    "fa": "fa_IR.UTF-8",
    "ru": "ru_RU.UTF-8",
    "ko": "ko_KR.UTF-8",
}
HOME_MARKERS = {
    "zh": "节点与分享",
    "en": "Nodes and sharing",
    "fr": "Nœuds et partage",
    "fa": "گره‌ها و اشتراک",
    "ru": "Узлы и ссылки",
    "ko": "노드 및 공유",
}
SAVED_MARKERS = {
    "zh": "已保存语言偏好。",
    "en": "Language preference saved.",
}
TEMPORARY_MARKERS = {"ko": "이번 세션에만"}


def preference_bytes(lang: str) -> bytes:
    locale = LOCALES[lang]
    return f"LANG={locale}\nLC_MESSAGES={locale}\n".encode()


def snapshot(root: str) -> dict:
    records = {}
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            stat = os.lstat(path)
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, "rb") as handle:
                    digest = hashlib.sha256(handle.read()).hexdigest()
            else:
                digest = "symlink:" + os.readlink(path) if os.path.islink(path) else "other"
            records[rel] = {
                "sha256": digest,
                "mode": oct(stat.st_mode & 0o7777),
                "uid": stat.st_uid,
                "gid": stat.st_gid,
            }
    return records


def changed_paths(before: dict, after: dict) -> list:
    return sorted(key for key in set(before) | set(after) if before.get(key) != after.get(key))


def preference_state(root: str) -> dict:
    path = os.path.join(root, "etc/idleleo/language.conf")
    if not os.path.exists(path):
        return {"exists": False, "sha256": None, "content": None, "mode": None, "uid": None, "gid": None}
    raw = open(path, "rb").read()
    stat = os.stat(path)
    return {
        "exists": True,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "content": raw.decode("utf-8", "replace"),
        "mode": oct(stat.st_mode & 0o7777),
        "uid": stat.st_uid,
        "gid": stat.st_gid,
    }


class Terminal:
    def __init__(self, binary: str, root: str, log_path: str, explicit_lang: str | None = None):
        argv = [binary, "--root", root]
        if explicit_lang is not None:
            argv += ["--lang", explicit_lang]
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
        self.log_path = log_path

    @property
    def text(self) -> str:
        return ANSI_RE.sub("", self.raw.decode("utf-8", "replace"))

    def wait(self, marker: str, timeout: float = 12.0) -> None:
        deadline = time.monotonic() + timeout
        while marker not in self.text:
            if time.monotonic() >= deadline:
                raise AssertionError(f"marker {marker!r} not found; tail={self.text[-1200:]!r}")
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(self.master, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    raise AssertionError(f"terminal closed before {marker!r}; tail={self.text[-1200:]!r}")
                self.raw.extend(chunk)

    def send(self, value: str) -> None:
        os.write(self.master, value.encode() + b"\r")

    def close(self, timeout: float = 12.0) -> int:
        deadline = time.monotonic() + timeout
        status = None
        while time.monotonic() < deadline:
            ready, _, _ = select.select([self.master], [], [], 0.05)
            if ready:
                try:
                    self.raw.extend(os.read(self.master, 65536))
                except OSError:
                    pass
            done, raw = os.waitpid(self.pid, os.WNOHANG)
            if done:
                status = raw
                break
        if status is None:
            os.kill(self.pid, 9)
            os.waitpid(self.pid, 0)
            raise AssertionError(f"process did not exit; tail={self.text[-1200:]!r}")
        os.close(self.master)
        with open(self.log_path, "wb") as handle:
            handle.write(self.raw)
        if os.WIFSIGNALED(status):
            return 128 + os.WTERMSIG(status)
        return os.WEXITSTATUS(status)


def language_show(binary: str, root: str) -> dict:
    proc = subprocess.run(
        [binary, "--root", root, "language", "show"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=10,
        env=dict(os.environ, LC_ALL="C", LANG="C"),
    )
    return {
        "rc": proc.returncode,
        "stdout": proc.stdout.decode("utf-8", "replace"),
        "stderr": proc.stderr.decode("utf-8", "replace"),
    }


def new_root(work: str, name: str, preference: bytes | None = None) -> str:
    root = os.path.join(work, name)
    os.makedirs(os.path.join(root, "etc/idleleo"), exist_ok=False)
    with open(os.path.join(root, ".idleleo-phase01-sandbox"), "w") as handle:
        handle.write("I_ACCEPT_DISPOSABLE_SANDBOX\n")
    os.makedirs(os.path.join(root, "etc/idleleo/v1"))
    os.makedirs(os.path.join(root, "etc/idleleo/conf/xray"))
    config = json.dumps({"inbounds": [], "outbounds": [{"protocol": "freedom", "tag": "direct"}]},
                        separators=(",", ":")).encode()
    with open(os.path.join(root, "etc/idleleo/conf/xray/config.json"), "wb") as handle:
        handle.write(config)
    metadata = {
        "schemaVersion": 1,
        "activeEngine": "xray",
        "role": "node",
        "tls": "Reality",
        "transport": "raw",
        "runtimeConfigPath": "etc/idleleo/conf/xray/config.json",
        "runtimeSha256": hashlib.sha256(config).hexdigest(),
        "ownedResources": [],
        "updatedAt": "2026-11-29T00:00:00Z",
        "install": {"port": 443},
    }
    with open(os.path.join(root, "etc/idleleo/v1/metadata.json"), "w") as handle:
        json.dump(metadata, handle)
    if preference is not None:
        with open(os.path.join(root, "etc/idleleo/language.conf"), "wb") as handle:
            handle.write(preference)
    return root


def run_session(binary: str, root: str, out: str, name: str, actions: list, explicit_lang: str | None = None) -> dict:
    before = snapshot(root)
    log = os.path.join(out, "pty", name + ".pty.log")
    terminal = Terminal(binary, root, log, explicit_lang)
    observations = []
    try:
        for action in actions:
            if "wait" in action:
                terminal.wait(action["wait"])
                observations.append({"type": "marker", "value": action["wait"], "found": True})
            else:
                terminal.send(action["send"])
                observations.append({"type": "input", "value": action["send"]})
        rc = terminal.close()
    except Exception:
        with open(log, "wb") as handle:
            handle.write(terminal.raw)
        try:
            os.kill(terminal.pid, 9)
        except ProcessLookupError:
            pass
        raise
    after = snapshot(root)
    return {
        "argv": [os.path.basename(terminal.argv[0])] + ["<sandbox-root>" if item == root else item for item in terminal.argv[1:]],
        "explicitLang": explicit_lang,
        "columns": 80,
        "rows": 24,
        "term": "xterm-256color",
        "noColor": False,
        "rc": rc,
        "observations": observations,
        "changedPaths": changed_paths(before, after),
        "rootBefore": before,
        "rootAfter": after,
        "log": "pty/" + os.path.basename(log),
        "logSha256": hashlib.sha256(open(log, "rb").read()).hexdigest(),
    }


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--work", required=True, help="new disposable parent directory; must not exist")
    parser.add_argument("--out", required=True)
    parser.add_argument("--source-head", required=True)
    args = parser.parse_args()
    if os.path.exists(args.work):
        raise SystemExit("refusing to reuse an existing work directory")
    os.makedirs(args.work)
    os.makedirs(os.path.join(args.out, "pty"), exist_ok=True)
    binary_sha = hashlib.sha256(open(args.bin, "rb").read()).hexdigest()
    cases = []

    def record(name: str, category: str, root: str, sessions: list, expected_before: dict, expected_show: str,
               expected_preference: dict) -> None:
        after = preference_state(root)
        show = language_show(args.bin, root)
        changed = sorted({path for session in sessions for path in session["changedPaths"]})
        require(all(session["rc"] == 0 for session in sessions), name + ": nonzero session rc")
        require(show["rc"] == 0 and show["stdout"] == expected_show + "\n" and show["stderr"] == "", name + ": language show mismatch")
        require(after == expected_preference, f"{name}: preference mismatch: {after!r} != {expected_preference!r}")
        unexpected = [path for path in changed if path != "etc/idleleo/language.conf"]
        require(not unexpected, name + ": unexpected writes " + repr(unexpected))
        case = {
            "name": name,
            "category": category,
            "verdict": "PASS",
            "scope": "real CLI process and PTY; disposable synthetic root; no services or business transaction",
            "preferenceBefore": expected_before,
            "preferenceAfter": after,
            "languageShow": show,
            "sessions": sessions,
            "changedPaths": changed,
        }
        cases.append(case)
        print(f"{name:<34} PASS rc={[s['rc'] for s in sessions]} show={expected_show} writes={changed}")

    # Same-process repaint plus persistence across a new process.
    root = new_root(args.work, "session-persist")
    before = preference_state(root)
    first = run_session(args.bin, root, args.out, "session-persist-1", [
        {"wait": HOME_MARKERS["zh"]}, {"send": "l"}, {"wait": "English"}, {"send": "2"},
        {"wait": SAVED_MARKERS["en"]}, {"wait": "0  Back"}, {"send": "0"},
        {"wait": HOME_MARKERS["en"]}, {"send": "0"},
    ])
    expected = preference_state(root)
    require(expected["content"] == preference_bytes("en").decode(), "English preference was not persisted exactly")
    second = run_session(args.bin, root, args.out, "session-persist-2", [
        {"wait": HOME_MARKERS["en"]}, {"send": "0"},
    ])
    record("session-switch-and-restart", "session+ persistence", root, [first, second], before, "en", expected)

    # An explicit --lang makes even the interactive picker session-only.
    root = new_root(args.work, "explicit-override", preference_bytes("en"))
    before = preference_state(root)
    first = run_session(args.bin, root, args.out, "explicit-override-1", [
        {"wait": HOME_MARKERS["fr"]}, {"send": "l"}, {"wait": "English"}, {"send": "6"},
        {"wait": TEMPORARY_MARKERS["ko"]}, {"send": "0"}, {"wait": HOME_MARKERS["ko"]}, {"send": "0"},
    ], explicit_lang="fr")
    require(preference_state(root) == before, "--lang interactive choice changed the stored preference")
    second = run_session(args.bin, root, args.out, "explicit-override-2", [
        {"wait": HOME_MARKERS["en"]}, {"send": "0"},
    ])
    record("explicit-lang-session-only", "--lang override", root, [first, second], before, "en", before)

    # Existing Bash-compatible preference files govern fresh real processes.
    for lang in ("en", "fr", "fa", "ru", "ko"):
        root = new_root(args.work, "legacy-" + lang, preference_bytes(lang))
        before = preference_state(root)
        session = run_session(args.bin, root, args.out, "legacy-" + lang, [
            {"wait": HOME_MARKERS[lang]}, {"send": "0"},
        ])
        record("legacy-language-conf-" + lang, "legacy preference", root, [session], before, lang, before)

    # Chinese is the file-less default.
    root = new_root(args.work, "legacy-zh")
    before = preference_state(root)
    session = run_session(args.bin, root, args.out, "legacy-zh", [
        {"wait": HOME_MARKERS["zh"]}, {"send": "0"},
    ])
    record("legacy-default-zh", "legacy default", root, [session], before, "zh", before)

    invalid = {
        "mismatched": b"LANG=en_US.UTF-8\nLC_MESSAGES=fr_FR.UTF-8\n",
        "unsupported": b"LANG=de_DE.UTF-8\nLC_MESSAGES=de_DE.UTF-8\n",
        "unknown-key": b"LANG=en_US.UTF-8\nLC_MESSAGES=en_US.UTF-8\nUNKNOWN=x\n",
        "shell-data": b"LANG=$(touch should-not-run)\nLC_MESSAGES=en_US.UTF-8\n",
        "duplicate-key": b"LANG=en_US.UTF-8\nLANG=en_US.UTF-8\nLC_MESSAGES=en_US.UTF-8\n",
    }
    for name, raw in invalid.items():
        root = new_root(args.work, "invalid-" + name, raw)
        before = preference_state(root)
        session = run_session(args.bin, root, args.out, "invalid-" + name, [
            {"wait": HOME_MARKERS["zh"]}, {"send": "0"},
        ])
        require(not os.path.exists(os.path.join(root, "should-not-run")), "preference data was executed")
        record("invalid-" + name, "invalid preference fallback", root, [session], before, "zh", before)

    # Selecting Chinese removes the non-default preference and survives restart.
    root = new_root(args.work, "reset-zh", preference_bytes("en"))
    before = preference_state(root)
    first = run_session(args.bin, root, args.out, "reset-zh-1", [
        {"wait": HOME_MARKERS["en"]}, {"send": "l"}, {"wait": "English"}, {"send": "1"},
        {"wait": SAVED_MARKERS["zh"]}, {"send": "0"}, {"wait": HOME_MARKERS["zh"]}, {"send": "0"},
    ])
    expected = preference_state(root)
    require(not expected["exists"], "selecting zh did not remove language.conf")
    second = run_session(args.bin, root, args.out, "reset-zh-2", [
        {"wait": HOME_MARKERS["zh"]}, {"send": "0"},
    ])
    record("reset-default-zh", "default reset", root, [first, second], before, "zh", expected)

    report = {
        "kind": "round149-p1c-language-preference-real-process-matrix",
        "sourceHead": args.source_head,
        "binarySha256": binary_sha,
        "goVersion": "go1.27.4 linux/amd64",
        "environment": "Linux x86_64, uid 1000, no Docker/root/systemd; isolated synthetic roots",
        "services": "not installed and not started; no Xray/Nginx/systemd operations",
        "clientDataPlane": "NOT_RUN",
        "businessTransactions": "NOT_RUN",
        "cases": cases,
        "summary": {
            "total": len(cases),
            "passed": len(cases),
            "failed": 0,
            "skipped": 0,
            "ptySessions": sum(len(case["sessions"]) for case in cases),
        },
    }
    with open(os.path.join(args.out, "language-preference-matrix.json"), "w") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(f"summary: {len(cases)}/{len(cases)} PASS; {report['summary']['ptySessions']} real PTY sessions; business transactions NOT_RUN")
    return 0


if __name__ == "__main__":
    sys.exit(main())
