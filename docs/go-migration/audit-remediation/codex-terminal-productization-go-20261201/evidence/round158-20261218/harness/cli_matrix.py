#!/usr/bin/env python3
"""Non-interactive and default human-output matrix for round158.

Two independent parts, both against the current binary and a disposable root
produced by the product's own install path:

  P2  non-interactive contract: stdin=/dev/null, pipe, stdin/stdout redirect,
      `--json` with an empty-but-open stdin, and `--json` on a command whose
      local state is missing. Asserts no menu is entered, nothing hangs, ANSI
      stays out, JSON stays parseable and stdout/stderr stay separated.

  P3  default human output for doctor / service / update / stats / logs in six
      languages. Each row records whether the visible text is actually
      localized or a deliberately stable machine/raw payload, plus the sandbox
      or emulation boundary that limits it.

Run through run_matrix.sh inside `unshare -rm` with a tmpfs on /var/log.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ESC = chr(27)
ANSI = re.compile(ESC + r"\[[0-9;?]*[A-Za-z]|" + ESC + r"\][^\x07]*\x07|" + ESC + r"[()][A-Za-z0-9]")
SIX = ["zh", "en", "fr", "fa", "ru", "ko"]
FIXTURE_LINES = [
    "2026/12/18 06:00:00 [Info] round158 fixture access line 1",
    "2026/12/18 06:00:01 [Info] round158 fixture access line 2",
]


def load_catalog(repo):
    with open(os.path.join(repo, "internal/i18n/catalog.json"), encoding="utf-8") as fh:
        return json.load(fh)["messages"]


def t(messages, lang, key, *args):
    msg = messages[key]["translations"][lang].strip()
    return msg % args if args else msg


def no_ansi(text):
    return not ANSI.search(text)


def run(argv, stdin_mode, payload=b"", timeout=60):
    """Return (rc, stdout, stderr, timed_out)."""
    if stdin_mode == "devnull":
        stdin = subprocess.DEVNULL
    elif stdin_mode == "pipe":
        stdin = subprocess.PIPE
    elif stdin_mode == "file":
        stdin = open(payload, "rb")
    elif stdin_mode == "open":
        stdin = subprocess.PIPE
    else:
        raise AssertionError(stdin_mode)
    proc = subprocess.Popen(argv, stdin=stdin,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    started = time.time()
    try:
        if stdin_mode == "pipe":
            out, err = proc.communicate(input=payload, timeout=timeout)
        elif stdin_mode == "open":
            proc.wait(timeout=timeout)
            out, err = proc.communicate(timeout=5)
        else:
            out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), False
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        return None, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), True
    finally:
        if stdin_mode == "file":
            stdin.close()
        _ = started


def verdict_of(assertions):
    return "PASS" if all(a["ok"] for a in assertions) else "FAIL"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--only", default="")
    args = ap.parse_args()

    messages = load_catalog(args.repo)
    os.makedirs(args.evidence, exist_ok=True)

    root = os.path.join(args.work, "templates", "ws2")
    root_logs = os.path.join(args.work, "roots", "ws2-logs")
    root_nologs = os.path.join(args.work, "roots", "ws2-nologs")
    for path in (root_logs, root_nologs):
        shutil.rmtree(path, ignore_errors=True)
        shutil.copytree(root, path, symlinks=True)
    os.makedirs(os.path.join(root_logs, "var/log/xray"), exist_ok=True)
    with open(os.path.join(root_logs, "var/log/xray/access.log"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(FIXTURE_LINES) + "\n")

    base_env = dict(os.environ)
    base_env["TERM"] = "xterm-256color"
    base_env.pop("NO_COLOR", None)

    def invoke(argv, stdin_mode, payload=b"", timeout=60):
        old = dict(os.environ)
        os.environ.clear()
        os.environ.update(base_env)
        try:
            return run(argv, stdin_mode, payload, timeout)
        finally:
            os.environ.clear()
            os.environ.update(old)

    part2 = []
    part3 = []

    if not args.only or args.only == "P2":
        pipe_payload = b"2\na\nr158-pipe-user\n1\n"
        direct_file = os.path.join(args.work, "logs", "round158-redirect-input.txt")
        with open(direct_file, "wb") as fh:
            fh.write(pipe_payload)

        for lang in SIX:
            ntty = t(messages, lang, "no_tty")
            menu_prompt = t(messages, lang, "menu.prompt")
            cases = [
                {"id": "p2-devnull-%s" % lang, "kind": "devnull",
                 "argv": [args.binary, "--lang", lang], "stdin": "devnull", "payload": b"",
                 "expected_rc": 2, "expect_json": False},
                {"id": "p2-pipe-%s" % lang, "kind": "pipe",
                 "argv": [args.binary, "--lang", lang], "stdin": "pipe", "payload": pipe_payload,
                 "expected_rc": 2, "expect_json": False},
                {"id": "p2-redirect-%s" % lang, "kind": "redirect",
                 "argv": [args.binary, "--lang", lang], "stdin": "file", "payload": direct_file,
                 "expected_rc": 2, "expect_json": False},
                {"id": "p2-json-doctor-%s" % lang, "kind": "json",
                 "argv": [args.binary, "--lang", lang, "--root", root_logs, "doctor", "--json"],
                 "stdin": "devnull", "payload": b"", "expected_rc": 0, "expect_json": True},
                {"id": "p2-json-open-stdin-%s" % lang, "kind": "json-open-stdin",
                 "argv": [args.binary, "--lang", lang, "--root", root_logs, "doctor", "--json"],
                 "stdin": "open", "payload": b"", "expected_rc": 0, "expect_json": True},
                {"id": "p2-json-stats-%s" % lang, "kind": "json-stats",
                 "argv": [args.binary, "--lang", lang, "--root", root_logs, "stats", "--json"],
                 "stdin": "devnull", "payload": b"", "expected_rc": 3, "expect_json": False},
            ]
            for case in cases:
                rc, out, err, timed_out = invoke(case["argv"], case["stdin"], case["payload"])
                assertions = [
                    {"name": "process exited before timeout", "ok": not timed_out,
                     "detail": "timedOut=%r" % timed_out},
                    {"name": "exit code", "ok": rc == case["expected_rc"],
                     "detail": "expected %r, got %r" % (case["expected_rc"], rc)},
                    {"name": "no ANSI escape on stdout/stderr",
                     "ok": no_ansi(out) and no_ansi(err),
                     "detail": "stdoutEscapes=%r stderrEscapes=%r" % (ANSI.findall(out)[:3], ANSI.findall(err)[:3])},
                ]
                if case["kind"] == "json-stats":
                    assertions += [
                        {"name": "stdout carries no human prose", "ok": out.strip() == "",
                         "detail": "stdout=%r" % out[:120]},
                        {"name": "localized unavailability on stderr",
                         "ok": t(messages, lang, "cli.stats.nolisten") in err,
                         "detail": "stderr=%r" % err[:160]},
                    ]
                elif case["kind"] in ("devnull", "pipe", "redirect"):
                    assertions.append(
                        {"name": "interactive menu never drawn",
                         "ok": menu_prompt not in out and menu_prompt not in err,
                         "detail": "prompt=%r" % menu_prompt})
                    assertions.append(
                        {"name": "non-TTY refusal is localized on stderr",
                         "ok": ntty in err,
                         "detail": "expected=%r" % ntty})
                    assertions.append({
                        "name": "stdin payload was not treated as a menu",
                        "ok": "COMMITTED" not in out and t(messages, lang, "menu.invalid") not in out,
                        "detail": "no dispatch from piped bytes",
                    })
                if case["expect_json"]:
                    try:
                        doc = json.loads(out)
                        ok = isinstance(doc, dict) and "schemaVersion" in doc
                        detail = "parsed keys=%r" % sorted(doc)[:6]
                    except Exception as exc:  # noqa: BLE001 - evidence must record the parse error
                        ok = False
                        doc = None
                        detail = "json parse error: %s" % exc
                    assertions.append({"name": "stdout is one JSON document", "ok": ok, "detail": detail})
                    assertions.append({"name": "stdout is pure JSON with no human prose",
                                       "ok": ntty not in out and menu_prompt not in out and out.lstrip().startswith("{"),
                                       "detail": "no refusal or menu text mixed into stdout"})
                    assertions.append({"name": "stderr stays empty for a successful JSON read",
                                       "ok": err.strip() == "", "detail": "stderr=%r" % err[:160]})
                record = {
                    "id": case["id"], "part": "P2", "kind": case["kind"], "lang": lang,
                    "argv": ["<binary>"] + case["argv"][1:],
                    "stdin": case["stdin"],
                    "expectedRc": case["expected_rc"], "actualRc": rc, "timedOut": timed_out,
                    "stdout": out, "stderr": err,
                    "verdict": verdict_of(assertions), "assertions": assertions,
                }
                part2.append(record)
                print("%-28s %s" % (case["id"], record["verdict"]), flush=True)

    if not args.only or args.only == "P3":
        commands = [
            ("doctor", [args.binary, "--root", root_logs, "doctor"], "human", 0,
             [("cli.doctor.check.layoutPresent", "localized check row")]),
            ("service-status", [args.binary, "--root", root_logs, "service", "status"], "constant", 2,
             [("menu.service.status", "not used; refusal is a Go error constant")]),
            ("update-status", [args.binary, "--root", root_logs, "update", "status"], "machine", 0,
             [("menu.update.status", "not used; key=value state is deliberately untranslated")]),
            ("stats", [args.binary, "--root", root_logs, "stats"], "human", 3,
             [("cli.stats.nolisten", "localized unavailability")]),
            ("logs-show", [args.binary, "--root", root_logs, "xray", "logs", "show",
                           "--kind", "access", "--lines", "3"], "raw", 0,
             [("cli.logs.show", "raw log lines are deliberately untranslated")]),
            ("logs-missing", [args.binary, "--root", root_nologs, "xray", "logs", "show",
                              "--kind", "access", "--lines", "3"], "human", 1,
             [("operation_failed", "localized failure prefix")]),
        ]
        for lang in SIX:
            for name, argv, kind, expected_rc, keys in commands:
                full = [argv[0], "--lang", lang] + argv[1:]
                rc, out, err, timed_out = invoke(full, "devnull")
                text = out + err
                assertions = [
                    {"name": "process exited before timeout", "ok": not timed_out,
                     "detail": "timedOut=%r" % timed_out},
                    {"name": "exit code", "ok": rc == expected_rc,
                     "detail": "expected %r, got %r" % (expected_rc, rc)},
                    {"name": "no ANSI escape in default human output",
                     "ok": no_ansi(text), "detail": "escapes=%r" % ANSI.findall(text)[:3]},
                    {"name": "no rendered i18n key leakage",
                     "ok": not re.search(r"menu\.[a-zA-Z0-9_.]+", text),
                     "detail": "unresolved keys are a product defect"},
                ]
                if name == "doctor":
                    assertions.append({
                        "name": "localized doctor row",
                        "ok": t(messages, lang, "cli.doctor.check.layoutPresent") in out,
                        "detail": "expected %r" % t(messages, lang, "cli.doctor.check.layoutPresent"),
                    })
                elif name == "stats":
                    assertions.append({
                        "name": "localized stats unavailability",
                        "ok": t(messages, lang, "cli.stats.nolisten") in err,
                        "detail": "stderr=%r" % err[:160],
                    })
                elif name == "logs-missing":
                    prefix = t(messages, lang, "operation_failed").split("%s")[0]
                    assertions.append({
                        "name": "localized failure prefix",
                        "ok": prefix in err,
                        "detail": "prefix=%r stderr=%r" % (prefix, err[:160]),
                    })
                elif name == "logs-show":
                    assertions.append({
                        "name": "fixture log lines passed through unchanged",
                        "ok": all(line in out for line in FIXTURE_LINES),
                        "detail": "stdout=%r" % out[:200],
                    })
                elif name == "service-status":
                    assertions.append({
                        "name": "sandbox refusal names the real-root requirement",
                        "ok": "--root must be /" in err and "service commands operate on the real system only" in err,
                        "detail": "stderr=%r" % err[:200],
                    })
                elif name == "update-status":
                    assertions.append({
                        "name": "unconfigured update state is explicit key=value",
                        "ok": "configured=false" in out and "channel=" in out,
                        "detail": "stdout=%r" % out[:200],
                    })
                record = {
                    "id": "p3-%s-%s" % (name, lang), "part": "P3", "command": name, "lang": lang,
                    "argv": ["<binary>", "--lang", lang] + argv[1:],
                    "outputClass": kind,
                    "localized": kind == "human",
                    "expectedRc": expected_rc, "actualRc": rc, "timedOut": timed_out,
                    "stdout": out, "stderr": err,
                    "catalogKeysConsidered": [k for k, _ in keys],
                    "verdict": verdict_of(assertions), "assertions": assertions,
                }
                part3.append(record)
                print("%-30s %s" % (record["id"], record["verdict"]), flush=True)

    base = {
        "schemaVersion": 1,
        "round": "round158-20261218",
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "binary": {"sha256": hashlib_sha256(args.binary), "path": os.path.basename(args.binary)},
        "environment": {
            "os": os.uname().sysname + " " + os.uname().release,
            "arch": os.uname().machine,
            "python": sys.version.split()[0],
            "terminal": "none: every case is a non-TTY subprocess",
            "namespace": "unshare -rm with tmpfs /var/log (the product's validator opens /var/log/xray)",
            "service": "SERVICE_EMULATED boundary: sandbox root, no systemctl call reached",
        },
    }

    def write(name, part, rows):
        summary = {"total": len(rows)}
        for value in ("PASS", "FAIL"):
            summary[value.lower()] = sum(1 for r in rows if r["verdict"] == value)
        payload = dict(base)
        payload["part"] = part
        payload["summary"] = summary
        payload["cases"] = rows
        with open(os.path.join(args.evidence, name), "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
        return summary

    out = {}
    if part2:
        out["p2-noninteractive-matrix.json"] = write("p2-noninteractive-matrix.json", "P2", part2)
    if part3:
        out["p3-human-output-six-language.json"] = write("p3-human-output-six-language.json", "P3", part3)
    print(json.dumps(out, sort_keys=True))
    failed = any(s["fail"] for s in out.values())
    return 0 if not failed else 1


def hashlib_sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


if __name__ == "__main__":
    sys.exit(main())
