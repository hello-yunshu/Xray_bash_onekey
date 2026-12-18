#!/usr/bin/env python3
"""Real-PTY add-user / remove-user signal matrix for round158.

Same device as round157: os.forkpty(), TIOCSWINSZ 24x80, wait for the localized
marker of the target page, then inject exactly one signal or cancellation.

Flows (both documented menu routes, never a direct function call):
  add-user:    2 (Users) -> a                -> input page -> confirm page
  remove-user: 2 (Users) -> 2 (select user)  -> r          -> confirm page

Stages:
  input    add-user name field (menu.addUser.prompt)
  confirm  add-user confirmation (menu.confirm.addUser)
  select   users page before choosing a non-primary object (menu.users.chooseObject)
  confirm  remove-user confirmation (menu.confirm.removeUser)

Run through run_matrix.sh, which creates the disposable two-user template and
enters `unshare -rm` so /var/log and /usr/local/sbin can be overlaid.
"""

import argparse
import fcntl
import hashlib
import json
import os
import re
import select
import shutil
import signal
import struct
import sys
import termios
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ESC = chr(27)
ANSI = re.compile(ESC + r"\[[0-9;?]*[A-Za-z]|" + ESC + r"\][^\x07]*\x07|" + ESC + r"[()][A-Za-z0-9]")
WS = re.compile(r"\s+")
LANGS = ["zh", "en"]


def load_catalog(repo):
    with open(os.path.join(repo, "internal/i18n/catalog.json"), encoding="utf-8") as fh:
        return json.load(fh)["messages"]


def make_translator(messages):
    def t(lang, key, *args):
        msg = messages[key]["translations"][lang]
        if args:
            return msg % args
        return msg

    return t


def static_prefix(messages, lang, key):
    msg = messages[key]["translations"][lang]
    cut = msg.find("%")
    return msg if cut < 0 else msg[:cut]


def strip_ansi(text):
    return ANSI.sub("", text)


def norm(text):
    return WS.sub("", strip_ansi(text))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(root):
    out = {}
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(base, name)
            rel = os.path.relpath(full, root)
            if os.path.islink(full):
                out[rel] = {"type": "symlink", "target": os.readlink(full)}
                continue
            st = os.lstat(full)
            out[rel] = {
                "type": "file",
                "sha256": sha256_file(full),
                "mode": oct(st.st_mode & 0o7777),
                "uid": st.st_uid,
                "gid": st.st_gid,
                "size": st.st_size,
            }
    return out


def snapshot_digest(snap):
    body = json.dumps(snap, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha256(body).hexdigest()


def changed_paths(before, after):
    changes = []
    for rel in sorted(set(before) | set(after)):
        if rel not in before:
            changes.append({"path": rel, "change": "added"})
        elif rel not in after:
            changes.append({"path": rel, "change": "removed"})
        elif before[rel] != after[rel]:
            detail = {}
            for field in ("sha256", "mode", "uid", "gid", "size", "target"):
                if before[rel].get(field) != after[rel].get(field):
                    detail[field] = {"before": before[rel].get(field), "after": after[rel].get(field)}
            changes.append({"path": rel, "change": "modified", "fields": detail})
    return changes


class Session:
    def __init__(self, binary, root, lang):
        self.binary = binary
        self.root = root
        self.lang = lang
        self.pid = None
        self.fd = None
        self.out = bytearray()
        self.exit_code = None
        self.exit_signal = None

    def start(self):
        pid, fd = os.forkpty()
        if pid == 0:
            try:
                os.environ["TERM"] = "xterm-256color"
                os.environ.pop("NO_COLOR", None)
                os.execv(self.binary, [self.binary, "--root", self.root, "--lang", self.lang])
            except BaseException:
                os._exit(127)
        self.pid, self.fd = pid, fd
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        return self

    def drain(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if not r:
                continue
            try:
                chunk = os.read(self.fd, 65536)
            except OSError:
                return False
            if not chunk:
                return False
            self.out += chunk
        return True

    def wait_for(self, marker, timeout=20.0):
        needle = norm(marker)
        deadline = time.time() + timeout
        while time.time() < deadline:
            if needle and needle in norm(self.out.decode("utf-8", "replace")):
                return True
            if not self.drain(0.1):
                return needle in norm(self.out.decode("utf-8", "replace")) if needle else True
        return needle in norm(self.out.decode("utf-8", "replace")) if needle else True

    def send(self, text):
        os.write(self.fd, text.encode())

    def interrupt(self):
        os.kill(self.pid, signal.SIGINT)

    def wait_exit(self, timeout=25.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            wpid, status = os.waitpid(self.pid, os.WNOHANG)
            if wpid == self.pid:
                self._status(status)
                return True
            self.drain(0.05)
        return False

    def _status(self, status):
        if os.WIFEXITED(status):
            self.exit_code = os.WEXITSTATUS(status)
        if os.WIFSIGNALED(status):
            self.exit_signal = os.WTERMSIG(status)

    def finish(self, timeout=25.0):
        if self.exit_code is None and self.exit_signal is None:
            if not self.wait_exit(timeout):
                os.kill(self.pid, signal.SIGKILL)
                _, status = os.waitpid(self.pid, 0)
                self._status(status)
        try:
            self.drain(0.2)
        except OSError:
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass
        return self

    def text(self):
        return self.out.decode("utf-8", "replace")


def exit_menu(sess, prompt, presses=6):
    needle = norm(prompt)
    for _ in range(presses):
        if sess.exit_code is not None or sess.exit_signal is not None:
            return
        start = len(sess.out)
        sess.send("0\n")
        deadline = time.time() + 4
        while time.time() < deadline:
            if sess.exit_code is not None or sess.exit_signal is not None:
                return
            if needle and needle in norm(sess.out[start:].decode("utf-8", "replace")):
                break
            sess.drain(0.1)


def stage_markers(messages, lang, flow, stage):
    if flow == "add" and stage == "input":
        return ["menu.addUser.prompt", "menu.addUser.uuidAutoWithAdvanced"]
    if flow == "add" and stage == "confirm":
        return ["menu.confirm.addUser", "menu.confirm.heading"]
    if flow == "add" and stage == "uuid":
        return ["menu.prompt.newUUID", "menu.addUser.uuidPrompt"]
    if flow == "remove" and stage == "select":
        return ["menu.users.chooseObject", "menu.users.promptShort"]
    if flow == "remove" and stage == "confirm":
        # The remove preview carries the object, the effect on sessions and the
        # write/restart consequence; the generic menu.confirm.removeUser impact
        # row is deliberately not rendered for removal.
        return ["menu.userChange.confirmRemove", "menu.userChange.removeApply"]
    raise AssertionError(flow + "/" + stage)


def navigate(h, sess, case):
    """Drive the documented menu route and stop on the target page."""
    lang, t = case["lang"], h["t"]
    if not sess.wait_for(t(lang, "menu.prompt"), 25):
        return "home prompt never appeared"
    sess.send("2\n")
    if not sess.wait_for(t(lang, "menu.users.compact.add"), 15):
        return "users workspace never appeared"
    if case["flow"] == "add":
        sess.send("a\n")
        if not sess.wait_for(t(lang, "menu.addUser.prompt"), 15):
            return "add-user input page never appeared"
        if case["stage"] == "confirm":
            sess.send(case["user"] + "\n")
            if not sess.wait_for(t(lang, "menu.confirm.addUser"), 20):
                return "add-user confirmation page never appeared"
        if case["stage"] == "uuid":
            sess.send(case["user"] + "\n")
            if not sess.wait_for(t(lang, "menu.confirm.addUser"), 20):
                return "add-user confirmation page never appeared"
            sess.send("a\n")
            if not sess.wait_for(t(lang, "menu.prompt.newUUID"), 15):
                return "advanced UUID page never appeared"
        return ""
    if not sess.wait_for(t(lang, "menu.users.promptShort"), 10):
        return "users prompt never appeared"
    if case["stage"] == "confirm":
        sess.send("2\n")
        # "Selected:" only exists after an explicit object choice; the user name
        # alone is already on the list before selection.
        selected_prefix = static_prefix(h["messages"], lang, "menu.users.selected")
        if not sess.wait_for(selected_prefix, 10):
            return "non-primary selection never reflected on page"
        sess.send("r\n")
        if not sess.wait_for(t(lang, "menu.userChange.removeApply"), 20):
            return "remove-user confirmation page never appeared"
    return ""


def run_case(h, case):
    lang, t, root = case["lang"], h["t"], case["root"]
    before = snapshot(root)
    sess = Session(h["binary"], root, lang).start()
    failure = navigate(h, sess, case)
    if failure:
        sess.finish()
        return h["result"](case, before, sess, [{"name": "target page reached", "ok": False, "detail": failure}])

    marker = " | ".join(t(lang, key) for key in stage_markers(h["messages"], lang, case["flow"], case["stage"]))
    assertions = [{"name": "localized marker visible before signal", "ok": True, "detail": marker}]

    variant = case["signal"]
    if variant == "sigint":
        sess.interrupt()
    elif variant == "ctrlc":
        sess.send("\x03")
    elif variant == "eof":
        sess.send("\x04")
    elif variant == "cancel-zero":
        sess.send("0\n")
    else:
        raise AssertionError(variant)

    if variant == "cancel-zero":
        if case["flow"] == "add" and case["stage"] in ("input", "uuid"):
            cancelled = sess.wait_for(t(lang, "menu.cancelled"), 10)
            assertions.append({
                "name": "localized cancellation frame",
                "ok": cancelled,
                "detail": "0 on an input page must print menu.cancelled before returning",
            })
        elif case["stage"] == "confirm":
            cancelled = sess.wait_for(t(lang, "menu.cancelled"), 10)
            assertions.append({
                "name": "localized cancellation frame",
                "ok": cancelled,
                "detail": "confirmation page 0 must print menu.cancelled",
            })
        else:
            # On the users page 0 is "back", not an operation cancel: no
            # cancellation frame is expected, only a return to the parent.
            assertions.append({
                "name": "object selection returned without dispatch",
                "ok": True,
                "detail": "0 on the users page walks back; assert no commit below",
            })
        # The advanced UUID page returns to the confirmation page on 0, so the
        # walk back needs one more level than the other stages.
        exit_menu(sess, t(lang, "menu.prompt"), presses=8 if case["stage"] == "uuid" else 6)
    elif variant == "eof":
        sess.drain(1.0)
        if sess.exit_code is None and sess.exit_signal is None:
            exit_menu(sess, t(lang, "menu.prompt"))
    sess.finish()

    text = norm(sess.text())
    rc = sess.exit_code
    assertions.append({
        "name": "exit code",
        "ok": rc == case["expected_rc"] and sess.exit_signal is None,
        "detail": "expected %r, got rc=%r signal=%r" % (case["expected_rc"], rc, sess.exit_signal),
    })

    # A user mutation always ends in the committed result row and the core's
    # "COMMITTED:" line; neither may appear when the flow was interrupted.
    forbidden = [
        t(lang, "menu.result.state.committed"),
        "COMMITTED",
    ]
    hits = [f for f in forbidden if norm(f) and norm(f) in text]
    assertions.append({
        "name": "no success/commit marker after signal",
        "ok": not hits,
        "detail": "unexpected markers: %r" % (hits,),
    })

    after = snapshot(root)
    changes = changed_paths(before, after)
    assertions.append({
        "name": "sandbox root byte-identical",
        "ok": changes == [],
        "detail": "changedPaths=%r" % (changes,),
    })
    return h["result"](case, before, sess, assertions)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--only", default="")
    args = ap.parse_args()

    messages = load_catalog(args.repo)
    t = make_translator(messages)
    os.makedirs(os.path.join(args.evidence, "raw"), exist_ok=True)

    template = os.path.join(args.work, "templates", "ws2")
    cases = []
    for flow, stage in (("add", "input"), ("add", "confirm"), ("add", "uuid"),
                        ("remove", "select"), ("remove", "confirm")):
        for lang in LANGS:
            for sig, rc in (("sigint", 130), ("ctrlc", 130), ("eof", 0), ("cancel-zero", 0)):
                cases.append({
                    "id": "p1a-%s-%s-%s-%s" % (flow, stage, lang, sig),
                    "flow": flow, "stage": stage, "signal": sig,
                    "lang": lang, "expected_rc": rc,
                    "user": "r158-%s-%s-%s" % (flow, stage, sig),
                })
    if args.only:
        wanted = set(args.only.split(","))
        cases = [c for c in cases if c["id"] in wanted]

    results = []

    def result(case, before, sess, assertions):
        after = snapshot(case["root"])
        verdict = "PASS" if all(a["ok"] for a in assertions) else "FAIL"
        raw_name = case["id"] + ".raw.log"
        with open(os.path.join(args.evidence, "raw", raw_name), "wb") as fh:
            fh.write(bytes(sess.out))
        record = {
            "id": case["id"],
            "part": "P1-A-user",
            "flow": case["flow"],
            "stage": case["stage"],
            "signal": case["signal"],
            "lang": case["lang"],
            "terminal": {"TERM": "xterm-256color", "columns": 80, "rows": 24},
            "expectedRc": case["expected_rc"],
            "actualRc": sess.exit_code,
            "exitSignal": sess.exit_signal,
            "verdict": verdict,
            "assertions": assertions,
            "rootBeforeSha256": snapshot_digest(before),
            "rootAfterSha256": snapshot_digest(after),
            "changedPaths": changed_paths(before, after),
            "rawLog": "raw/" + raw_name,
        }
        results.append(record)
        print("%-42s %s" % (case["id"], verdict), flush=True)
        return record

    h = {"binary": args.binary, "t": t, "result": result, "messages": messages}
    for case in cases:
        root = os.path.join(args.work, "cases", case["id"])
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(os.path.dirname(root), exist_ok=True)
        shutil.copytree(template, root, symlinks=True)
        case["root"] = root
        try:
            run_case(h, case)
        except Exception:
            traceback.print_exc()
            results.append({
                "id": case["id"], "part": "P1-A-user", "lang": case["lang"],
                "verdict": "FAIL",
                "assertions": [{"name": "harness", "ok": False, "detail": traceback.format_exc()}],
            })
        finally:
            if os.environ.get("ROUND158_KEEP") != "1":
                shutil.rmtree(root, ignore_errors=True)

    summary = {"total": len(results)}
    for verdict in ("PASS", "FAIL"):
        summary[verdict.lower()] = sum(1 for r in results if r.get("verdict") == verdict)
    payload = {
        "schemaVersion": 1,
        "round": "round158-20261218",
        "part": "P1-A-user",
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "binary": {"sha256": sha256_file(args.binary), "path": os.path.basename(args.binary)},
        "environment": {
            "os": os.uname().sysname + " " + os.uname().release,
            "arch": os.uname().machine,
            "python": sys.version.split()[0],
            "terminal": "os.forkpty + TIOCSWINSZ 24x80",
            "namespace": "unshare -rm with tmpfs /var/log and /usr/local/sbin",
            "service": "systemctl shim installed but not exercised by these read-only signal cases",
            "template": "product install --container --no-service (mode=none transport=ws, port 443) plus one extra user added with the product CLI",
        },
        "summary": summary,
        "cases": results,
    }
    with open(os.path.join(args.evidence, "p1a-user-signal-matrix.json"), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
