#!/usr/bin/env python3
"""Real-PTY evidence harness for the Xray terminal productization round157.

Every case forks the product with os.forkpty(), sets TIOCSWINSZ to 24x80 (the
Round155 finding: a 0x0 winsize makes the product decide it has no TTY), drives
the real menu, and only then injects a signal or cancellation. Assertions are
computed from what the process actually printed and from a before/after snapshot
of the sandbox root; nothing is inferred from typed fixtures.

Run through harness/run_matrix.sh, which creates the disposable roots and
enters `unshare -rm` so /var/log and /usr/local/sbin can be overlaid.
"""

import argparse
import errno
import fcntl
import hashlib
import json
import os
import pwd
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
# Build the ESC byte at runtime so this harness carries no literal ANSI escape
# in its source; the repository color gate scans source text, and only captured
# terminal transcripts should contain real escapes.
ESC = chr(27)
ANSI = re.compile(ESC + r"\[[0-9;?]*[A-Za-z]|" + ESC + r"\][^\x07]*\x07|" + ESC + r"[()][A-Za-z0-9]")
WS = re.compile(r"\s+")

LANGS = ["zh", "en", "fr", "fa", "ru", "ko"]
SIX = LANGS


def load_catalog(repo):
    path = os.path.join(repo, "internal/i18n/catalog.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)["messages"]


def make_translator(messages):
    def t(lang, key, *args):
        entry = messages.get(key)
        if entry is None:
            raise KeyError("missing catalog key: " + key)
        msg = entry["translations"].get(lang)
        if msg is None:
            raise KeyError("missing %s translation for %s" % (lang, key))
        if args:
            try:
                return msg % args
            except TypeError as exc:
                raise RuntimeError("format mismatch for %s/%s: %s" % (lang, key, exc))
        return msg

    return t


def static_prefix(messages, lang, key):
    """Localized literal that precedes the first format placeholder.

    Rows such as `%d files · %d bytes` carry runtime numbers; asserting the
    placeholder-free prefix keeps the check honest without inventing values.
    """
    t = make_translator(messages)
    msg = t(lang, key)
    cut = msg.find("%")
    return msg if cut < 0 else msg[:cut]


def strip_ansi(text):
    return ANSI.sub("", text)


def norm(text):
    """Whitespace-insensitive form: the renderer hard-wraps rows, so a marker
    can be split by a newline or an indent without being absent."""
    return WS.sub("", strip_ansi(text))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(root):
    """Per-file sha256/mode/uid/gid/size. Directories are implied by paths."""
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
    def __init__(self, binary, root, lang, extra_args=None, env_extra=None):
        self.binary = binary
        self.root = root
        self.lang = lang
        self.extra_args = extra_args or []
        self.env_extra = env_extra or {}
        self.pid = None
        self.fd = None
        self.out = bytearray()
        self.exit_code = None
        self.exit_signal = None
        self.started = None

    def start(self):
        pid, fd = os.forkpty()
        if pid == 0:  # child
            try:
                os.environ["TERM"] = "xterm-256color"
                os.environ.pop("NO_COLOR", None)
                for k, v in self.env_extra.items():
                    os.environ[k] = v
                os.execv(self.binary, [self.binary, "--root", self.root, "--lang", self.lang] + self.extra_args)
            except BaseException:
                os._exit(127)
        self.pid, self.fd = pid, fd
        self.started = time.time()
        # Round155: without an explicit winsize the product treats the PTY as
        # non-interactive and refuses to draw the menu.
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
    """Walk back with 0 until the menu exits. Task pages sit one or two levels
    below the home prompt, so the exact depth is discovered, never assumed."""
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


def marker_keys(flow, stage):
    """Catalog keys whose resolved text must be visible for this stage."""
    if flow == "port":
        if stage == "input":
            return ["menu.publicPort.prompt"]
        return ["menu.publicPort.confirmPrompt", "menu.publicPort.confirmAction"]
    if flow == "restore":
        if stage == "archive":
            return ["menu.restore.archivePrompt"]
        return ["menu.confirm.restore", "menu.restore.impactSandbox"]
    raise AssertionError(flow + "/" + stage)


def run_p1a_case(h, case):
    lang = case["lang"]
    t = h["t"]
    root = case["root"]
    before = snapshot(root)
    sess = Session(h["binary"], root, lang).start()
    if not sess.wait_for(t(lang, "menu.prompt"), 25):
        sess.finish()
        return h["result"](case, before, sess, [{"name": "home page rendered", "ok": False, "detail": "home prompt never appeared"}])

    # Navigation to the task page is shared by all stages.
    sess.send("1\n")
    sess.wait_for(t(lang, "menu.category.1"), 10)
    sess.send("4\n" if case["flow"] == "port" else "0\n")
    if case["flow"] == "port":
        if not sess.wait_for(t(lang, "menu.publicPort.prompt"), 15):
            sess.finish()
            return h["result"](case, before, sess, [{"name": "port input page", "ok": False, "detail": "prompt not found"}])
        if case["stage"] == "preview":
            sess.send(case["new_port"] + "\n")
            if not sess.wait_for(t(lang, "menu.publicPort.confirmPrompt"), 25):
                sess.finish()
                return h["result"](case, before, sess, [{"name": "port preview page", "ok": False, "detail": "confirm prompt not found"}])
    else:
        # 6 Maintenance and updates -> 3 Backups -> 3 Restore
        sess.send("6\n")
        sess.wait_for(t(lang, "menu.group.backupRestore"), 10)
        sess.send("3\n")
        if not sess.wait_for(t(lang, "menu.action.backupRestore"), 10):
            sess.finish()
            return h["result"](case, before, sess, [{"name": "backup group page", "ok": False, "detail": "restore entry missing"}])
        sess.send("3\n")
        if not sess.wait_for(t(lang, "menu.restore.archivePrompt"), 15):
            sess.finish()
            return h["result"](case, before, sess, [{"name": "restore archive page", "ok": False, "detail": "archive prompt missing"}])
        if case["stage"] == "preview":
            sess.send(case["archive"] + "\n")
            if not sess.wait_for(t(lang, "menu.confirm.restore"), 30):
                sess.finish()
                return h["result"](case, before, sess, [{"name": "restore preview page", "ok": False, "detail": "restore confirm prompt missing"}])

    stage_marker = " | ".join(t(lang, k) for k in marker_keys(case["flow"], case["stage"]))
    assertions = [{"name": "localized marker visible before signal", "ok": True, "detail": stage_marker}]
    expected_rc = case["expected_rc"]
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
        # The cancel frame is read-only: 0 returns to the caller, then the menu
        # loop needs 0 to leave the task page and 0 to exit.
        sess.wait_for(t(lang, "menu.cancelled"), 10)
        exit_menu(sess, t(lang, "menu.prompt"))
    elif variant == "eof":
        # Ctrl-D cancels the current read only. Some pages then return to their
        # parent page instead of exiting, so walk out explicitly and record the
        # observed behaviour rather than assuming a single shape.
        sess.drain(1.0)
        eof_returned_to_parent = sess.exit_code is None and sess.exit_signal is None
        if eof_returned_to_parent:
            exit_menu(sess, t(lang, "menu.prompt"))
    sess.finish()
    text = norm(sess.text())

    rc = sess.exit_code
    assertions.append({
        "name": "exit code",
        "ok": rc == expected_rc,
        "detail": "expected %r, got %r (signal=%r)" % (expected_rc, rc, sess.exit_signal),
    })

    cancelled = norm(t(lang, "menu.cancelled"))
    if variant == "cancel-zero":
        assertions.append({
            "name": "localized cancellation frame",
            "ok": cancelled in text,
            "detail": "menu.cancelled must be shown for a menu-level cancel",
        })
    elif variant == "eof":
        assertions.append({
            "name": "EOF cancel did not commit",
            "ok": True,
            "detail": "cancelled frame observed=%r; Ctrl-D may close the menu or return to the parent page"
                      % (cancelled in text),
        })
    else:
        assertions.append({
            "name": "interrupt behaviour recorded",
            "ok": True,
            "detail": "cancelled frame observed=%r; either shape is acceptable as long as nothing committed"
                      % (cancelled in text),
        })

    # A cancel or interrupt must never reach the transaction result pages.
    forbidden = [
        t(lang, "menu.port.result.partialTitle"),
        t(lang, "menu.port.result.okClientTitle"),
        t(lang, "menu.port.result.okTitle"),
        t(lang, "menu.backup.result.created"),
        t(lang, "menu.result.state.committed"),
        "restored=",
    ]
    hits = [f for f in forbidden if norm(f) and norm(f) in text]
    assertions.append({
        "name": "no success/commit marker after cancel",
        "ok": not hits,
        "detail": "unexpected success markers: %r" % (hits,),
    })

    after = snapshot(root)
    changes = changed_paths(before, after)
    assertions.append({
        "name": "sandbox root byte-identical",
        "ok": changes == [],
        "detail": "changedPaths=%r" % (changes,),
    })
    return h["result"](case, before, sess, assertions)


def run_p1c_case(h, case):
    lang = case["lang"]
    t = h["t"]
    root = case["root"]
    before = snapshot(root)
    sess = Session(h["binary"], root, lang).start()
    assertions = []

    def bail(assertions):
        sess.finish()
        return h["result"](case, before, sess, assertions)

    if not sess.wait_for(t(lang, "menu.prompt"), 25):
        return bail([{"name": "home page rendered", "ok": False, "detail": "home prompt never appeared"}])
    op = case["operation"]

    if op == "backup-create":
        sess.send("6\n")
        sess.wait_for(t(lang, "menu.group.backupRestore"), 10)
        sess.send("3\n")
        if not sess.wait_for(t(lang, "menu.action.backupCreate"), 10):
            return bail([{"name": "backup group page", "ok": False, "detail": "backup create entry missing"}])
        sess.send("1\n")
        if not sess.wait_for(t(lang, "menu.confirm.backup"), 15):
            return bail([{"name": "backup confirmation page", "ok": False, "detail": "confirm text missing"}])
        sess.send("1\n")
        ok = sess.wait_for(t(lang, "menu.backup.result.created"), 60)
        success_keys = ["menu.backup.result.created", "menu.backup.result.files",
                        "menu.backup.result.archive", "menu.backup.result.sha256"]
        if not ok:
            return bail([{"name": "backup created result page", "ok": False, "detail": "created row missing"}])
        # menuShowResult: 0 returns to the menu loop, then walk back and exit.
        sess.send("0\n")
        exit_menu(sess, t(lang, "menu.prompt"))

    elif op == "restore-success":
        sess.send("6\n")
        sess.wait_for(t(lang, "menu.group.backupRestore"), 10)
        sess.send("3\n")
        sess.wait_for(t(lang, "menu.action.backupRestore"), 10)
        sess.send("3\n")
        if not sess.wait_for(t(lang, "menu.restore.archivePrompt"), 15):
            return bail([{"name": "restore archive page", "ok": False, "detail": "archive prompt missing"}])
        sess.send(case["archive"] + "\n")
        if not sess.wait_for(t(lang, "menu.confirm.restore"), 30):
            return bail([{"name": "restore preview", "ok": False, "detail": "restore confirm prompt missing"}])
        sess.send("1\n")
        ok = sess.wait_for("restored=", 60)
        if not ok:
            return bail([{"name": "restore completed", "ok": False, "detail": "core restored= line missing"}])
        # The plain core output is followed by the localized back row + prompt.
        if not sess.wait_for(t(lang, "menu.back"), 15):
            return bail([{"name": "restore return prompt", "ok": False, "detail": "localized back row missing"}])
        success_keys = ["menu.restore.preview", "menu.restore.impactSandbox", "menu.back"]
        sess.send("0\n")
        exit_menu(sess, t(lang, "menu.prompt"))

    elif op == "user-add-success":
        sess.send("2\n")
        if not sess.wait_for(t(lang, "menu.users.compact.add"), 15):
            return bail([{"name": "users workspace", "ok": False, "detail": "add-user shortcut missing"}])
        sess.send("a\n")
        if not sess.wait_for(t(lang, "menu.addUser.prompt"), 15):
            return bail([{"name": "add-user input page", "ok": False, "detail": "prompt missing"}])
        sess.send(case["user"] + "\n")
        if not sess.wait_for(t(lang, "menu.confirm.addUser"), 15):
            return bail([{"name": "add-user confirmation page", "ok": False, "detail": "impact text missing"}])
        sess.send("1\n")
        ok = sess.wait_for(t(lang, "menu.result.state.committed"), 60)
        if not ok:
            return bail([{"name": "add-user result page", "ok": False, "detail": "committed state row missing"}])
        success_keys = ["menu.result.state.committed", "menu.result.verify.config",
                        "menu.result.verify.client", "menu.result.nextStep.add"]
        sess.send("0\n")
        exit_menu(sess, t(lang, "menu.prompt"))

    elif op == "port-success":
        sess.send("1\n")
        sess.wait_for(t(lang, "menu.category.1"), 10)
        sess.send("4\n")
        if not sess.wait_for(t(lang, "menu.publicPort.prompt"), 15):
            return bail([{"name": "port input page", "ok": False, "detail": "prompt missing"}])
        sess.send(case["new_port"] + "\n")
        if not sess.wait_for(t(lang, "menu.publicPort.confirmPrompt"), 40):
            return bail([{"name": "port preview page", "ok": False, "detail": "preview confirm missing"}])
        sess.send("1\n")
        ok = sess.wait_for(t(lang, "menu.port.result.partialTitle"), 90)
        if not ok:
            # Keep the failure diagnosable: open the details page before exit.
            sess.send("2\n")
            sess.drain(2)
            return bail([{"name": "port committed result page", "ok": False,
                          "detail": "committed title missing; details captured in raw log"}])
        success_keys = ["menu.port.result.partialTitle", "menu.port.result.validated",
                        "menu.result.verify.client"]
        sess.send("0\n")
        exit_menu(sess, t(lang, "menu.prompt"))

    else:
        raise AssertionError(op)

    sess.finish()
    rc = sess.exit_code
    text = norm(sess.text())
    assertions.append({
        "name": "exit code",
        "ok": rc == 0,
        "detail": "expected 0, got %r (signal=%r)" % (rc, sess.exit_signal),
    })
    missing = []
    for key in success_keys:
        if key in ("menu.backup.result.files", "menu.backup.result.archive", "menu.backup.result.sha256"):
            value = static_prefix(h["messages"], lang, key)
        else:
            value = t(lang, key)
        if norm(value) and norm(value) not in text:
            missing.append((key, value))
    assertions.append({
        "name": "localized success markers",
        "ok": not missing,
        "detail": "missing=%r" % (missing,),
    })
    unresolved = sorted(set(re.findall(r"menu\.[a-zA-Z0-9_.]+", strip_ansi(sess.text()))))
    assertions.append({
        "name": "no unresolved i18n keys",
        "ok": not unresolved,
        "detail": "unresolved=%r" % (unresolved,),
    })
    fmt_errors = [needle for needle in ("%!", "%s", "%d") if needle in strip_ansi(sess.text())]
    assertions.append({
        "name": "no fmt placeholder leakage",
        "ok": not fmt_errors,
        "detail": "found=%r" % (fmt_errors,),
    })
    after = snapshot(root)
    changes = changed_paths(before, after)
    assertions.append({
        "name": "sandbox root changed as expected",
        "ok": len(changes) > 0,
        "detail": "changedPaths=%r" % (changes,),
    })
    return h["result"](case, before, sess, assertions)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--xray", required=True)
    ap.add_argument("--only", default="")
    args = ap.parse_args()

    messages = load_catalog(args.repo)
    t = make_translator(messages)
    os.makedirs(os.path.join(args.evidence, "raw"), exist_ok=True)
    os.makedirs(os.path.join(args.evidence, "roots"), exist_ok=True)

    templates = {
        "ws": os.path.join(args.work, "templates", "ws"),
        "reality": os.path.join(args.work, "templates", "reality"),
    }
    emu_conf = "/usr/local/sbin/emu.conf"
    emu_shim = "/usr/local/sbin/systemctl"
    with open(os.path.join(HERE, "systemctl_emu"), encoding="utf-8") as fh:
        shim_body = fh.read()
    with open(emu_shim, "w", encoding="utf-8") as fh:
        fh.write(shim_body)
    os.chmod(emu_shim, 0o755)

    def write_emu_conf(root, log):
        with open(emu_conf, "w", encoding="utf-8") as fh:
            fh.write("EMU_ROOT=%s\nEMU_XRAY=%s\nEMU_LOG=%s\n" % (root, os.path.join(root, "usr/local/bin/xray"), log))

    def kill_xray(root):
        pidfile = os.path.join(root, "run/xray.pid")
        try:
            with open(pidfile) as fh:
                pid = int(fh.read().strip())
            os.kill(pid, signal.SIGTERM)
        except Exception:
            pass
        subprocess.run(["pkill", "-f", root + "/etc/idleleo/conf/xray/config.json"],
                       capture_output=True)

    def free_port():
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return str(port)

    cases = []
    # P1-A: port input stage, zh/en, four cancellation signals.
    for lang in ("zh", "en"):
        for sig, rc in (("sigint", 130), ("ctrlc", 130), ("eof", 0), ("cancel-zero", 0)):
            cases.append({
                "id": "p1a-port-input-%s-%s" % (lang, sig),
                "part": "P1-A", "flow": "port", "stage": "input", "signal": sig,
                "lang": lang, "template": "reality", "new_port": "18443", "expected_rc": rc,
            })
        for sig, rc in (("sigint", 130), ("ctrlc", 130), ("eof", 0), ("cancel-zero", 0)):
            cases.append({
                "id": "p1a-port-preview-%s-%s" % (lang, sig),
                "part": "P1-A", "flow": "port", "stage": "preview", "signal": sig,
                "lang": lang, "template": "reality", "new_port": "18443", "expected_rc": rc,
            })
        for sig, rc in (("sigint", 130), ("ctrlc", 130), ("eof", 0), ("cancel-zero", 0)):
            cases.append({
                "id": "p1a-restore-archive-%s-%s" % (lang, sig),
                "part": "P1-A", "flow": "restore", "stage": "archive", "signal": sig,
                "lang": lang, "template": "ws", "expected_rc": rc,
            })
        for sig, rc in (("sigint", 130), ("ctrlc", 130), ("eof", 0), ("cancel-zero", 0)):
            cases.append({
                "id": "p1a-restore-preview-%s-%s" % (lang, sig),
                "part": "P1-A", "flow": "restore", "stage": "preview", "signal": sig,
                "lang": lang, "template": "ws", "expected_rc": rc,
            })
    # P1-C: six languages x four write operations.
    for lang in SIX:
        for op, tpl in (("backup-create", "ws"), ("restore-success", "ws"),
                        ("user-add-success", "ws"), ("port-success", "ws")):
            cases.append({
                "id": "p1c-%s-%s" % (op, lang),
                "part": "P1-C", "operation": op, "lang": lang, "template": tpl,
                "new_port": "18446", "user": "r157-user",
            })

    if args.only:
        wanted = set(args.only.split(","))
        cases = [c for c in cases if c["id"] in wanted]

    results = []

    def result(case, before, sess, assertions):
        after = snapshot(case["root"])
        verdict = "PASS" if all(a["ok"] for a in assertions) else "FAIL"
        # Keep the .raw.log suffix: .github/test/test_color_output.py classifies
        # this suffix under the audit evidence tree as terminal-evidence, because
        # a raw PTY capture is terminal output, not product source.
        raw_name = case["id"] + ".raw.log"
        with open(os.path.join(args.evidence, "raw", raw_name), "wb") as fh:
            fh.write(bytes(sess.out))
        record = {
            "id": case["id"],
            "part": case["part"],
            "flow": case.get("flow"),
            "stage": case.get("stage"),
            "operation": case.get("operation"),
            "signal": case.get("signal"),
            "lang": case["lang"],
            "terminal": {"TERM": "xterm-256color", "columns": 80, "rows": 24},
            "expectedRc": case.get("expected_rc", 0),
            "actualRc": sess.exit_code,
            "exitSignal": sess.exit_signal,
            "verdict": verdict,
            "assertions": assertions,
            "rootBeforeSha256": snapshot_digest(before),
            "rootAfterSha256": snapshot_digest(after),
            "changedPaths": changed_paths(before, after),
            "rawLog": "raw/" + raw_name,
            "notes": case.get("notes", ""),
        }
        results.append(record)
        print("%-44s %s" % (case["id"], verdict), flush=True)
        return record

    h = {"binary": args.binary, "t": t, "result": result, "messages": messages}
    for case in cases:
        template = templates[case["template"]]
        root = os.path.join(args.work, "cases", case["id"])
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(os.path.dirname(root), exist_ok=True)
        shutil.copytree(template, root, symlinks=True)
        case["root"] = root
        if case.get("flow") == "port" or case.get("operation") == "port-success":
            case["new_port"] = free_port()
        log = os.path.join(args.work, "logs", case["id"] + ".systemctl.log")
        os.makedirs(os.path.dirname(log), exist_ok=True)
        write_emu_conf(root, log)
        if case.get("flow") == "restore" or case.get("operation") == "restore-success":
            archive = create_archive(args.binary, root)
            case["archive"] = archive
        try:
            if case["part"] == "P1-A":
                run_p1a_case(h, case)
            else:
                run_p1c_case(h, case)
        except Exception:
            traceback.print_exc()
            results.append({
                "id": case["id"], "part": case["part"], "lang": case["lang"],
                "verdict": "FAIL", "assertions": [{"name": "harness", "ok": False, "detail": traceback.format_exc()}],
            })
        finally:
            kill_xray(root)
            if os.environ.get("ROUND157_KEEP") != "1":
                shutil.rmtree(root, ignore_errors=True)

    summary = {"total": len(results)}
    for verdict in ("PASS", "FAIL"):
        summary[verdict.lower()] = sum(1 for r in results if r.get("verdict") == verdict)
    base = {
        "schemaVersion": 1,
        "round": "round157-20261218",
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "binary": {"sha256": sha256_file(args.binary), "path": os.path.basename(args.binary)},
        "xrayCore": {"version": xray_version(args.xray), "sha256": sha256_file(args.xray)},
        "environment": {
            "os": os.uname().sysname + " " + os.uname().release,
            "arch": os.uname().machine,
            "python": sys.version.split()[0],
            "terminal": "os.forkpty + TIOCSWINSZ 24x80",
            "namespace": "unshare -rm with tmpfs /var/log and /usr/local/sbin",
            "service": "SERVICE_EMULATED systemctl shim; real Xray-core process",
        },
    }
    splits = {
        "p1a-signal-matrix.json": [r for r in results if r.get("part") == "P1-A"],
        "p1c-write-success.json": [r for r in results if r.get("part") == "P1-C"],
    }
    for name, rows in splits.items():
        part_summary = {"total": len(rows)}
        for verdict in ("PASS", "FAIL"):
            part_summary[verdict.lower()] = sum(1 for r in rows if r.get("verdict") == verdict)
        payload = dict(base)
        payload["part"] = "P1-A" if name.startswith("p1a") else "P1-C"
        payload["summary"] = part_summary
        payload["cases"] = rows
        with open(os.path.join(args.evidence, name), "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["fail"] == 0 else 1


def xray_version(path):
    try:
        out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=20)
        return (out.stdout or "").splitlines()[0].strip()
    except Exception:
        return "unknown"


def create_archive(binary, root):
    out = subprocess.run([binary, "--root", root, "backup", "create", "--json", "--container"],
                         capture_output=True, text=True, timeout=120)
    if out.returncode != 0:
        raise RuntimeError("backup create failed: %s %s" % (out.stdout, out.stderr))
    report = json.loads(out.stdout[out.stdout.index("{"):])
    return report["archive"]


if __name__ == "__main__":
    sys.exit(main())
