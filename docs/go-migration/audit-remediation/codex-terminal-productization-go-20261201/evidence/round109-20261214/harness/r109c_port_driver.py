import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "<sanitized-host-path>")
from r109c_pty import MenuPTY

CAT = json.load(open("<sanitized-host-path>/r43-clean/internal/i18n/catalog.json"))["messages"]
container, kind, old, new, lang, cols, rows, mode, outdir = sys.argv[1:10]
cols, rows = int(cols), int(rows)
OUT = Path(outdir)
OUT.mkdir(parents=True, exist_ok=True)


def tr(key):
    return CAT[key]["translations"][lang]


def clean(m):
    raw = bytes(m.transcript).decode("utf-8", "replace")
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*(?:\x07|\x1b\\)", "", raw)


def compact(s):
    for z in ("\u200c", "\u200d", "\u200b"):
        s = s.replace(z, "")
    return re.sub(r"\s+", "", s)


def wait_logical(m, wanted, name, timeout=600, baseline=None):
    start = len(clean(m)) if baseline is None else baseline
    wanted = compact(wanted)
    deadline = time.time() + timeout
    while time.time() < deadline:
        m.drain(quiet=0.6, limit=8)
        if wanted in compact(clean(m)[start:]):
            m.drain(quiet=0.8, limit=15)
            m.save(name)
            return
        if m.proc.poll() is not None:
            break
    m.save("FAILED-" + name)
    print(clean(m)[-7000:], flush=True)
    raise TimeoutError(name)


fault_inserted = False
if kind == "error":
    subprocess.run(["docker", "exec", container, "iptables", "-I", "OUTPUT", "1", "-p", "tcp", "-d", "<LOOPBACK>", "--dport", new, "-j", "REJECT"], check=True)
    fault_inserted = True

m = MenuPTY(container, OUT, lang, cols, rows, ascii_mode=mode == "ascii", no_color=mode == "nocolor")
if mode == "ascii":
    m.prompt = b"Choose an action > "
try:
    m.until(timeout=60)
    m.index = len(m.transcript)
    m.send("1")
    m.until(m.prompt, timeout=60)
    m.index = len(m.transcript)
    m.send("4")
    # The port input page has a contextual prompt; wait for the breadcrumb and
    # quiescence rather than relying on one locale's exact input sentence.
    m.drain(quiet=0.8, limit=30)
    m.save("03-port-input")
    m.index = len(m.transcript)
    m.send(new)
    wait_logical(m, tr("menu.publicPort.confirmPrompt"), "04-preview", timeout=180)
    screen = clean(m)
    if old not in screen or new not in screen:
        raise RuntimeError(f"preview missing {old}->{new}")
    m.send("1")
    if kind == "ok":
        title_key = "menu.port.result.okTitle"
        required = [title_key, "menu.port.result.clientOK"]
    elif kind == "partial":
        title_key = "menu.port.result.partialTitle.compact" if cols <= 60 else "menu.port.result.partialTitle"
        required = [title_key, "menu.result.verify.client"]
    else:
        title_key = "menu.port.result.errorTitle"
        required = [title_key, "menu.port.result.rollbackVerified"]
    wait_logical(m, tr(title_key), "05-result", timeout=900)
    logical = compact(clean(m))
    missing = [k for k in required if compact(tr(k)) not in logical]
    if old not in clean(m) or new not in clean(m):
        missing.append("old/new ports")
    if missing:
        raise RuntimeError(f"result semantics missing: {missing}")
    # Last clear-screen segment is the actual final frame for ANSI checks.
    raw = bytes(m.transcript)
    last = raw.rfind(b"\x1b[2J")
    final = raw[last:] if last >= 0 else raw
    if mode == "ascii" and b"\x1b[" in final:
        raise RuntimeError("escape sequence in final ASCII frame")
    if mode == "nocolor" and re.search(rb"\x1b\[[0-9;]*m", final):
        raise RuntimeError("SGR colour sequence in final nocolor frame")
    if mode == "nocolor" and b"\x1b[2J\x1b[H" not in final:
        raise RuntimeError("NO_COLOR final frame lacks screen reset")
    (OUT / "result-screen.txt").write_text(clean(m))
    (OUT / "result-gate.json").write_text(json.dumps({"kind": kind, "mode": mode, "size": [cols, rows], "old": old, "new": new, "required": required, "status": "PASS"}, ensure_ascii=False, indent=2) + "\n")
    print("R61_PORT_PASS", kind, mode, cols, rows, old, new, flush=True)
    if os.environ.get("R109_VERIFY_DOCTOR") == "1" and lang in ("zh", "fr") and cols == 40 and kind == "error":
        m.send("D")
        wait_logical(m, tr("menu.doctor.title"), "06-doctor", timeout=180)
        m.send("0")
        wait_logical(m, tr("menu.port.result.errorTitle"), "07-result-return", timeout=120)
        print("DOCTOR_NAV_PASS", lang, cols, flush=True)
    # Leave the result and then the menu cleanly; close() remains a fallback.
    for _ in range(4):
        m.send("0")
        m.drain(quiet=0.4, limit=4)
finally:
    m.close()
    if fault_inserted:
        subprocess.run(["docker", "exec", container, "iptables", "-D", "OUTPUT", "-p", "tcp", "-d", "<LOOPBACK>", "--dport", new, "-j", "REJECT"], check=True)
        print("FAULT_REMOVED", new, flush=True)
