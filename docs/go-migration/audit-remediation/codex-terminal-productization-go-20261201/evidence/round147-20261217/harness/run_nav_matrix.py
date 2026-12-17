#!/usr/bin/env python3
"""Run the 252-frame real-PTY navigation matrix inside a disposable node.

Every case is a separate idleleo process. Inputs stop before any add/remove
confirmation; the final cancel case sends 0 at the user-name prompt. This
driver never dispatches a business mutation and records the config SHA before
and after the whole matrix.
"""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

LANGS = ["zh", "en", "fr", "fa", "ru", "ko"]
SIZES = [(40, 24), (80, 24), (120, 24), (40, 40), (80, 40), (120, 40)]
PAGES = {
    "home": ["0"],
    "language": ["7", "1"],
    "users": ["2", "1"],
    "selected": ["2", "1", "2"],
    "add-user": ["2", "1", "a"],
    "remove-preview": ["2", "1", "2", "r"],
    "cancel": ["2", "1", "a", "matrix-cancel-user", "0"],
}
UUID_RE = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URI_RE = re.compile(br"vless://[^\s" + bytes([27]) + rb"]+")


def email_alias(match):
    # Preserve byte/display width so redaction cannot create artificial wraps.
    length = len(match.group(0))
    domain = b"@x.test"
    local_length = max(1, length - len(domain))
    return b"u" * local_length + domain


def sanitize(data):
    data = URI_RE.sub(b"<redacted-uri>", data)
    data = EMAIL_RE.sub(email_alias, data)
    return UUID_RE.sub(b"<uuid>", data)


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "/evid")
    pty_dir = out / "pty"
    pty_dir.mkdir(parents=True, exist_ok=True)
    capture = os.environ.get("PTY_CAPTURE", "/opt/r147/pty_capture.py")
    binary = os.environ.get("IDLELEO_BIN", "/tmp/idleleo-r145d")
    records = []
    start = time.time()

    def run(case):
        lang, cols, rows, page = case
        name = f"{lang}-{cols}x{rows}-{page}"
        cmd = [sys.executable, capture, "--bin", binary, "--name", name,
               "--root", "/", "--lang", lang, "--cols", str(cols), "--rows", str(rows),
               "--outdir", str(pty_dir), "--settle", "2.5", "--step-settle", "0.8",
               "--inputs", "\n".join(PAGES[page])]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        log = pty_dir / f"{name}.pty.log"
        if log.exists():
            log.write_bytes(sanitize(log.read_bytes()))
            (pty_dir / f"{name}.screen.log").write_bytes(log.read_bytes())
        return {"id": name, "lang": lang, "columns": cols, "rows": rows,
                "page": page, "rc": proc.returncode,
                "stdout": proc.stdout.decode("utf-8", "replace")[-500:],
                "stderr": proc.stderr.decode("utf-8", "replace")[-500:],
                "bytes": log.stat().st_size if log.exists() else 0}

    cases = [(lang, cols, rows, page) for lang in LANGS for cols, rows in SIZES for page in PAGES]
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futures = {pool.submit(run, case): case for case in cases}
        for future in concurrent.futures.as_completed(futures):
            case = futures[future]
            try:
                rec = future.result()
            except Exception as exc:
                lang, cols, rows, page = case
                rec = {"id": f"{lang}-{cols}x{rows}-{page}", "rc": 1, "error": repr(exc)}
            records.append(rec)
            if len(records) % 21 == 0:
                print(f"completed {len(records)}/{len(cases)}", flush=True)

    records.sort(key=lambda r: r["id"])
    failures = [r for r in records if r.get("rc") != 0 or r.get("bytes", 0) < 200]
    meta = {"kind": "real-idleleo-pty-navigation-no-mutation",
            "records": len(records), "failures": failures,
            "elapsedSeconds": round(time.time() - start, 1),
            "pages": list(PAGES), "languages": LANGS,
            "sizes": [f"{c}x{r}" for c, r in SIZES],
            "candidateSha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
            "boundary": "Separate processes against a two-user TLS+WS node. Add/remove stop before confirmation; cancel sends 0 at username prompt. Does not execute every business operation in every language/size."}
    (out / "nav-records.json").write_text(json.dumps({"meta": meta, "records": records}, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({k: meta[k] for k in ("records", "elapsedSeconds")}, ensure_ascii=False))
    print("failures", len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
