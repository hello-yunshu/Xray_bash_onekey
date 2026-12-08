#!/usr/bin/env python3
"""Capture the explicit S-expanded port preview without persisting credentials."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from r3_capture import MenuPTY


def main() -> int:
    container, out_dir, renderer = sys.argv[1:4]
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    m = MenuPTY(container, out, "en", cols=80, rows=24)
    try:
        m.until()
        m.send("1")
        m.until()
        m.send("4")
        m.until(b"public port", 30)
        m.send("8443")
        m.until("Confirm › ".encode(), 90)
        m.send("s")
        m.until(b"Public address for these links", 60)
        m.send("203.0.113.10")
        # This prompt is printed by the expanded link page. Capture immediately,
        # before the menu repaints the default preview or accepts a cancel key.
        m.until(b"Choose an action", 60)
        raw = bytes(m.transcript)
        if b"Before:" not in raw or b"After:" not in raw or b"vless://" not in raw:
            raise RuntimeError("the explicit connection-links page was not reached")
        digest = hashlib.sha256(raw).hexdigest()
        marker = raw.rfind(b"Connection links (sensitive)")
        start = raw.rfind(b"\x1b[2J", 0, marker)
        if marker < 0 or start < 0:
            raise RuntimeError("could not isolate the expanded screen from the PTY stream")
        end = raw.find(b"\x1b[2J", marker)
        frame = raw[start:end if end >= 0 else len(raw)]
        if b"Before:" not in frame or b"After:" not in frame:
            raise RuntimeError("isolated PTY frame does not contain both connection rows")
        try:
            result = subprocess.run(
                [sys.executable, renderer, "--input", "-", "--cols", "80", "--rows", "24",
                 "--outdir", str(out / "frames"), "--name", "port-preview-expanded-sanitized",
                 "--redact-connection-links"],
                input=frame,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(exc.stderr.decode("utf-8", "replace")) from exc
        (out / "port-preview-capture.json").write_text(
            json.dumps({
                "capture": "real Docker PTY; S opened old/new connection details",
                "terminal": "80x24",
                "credentialRows": "redacted in memory before writing screen reconstruction",
                "rawTranscriptSha256": digest,
                "isolatedFrameSha256": hashlib.sha256(frame).hexdigest(),
                "renderOutput": result.stdout.decode().strip(),
            }, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"captured sanitized expanded preview; raw sha256={digest}")
        return 0
    finally:
        m.close()


if __name__ == "__main__":
    raise SystemExit(main())
