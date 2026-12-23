#!/usr/bin/env python3
"""Rebuild pty_digest.json from every *.json/*.log pair under pty/.

Strips ANSI escape sequences for a readable text copy. This is an audit-only
helper; it does not touch product code.
"""
import glob
import json
import os
import re

BASE = os.path.dirname(os.path.abspath(__file__))
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][AB0]")


def main():
    digest = {}
    for meta_path in sorted(glob.glob(os.path.join(BASE, "pty", "*.json"))):
        name = os.path.splitext(os.path.basename(meta_path))[0]
        with open(meta_path, encoding="utf-8") as f:
            meta = json.load(f)
        log_path = os.path.join(BASE, "pty", name + ".log")
        text = ""
        if os.path.exists(log_path):
            with open(log_path, "rb") as f:
                text = ANSI.sub("", f.read().decode("utf-8", "replace"))
        digest[name] = {
            "exit": meta.get("exit_code"),
            "mode": meta.get("mode"),
            "rows": meta.get("rows"),
            "cols": meta.get("cols"),
            "feed": meta.get("feed"),
            "argv": meta.get("argv"),
            "env": meta.get("env"),
            "text": text,
        }
    with open(os.path.join(BASE, "pty_digest.json"), "w", encoding="utf-8") as f:
        json.dump(digest, f, ensure_ascii=False, indent=2)
    print(f"digest scenes: {len(digest)}")


if __name__ == "__main__":
    main()
