#!/usr/bin/env python3
"""Offline consistency checks for the real Chinese home-narrow PTY capture."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
checks: list[tuple[str, bool]] = []


def check(name: str, ok: bool) -> None:
    checks.append((name, ok))


candidate = (ROOT / "evidence/candidate.txt").read_text().split()[0]
installed = json.loads((ROOT / "evidence/install.json").read_text())
screen = "\n".join(" ".join(line.split()) for line in (ROOT / "frames/home-narrow-zh-40x24.render.txt").read_text().splitlines())
check("candidate binary matches 33be8a0", candidate == "dacf58d513be9efa66b2215ce3acf202d8a0b1854b92868a4d95bdadacfd3780")
check("real Xray install and service are active", installed.get("serviceActive") == "active" and (ROOT / "evidence/service-active.txt").read_text().strip() == "active")
check("real Reality/raw listener is on 443", "*:443 " in (ROOT / "evidence/listeners.txt").read_text())
check("disposable container was removed", (ROOT / "evidence/container-removed.txt").read_text().strip() == "absent_after_exit_cleanup")
check("40x24 screen has live state, seven menu entries and prompt", all(x in screen for x in ("Xray：运行中", "Reality + raw", "对外入口端口：443", "用户数：1", "1 节点与分享", "7 系统设置", "选择操作")))
check("actual 40x24 screenshot exists", (ROOT / "frames/home-narrow-zh-40x24-r4.png").is_file())

patterns = (
    re.compile(rb"(?:vless|vmess|trojan|ss)://[^\s\x1b]+", re.I),
    re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    re.compile(rb"(?i)(pbk|publicKey|shortId|sid)=([A-Za-z0-9_+/=-]{6,})"),
)
files = [p for p in ROOT.rglob("*") if p.is_file() and p.suffix.lower() in {".txt", ".json", ".log", ".md", ".py", ".sh"} and p.name != "SHA256SUMS"]
clean = all(not rx.search(p.read_bytes()) for p in files for rx in patterns)
check(f"redaction scan clean ({len(files)} text files)", clean)

manifest = ROOT / "SHA256SUMS"
manifest_ok = manifest.is_file()
if manifest_ok:
    for line in manifest.read_text().splitlines():
        want, rel = line.split("  ", 1)
        f = ROOT / rel
        if not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != want:
            manifest_ok = False
            break
check("evidence SHA256SUMS verifies", manifest_ok)

for name, ok in checks:
    print(("PASS" if ok else "FAIL") + " " + name)
print(f"home-narrow evidence checks: {sum(ok for _, ok in checks)}/{len(checks)}")
raise SystemExit(0 if all(ok for _, ok in checks) else 1)
