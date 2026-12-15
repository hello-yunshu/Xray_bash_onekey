#!/usr/bin/env python3
"""Offline consistency checks for the captured real result-ok evidence."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parent
checks: list[tuple[str, bool]] = []


def check(name: str, condition: bool) -> None:
    checks.append((name, condition))


candidate = (ROOT / "candidate.txt").read_text().split()[0]
xray = (ROOT / "xray.txt").read_text().split()[0]
install = json.loads((ROOT / "install.json").read_text())
check("candidate hash is the 33be8a0 candidate", candidate == "dacf58d513be9efa66b2215ce3acf202d8a0b1854b92868a4d95bdadacfd3780")
check("Xray install completed and service was active", install.get("serviceActive") == "active" and install.get("validatorExit") == 0)
check("service remained active after transaction", (ROOT / "service-before.txt").read_text().strip() == "active" and (ROOT / "service-after.txt").read_text().strip() == "active")
check("listener moved from 443 to 8443", ":443 " in (ROOT / "listeners-before.txt").read_text() and ":8443 " in (ROOT / "listeners-after.txt").read_text())
check("Go config reports new port 8443", (ROOT / "inbound-port-after.txt").read_text().strip() == "8443")
check("live client fetched content before and after", (ROOT / "client-before.txt").read_text().strip() == "301 167" and (ROOT / "client-after.txt").read_text().strip() == "301 167")
check("disposable Docker container was removed", (ROOT / "container-removed.txt").read_text().strip() == "absent_after_exit_cleanup")

preview = "\n".join(" ".join(line.split()) for line in (ROOT / "frames/result-ok-preview-en-80x24.render.txt").read_text().splitlines())
result = "\n".join(" ".join(line.split()) for line in (ROOT / "frames/result-ok-en-80x24.render.txt").read_text().splitlines())
for label, text, parts in (
    ("preview has old/new ports and default cancel", preview, ("Current port: 443", "New port: 8443", "0 Cancel (default)", "Confirm ›")),
    ("success page states commit, validation, service and client result", result, ("Public port changed successfully", "Configuration committed", "Configuration validated", "Xray service is running", "Client request on the new port succeeded", "Choose an action")),
):
    check(label, all(part in text for part in parts))
check("both real 80x24 screenshots exist", all((ROOT / f"frames/{n}.png").is_file() for n in ("result-ok-preview-en-80x24-r4", "result-ok-en-80x24-r4")))

redaction_patterns = (
    re.compile(rb"(?:vless|vmess|trojan|ss)://[^\s\x1b]+", re.I),
    re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    re.compile(rb"(?i)(pbk|publicKey|shortId|sid)=([A-Za-z0-9_+/=-]{6,})"),
)
texts = [p for p in ROOT.rglob("*") if p.is_file() and p.suffix.lower() in {".txt", ".json", ".log", ".md", ".py", ".sh"} and p.name != "SHA256SUMS"]
redaction_clean = all(not pattern.search(p.read_bytes()) for p in texts for pattern in redaction_patterns)
check(f"redaction scan clean ({len(texts)} text files)", redaction_clean)

manifest = ROOT / "SHA256SUMS"
manifest_ok = manifest.is_file()
if manifest_ok:
    for line in manifest.read_text().splitlines():
        expected, rel = line.split("  ", 1)
        path = ROOT / rel
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            manifest_ok = False
            break
check("evidence SHA256SUMS verifies", manifest_ok)

for name, passed in checks:
    print(("PASS" if passed else "FAIL") + " " + name)
print(f"result-ok evidence checks: {sum(ok for _, ok in checks)}/{len(checks)}")
raise SystemExit(0 if all(ok for _, ok in checks) else 1)
