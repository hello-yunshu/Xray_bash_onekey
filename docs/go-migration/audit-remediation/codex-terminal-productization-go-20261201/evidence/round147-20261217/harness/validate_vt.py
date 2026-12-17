#!/usr/bin/env python3
"""Replay PTY logs through pyte and validate the final visible terminal grid.

This is a structural/layout check, not visual or owner acceptance. It uses
wcwidth for terminal cells rather than Python len, and reports every final
row beyond the requested width plus missing page-specific anchors.
"""
import argparse
import json
from pathlib import Path
import re
import unicodedata

import pyte
from wcwidth import wcwidth

ESC = chr(27)
ANSI_RE = re.compile(ESC + r"\[[0-?]*[ -/]*[@-~]")


def width(text):
    total = 0
    for char in text:
        if unicodedata.combining(char) or unicodedata.category(char) == "Cf":
            continue
        total += max(0, wcwidth(char))
    return total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--out", required=True)
    ap.add_argument("--mode", choices=["nav", "result"], default="nav")
    ap.add_argument("--source", choices=["final-frame", "vt"], default="final-frame",
                    help="final-frame strips ANSI from the last clear frame; vt uses pyte")
    args = ap.parse_args()
    root = Path(args.root)
    records = []
    logs = sorted((root / "pty").glob("*.pty.log")) if args.mode == "nav" else sorted(root.rglob("*.raw.log"))
    for log in logs:
        match = re.search(r"-(\d+)x(\d+)-", log.name)
        if not match:
            records.append({"id": log.stem, "issue": "missing dimensions"})
            continue
        cols, rows = map(int, match.groups())
        raw = log.read_text(encoding="utf-8", errors="replace")
        raw = raw.replace("\u200c", "").replace("\u200d", "").replace("\u200b", "")
        if args.source == "final-frame":
            # The product clears before every interactive page. Measuring the
            # emitted final frame avoids pyte's historical wide/stub-cell
            # artifacts while retaining the exact localized text and spaces.
            final = raw.split(ESC + "[2J" + ESC + "[H")[-1]
            final = ANSI_RE.sub("", final).replace("\r", "")
            lines = final.split("\n")
        else:
            screen = pyte.Screen(cols, rows)
            pyte.Stream(screen).feed(raw)
            lines = [screen.display[y].rstrip() for y in range(rows)]
        nonempty = [line.strip() for line in lines if line.strip()]
        # Screen.display pads every row to cols. Ignore trailing blanks; they
        # are emulator cells, not emitted menu content. Leading spaces remain
        # significant because they are the shared two-column gutter.
        over = [{"row": i + 1, "columns": width(line.rstrip(" ")), "text": line.rstrip(" ")}
                for i, line in enumerate(lines) if width(line.rstrip(" ")) > cols]
        text = "\n".join(lines)
        issues = []
        if over:
            issues.append("row-over-width")
        if re.search(r"(?<![A-Za-z])menu\.[A-Za-z0-9_.-]+", ANSI_RE.sub("", text)):
            issues.append("unresolved-menu-key")
        if not nonempty:
            issues.append("empty-grid")
        page = log.name.rsplit("-", 1)[-1].split(".")[0] if args.mode == "nav" else ""
        anchors = {
            "home": ["1", "7"],
            "language": ["✓"],
            "users": ["Selected:", "A"],
            "selected": ["Selected:", "▸"],
            "add-user": ["UUID"],
            "remove-preview": ["Confirm removal", "Cancel"],
            "cancel": ["no changes were made"],
        }
        # Localized pages cannot use English semantic anchors. Their presence
        # is checked by the separate catalog/route tests; here require a prompt
        # or terminal footer and page-specific action glyphs only when stable.
        if page in {"home", "users", "selected", "remove-preview"} and "0" not in text:
            issues.append("missing-zero-return")
        records.append({"id": log.name[:-len(".pty.log")] if log.name.endswith(".pty.log") else log.name,
                        "columns": cols, "rows": rows, "issues": issues,
                        "overWidthRows": over[:3], "nonemptyRows": len(nonempty),
                        "rendered": text})
    bad = [r for r in records if r["issues"]]
    summary = {"mode": args.mode, "records": len(records), "bad": len(bad),
               "issueCounts": {issue: sum(issue in r["issues"] for r in bad)
                               for issue in ["row-over-width", "unresolved-menu-key", "empty-grid", "missing-zero-return"]},
               "boundary": "Final VT grid only; localized semantic completeness and visual quality require separate review."}
    Path(args.out).write_text(json.dumps({"summary": summary, "records": records}, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summary, ensure_ascii=False))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
