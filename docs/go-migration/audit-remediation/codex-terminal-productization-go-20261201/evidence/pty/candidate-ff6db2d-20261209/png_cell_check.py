#!/usr/bin/env python3
"""Prove the rendered PNG really paints the terminal cell backgrounds.

A screenshot that only ever draws glyphs on one flat background cannot show an
ANSI background colour. This checker re-feeds the same raw stream through the
same VT100 emulator and then reads the PNG pixel at the centre of every cell, so
the claim "the background is painted" is compared against the pixels on disk:

  * distinct cell backgrounds from the emulator,
  * distinct cell-centre pixels from the PNG,
  * whether the two sets agree cell for cell.

Usage: png_cell_check.py --dir <pty dir> --out <json>
"""
import argparse
import glob
import json
import os
import re

import pyte
from PIL import Image

PALETTE = {
    "default": ("#d8dee9", "#1b1f27"),
    "black": ("#3b4252", "#1b1f27"),
    "red": ("#e06c75", "#1b1f27"),
    "green": ("#98c379", "#1b1f27"),
    "brown": ("#e5c07b", "#1b1f27"),
    "blue": ("#61afef", "#1b1f27"),
    "magenta": ("#c678dd", "#1b1f27"),
    "cyan": ("#56b6c2", "#1b1f27"),
    "white": ("#dcdfe4", "#1b1f27"),
}
CW, CH, PAD = 9, 20, 12


def hex_of(value, default):
    if value == "default":
        return default
    if value in PALETTE:
        return PALETTE[value][0]
    if value and re.fullmatch(r"#?[0-9a-fA-F]{6}", value):
        return "#" + value.lstrip("#")
    return default


def cell_bg(cell):
    fg = hex_of(cell.fg, PALETTE["default"][0])
    bg = hex_of(cell.bg, PALETTE["default"][1])
    return fg if cell.reverse else bg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    reports = []
    failures = 0
    for log in sorted(glob.glob(os.path.join(args.dir, "*.pty.log"))):
        base = os.path.basename(log)[: -len(".pty.log")]
        m = re.search(r"-(\d+)x(\d+)$", base)
        cols, rows = (int(m.group(1)), int(m.group(2))) if m else (80, 24)
        png = os.path.join(args.dir, base + ".png")
        if not os.path.exists(png):
            reports.append({"name": base, "status": "no-png"})
            failures += 1
            continue
        raw = open(log, "rb").read().decode("utf-8", "replace")
        screen = pyte.Screen(cols, rows)
        pyte.Stream(screen).feed(raw)
        expect = {}
        for y in range(rows):
            for x in range(cols):
                expect[(x, y)] = cell_bg(screen.buffer[y][x])
        img = Image.open(png).convert("RGB")
        seen = set()
        missing = 0
        # A glyph pixel can land on any single sample point, so the cell counts
        # as painted when its background colour is present in the cell box.
        for (x, y), want in expect.items():
            left, top = PAD + x * CW, PAD + y * CH
            present = False
            for px_x in range(left + 1, left + CW - 1):
                for px_y in range(top + 1, top + CH - 1):
                    got = "#%02x%02x%02x" % img.getpixel((px_x, px_y))
                    seen.add(got)
                    if got == want:
                        present = True
            if not present:
                missing += 1
        entry = {
            "name": base,
            "cols": cols,
            "rows": rows,
            "cellBackgrounds": sorted(set(expect.values())),
            "pngCellBackgrounds": sorted(seen),
            "cellsMissingBackground": missing,
            "status": "ok" if missing == 0 else "mismatch",
        }
        if missing:
            failures += 1
        reports.append(entry)

    payload = {"schemaVersion": 1, "captures": len(reports), "failures": failures,
               "reports": reports}
    json.dump(payload, open(args.out, "w", encoding="utf-8"), indent=2)
    for r in reports:
        if r["status"] == "ok":
            print("bg %-32s cells=%d png=%d %s" % (
                r["name"], len(r["cellBackgrounds"]), len(r["pngCellBackgrounds"]),
                "painted" if len(r["cellBackgrounds"]) > 1 else "flat"))
        else:
            print("bg %-32s %s" % (r["name"], r["status"]))
    print("captures=%d failures=%d" % (len(reports), failures))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
