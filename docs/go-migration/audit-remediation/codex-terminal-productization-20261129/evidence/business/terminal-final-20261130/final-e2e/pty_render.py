#!/usr/bin/env python3
"""Render a raw PTY capture into a real terminal screen (text + PNG).

pty_capture.py records the raw byte stream; writing those same bytes to a
".screen.log" does not reconstruct what an operator saw. This renderer feeds
the stream through a VT100 emulator (pyte) and renders the resulting screen,
so the evidence shows the actual rows, columns and colours of a given
80x24 / 40x24 / 120x40 terminal.

Usage:
  pty_render.py --input <raw.pty.log> --cols 80 --rows 24 --outdir <dir> [--name base]
"""
import argparse
import os
import sys

import pyte
from PIL import Image, ImageDraw, ImageFont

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


def fg_of(screen, x, y, default):
    char = screen.buffer[y][x]
    if char.fg in PALETTE:
        return PALETTE[char.fg][0]
    if char.fg and char.fg.startswith("#"):
        return char.fg
    return default


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--cols", type=int, default=80)
    ap.add_argument("--rows", type=int, default=24)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--name", default="")
    args = ap.parse_args()

    raw = open(args.input, "rb").read().decode("utf-8", "replace")
    screen = pyte.Screen(args.cols, args.rows)
    stream = pyte.Stream(screen)
    stream.feed(raw)

    base = args.name or os.path.splitext(os.path.basename(args.input))[0]
    os.makedirs(args.outdir, exist_ok=True)

    lines = [screen.display[i].rstrip() for i in range(args.rows)]
    text_path = os.path.join(args.outdir, base + ".render.txt")
    with open(text_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")

    chartype = os.environ.get("PTY_RENDER_FONT", "")
    candidates = [chartype] if chartype else []
    candidates += [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
    ]
    font = None
    for path in candidates:
        if path and os.path.exists(path):
            try:
                font = ImageFont.truetype(path, 15)
                break
            except OSError:
                continue
    if font is None:
        font = ImageFont.load_default()

    cw, ch = 9, 20
    pad = 12
    img = Image.new("RGB", (args.cols * cw + pad * 2, args.rows * ch + pad * 2), PALETTE["default"][1])
    draw = ImageDraw.Draw(img)
    for y in range(args.rows):
        for x in range(args.cols):
            char = screen.buffer[y][x].data
            if not char or char == " ":
                continue
            draw.text((pad + x * cw, pad + y * ch), char, font=font,
                      fill=fg_of(screen, x, y, PALETTE["default"][0]))
    png_path = os.path.join(args.outdir, base + ".png")
    img.save(png_path)

    print("rendered %s -> %s , %s" % (args.input, text_path, png_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
