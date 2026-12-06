#!/usr/bin/env python3
"""Render PTY bytes into an ANSI-aware terminal screen and PNG."""
import argparse
import os
import re
import sys

import pyte
from PIL import Image, ImageDraw, ImageFont

PALETTE = {
    "default": ("#d8dee9", "#1b1f27"),
    "black": ("#3b4252", "#1b1f27"), "red": ("#e06c75", "#1b1f27"),
    "green": ("#98c379", "#1b1f27"), "brown": ("#e5c07b", "#1b1f27"),
    "blue": ("#61afef", "#1b1f27"), "magenta": ("#c678dd", "#1b1f27"),
    "cyan": ("#56b6c2", "#1b1f27"), "white": ("#dcdfe4", "#1b1f27"),
    "brightblack": ("#808080", "#1b1f27"), "brightred": ("#ff5555", "#1b1f27"),
    "brightgreen": ("#00ff00", "#1b1f27"), "brightbrown": ("#ffff55", "#1b1f27"),
    "brightblue": ("#5555ff", "#1b1f27"), "brightmagenta": ("#ff55ff", "#1b1f27"),
    "brightcyan": ("#55ffff", "#1b1f27"), "brightwhite": ("#ffffff", "#1b1f27"),
}


def color(value, default):
    if value == "default":
        return default
    if value in PALETTE:
        return PALETTE[value][0]
    if value and re.fullmatch(r"#?[0-9a-fA-F]{6}", value):
        return "#" + value.lstrip("#")
    return default


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--cols", type=int, required=True)
    ap.add_argument("--rows", type=int, required=True)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--name", required=True)
    args = ap.parse_args()
    raw = open(args.input, "rb").read().decode("utf-8", "replace")
    for zero_width in ("\u200c", "\u200d", "\u200b"):
        raw = raw.replace(zero_width, "")
    screen = pyte.Screen(args.cols, args.rows)
    pyte.Stream(screen).feed(raw)
    os.makedirs(args.outdir, exist_ok=True)
    lines = [screen.display[i].rstrip() for i in range(args.rows)]
    with open(os.path.join(args.outdir, args.name + ".render.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 15)
    cw, ch, pad = 9, 20, 12
    bg_default = "#1b1f27"
    img = Image.new("RGB", (args.cols*cw+2*pad, args.rows*ch+2*pad), bg_default)
    draw = ImageDraw.Draw(img)
    for y in range(args.rows):
        for x in range(args.cols):
            c = screen.buffer[y][x]
            bg = color(c.bg, bg_default)
            if c.reverse:
                bg = color(c.fg, PALETTE["default"][0])
            box = (pad+x*cw, pad+y*ch, pad+x*cw+cw-1, pad+y*ch+ch-1)
            draw.rectangle(box, fill=bg)
    for y in range(args.rows):
        for x in range(args.cols):
            c = screen.buffer[y][x]
            fg = color(c.fg, PALETTE["default"][0])
            if c.reverse:
                fg = color(c.bg, bg_default)
            if c.data and c.data != " ":
                tile = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
                ImageDraw.Draw(tile).text((0, 0), c.data, font=font, fill=fg)
                img.paste(tile, (pad+x*cw, pad+y*ch), tile)
    img.save(os.path.join(args.outdir, args.name + ".png"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
