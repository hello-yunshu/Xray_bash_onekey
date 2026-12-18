#!/usr/bin/env python3
"""Rebuild sanitized PTY frames with a CJK-aware terminal cell renderer.

Terminal geometry remains fixed at one 9px cell per column. East Asian wide
glyphs are painted across their two terminal cells with Noto Sans CJK.
"""
import argparse
import os
import re
import unicodedata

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


def is_wide(value):
    return bool(value) and unicodedata.east_asian_width(value[0]) in {"W", "F"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--cols", type=int, required=True)
    ap.add_argument("--rows", type=int, required=True)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--latin-font", default="/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf")
    ap.add_argument("--cjk-font", default="/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc")
    args = ap.parse_args()
    raw = open(args.input, "rb").read().decode("utf-8", "replace")
    for zero_width in ("\u200c", "\u200d", "\u200b"):
        raw = raw.replace(zero_width, "")
    screen = pyte.Screen(args.cols, args.rows)
    pyte.Stream(screen).feed(raw)
    os.makedirs(args.outdir, exist_ok=True)
    with open(os.path.join(args.outdir, args.name + ".render.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(screen.display[i].rstrip() for i in range(args.rows)) + "\n")

    latin_font = ImageFont.truetype(args.latin_font, 15)
    cjk_font = ImageFont.truetype(args.cjk_font, 15, index=0)
    cw, ch, pad = 9, 20, 12
    bg_default = "#1b1f27"
    img = Image.new("RGB", (args.cols * cw + 2 * pad, args.rows * ch + 2 * pad), bg_default)
    draw = ImageDraw.Draw(img)
    for y in range(args.rows):
        for x in range(args.cols):
            c = screen.buffer[y][x]
            bg = color(c.bg, bg_default)
            if c.reverse:
                bg = color(c.fg, PALETTE["default"][0])
            draw.rectangle((pad + x*cw, pad + y*ch, pad + x*cw + cw - 1, pad + y*ch + ch - 1), fill=bg)
    for y in range(args.rows):
        for x in range(args.cols):
            c = screen.buffer[y][x]
            if not c.data or c.data == " ":
                continue
            fg = color(c.fg, PALETTE["default"][0])
            if c.reverse:
                fg = color(c.bg, bg_default)
            wide = is_wide(c.data)
            font = cjk_font if wide else latin_font
            tile = Image.new("RGBA", (cw * (2 if wide else 1), ch), (0, 0, 0, 0))
            ImageDraw.Draw(tile).text((0, 0), c.data, font=font, fill=fg)
            img.paste(tile, (pad + x*cw, pad + y*ch), tile)
    img.save(os.path.join(args.outdir, args.name + ".png"))


if __name__ == "__main__":
    main()
