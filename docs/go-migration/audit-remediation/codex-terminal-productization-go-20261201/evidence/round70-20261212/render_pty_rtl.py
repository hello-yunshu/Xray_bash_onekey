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
import re
import sys
import unicodedata

import pyte
from PIL import Image, ImageDraw, ImageFont
from fontTools.ttLib import TTFont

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


def cell_color(value, default):
    if value == "default":
        return default
    if value in PALETTE:
        return PALETTE[value][0]
    if value and re.fullmatch(r"#?[0-9a-fA-F]{6}", value):
        return "#" + value.lstrip("#")
    return default


def cell_colors(cell):
    fg = cell_color(cell.fg, PALETTE["default"][0])
    bg = cell_color(cell.bg, PALETTE["default"][1])
    return (bg, fg) if cell.reverse else (fg, bg)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--cols", type=int, default=80)
    ap.add_argument("--rows", type=int, default=24)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--name", default="")
    # Persian glyphs are wider than a 9 px monospace cell, so right-to-left
    # captures are rendered with a smaller face instead of clipped glyphs. The
    # grid, colours and cell positions are unchanged.
    ap.add_argument("--font-size", type=int, default=15)
    args = ap.parse_args()

    raw = open(args.input, "rb").read().decode("utf-8", "replace")
    # pyte stops filling the row at a zero-width joiner, which silently drops
    # the rest of a Persian word ("به‌روزرسانی" rendered as "به"). A real
    # terminal draws ZWNJ as a zero-width cell, so removing it before the
    # emulator reproduces the operator's screen instead of inventing a
    # truncation. The raw capture keeps the original bytes.
    for zero_width in ("\u200c", "\u200d", "\u200b"):
        raw = raw.replace(zero_width, "")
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
                font = ImageFont.truetype(path, args.font_size)
                break
            except OSError:
                continue
    if font is None:
        font = ImageFont.load_default()

    # Evidence renders may mix Chinese, Persian, Cyrillic, Korean and symbols.
    # Pick a covering face per character instead of silently drawing tofu boxes.
    fallback_paths = [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    faces = []
    cmap = {}
    for path in fallback_paths:
        face = ImageFont.truetype(path, args.font_size)
        tt = TTFont(path, fontNumber=0)
        codes = set()
        for table in tt["cmap"].tables:
            codes.update(table.cmap)
        faces.append(face)
        cmap[path] = codes
    primary_path = chartype if chartype and os.path.exists(chartype) else fallback_paths[-1]
    def face_for(ch):
        cp = ord(ch)
        for path, face in zip(fallback_paths, faces):
            if cp in cmap[path]:
                return face
        if cp in cmap.get(primary_path, set()):
            return font
        raise RuntimeError("evidence font has no glyph for U+%04X %r" % (cp, ch))

    cw, ch = 9, 20
    pad = 12
    img = Image.new("RGB", (args.cols * cw + pad * 2, args.rows * ch + pad * 2), PALETTE["default"][1])
    draw = ImageDraw.Draw(img)
    for y in range(args.rows):
        for x in range(args.cols):
            _, bg = cell_colors(screen.buffer[y][x])
            left, top = pad + x * cw, pad + y * ch
            draw.rectangle((left, top, left + cw - 1, top + ch - 1), fill=bg)
    # Each glyph is drawn into its own cell-sized tile and then pasted. A
    # proportional glyph (Arabic in a monospace font, for example) is clipped to
    # its cell instead of bleeding over the neighbour, which is what a real
    # fixed-pitch terminal does; without this a right-to-left capture looks like
    # overlapping text that the operator never saw.
    arabic_re = re.compile(r"[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\ufb50-\ufdff\ufe70-\ufeff]")
    arabic_cells = set()
    for y in range(args.rows):
        x = 0
        while x < args.cols:
            cell = screen.buffer[y][x]
            if not cell.data or not arabic_re.search(cell.data[0]):
                x += 1
                continue
            start = x
            chars = []
            while x < args.cols:
                current = screen.buffer[y][x]
                if not current.data or current.data == " " or not arabic_re.search(current.data[0]):
                    break
                chars.append(current.data)
                arabic_cells.add((y, x))
                x += 1
            text = "".join(chars)
            fg, _ = cell_colors(cell)
            face = face_for(text[0])
            probe = ImageDraw.Draw(Image.new("RGBA", (8, 8)))
            bbox = probe.textbbox((0, 0), text, font=face, direction="rtl", language="fa")
            tw, th = max(1, bbox[2] - bbox[0] + 4), max(1, bbox[3] - bbox[1] + 4)
            tile = Image.new("RGBA", (tw, th), (0, 0, 0, 0))
            ImageDraw.Draw(tile).text((2 - bbox[0], 2 - bbox[1]), text, font=face, fill=fg, direction="rtl", language="fa")
            img.paste(tile, (pad + start * cw, pad + y * ch), tile)
    for y in range(args.rows):
        for x in range(args.cols):
            if (y, x) in arabic_cells:
                continue
            cell = screen.buffer[y][x]
            if not cell.data or cell.data == " ":
                continue
            fg, _ = cell_colors(cell)
            # CJK glyphs occupy two terminal cells. pyte stores the glyph in
            # the first and a placeholder in the second; drawing it into a
            # one-cell tile clips Chinese text into unreadable fragments.
            wide = any(unicodedata.east_asian_width(ch) in ("W", "F") for ch in cell.data)
            width = cw * 2 if wide else cw
            tile = Image.new("RGBA", (width, ch), (0, 0, 0, 0))
            # pyte cells can contain a combining sequence; choose by first char
            # and let the face shape the complete cell.
            cell_font = face_for(cell.data[0])
            ImageDraw.Draw(tile).text((0, 0), cell.data, font=cell_font, fill=fg)
            img.paste(tile, (pad + x * cw, pad + y * ch), tile)
    png_path = os.path.join(args.outdir, base + ".png")
    img.save(png_path)

    print("rendered %s -> %s , %s" % (args.input, text_path, png_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
