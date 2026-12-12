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
import subprocess
import sys
import unicodedata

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


def fontconfig_match(pattern):
    """Ask the host's normal fontconfig fallback; never install or hardcode a locale font."""
    try:
        result = subprocess.run(
            ["fc-match", "-f", "%{file}", pattern],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        path = result.stdout.strip()
        return path if path and os.path.exists(path) else ""
    except (OSError, subprocess.SubprocessError):
        return ""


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
    ap.add_argument("--redact-connection-links", action="store_true",
                    help="hide credential URI rows in a rendered connection-details screen")
    args = ap.parse_args()

    raw_bytes = sys.stdin.buffer.read() if args.input == "-" else open(args.input, "rb").read()
    raw = raw_bytes.decode("utf-8", "replace")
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

    if args.redact_connection_links:
        hide = False
        for y in range(args.rows):
            cells = [screen.buffer[y][x] for x in range(args.cols)]
            row = "".join(cell.data for cell in cells)
            compact = row.strip()
            if compact.startswith("After:") or compact.startswith("0  Return"):
                hide = False
            if hide and compact:
                placeholder = "[credential URI hidden]"
                cells = [cell._replace(data=" ") for cell in cells]
                for x, char in enumerate(placeholder[:args.cols]):
                    cells[x] = cells[x]._replace(data=char)
                for x, cell in enumerate(cells):
                    screen.buffer[y][x] = cell
            if compact.startswith("Before:") or compact.startswith("After:"):
                hide = True

    base = args.name or os.path.splitext(os.path.basename(args.input))[0]
    os.makedirs(args.outdir, exist_ok=True)

    lines = [screen.display[i].rstrip() for i in range(args.rows)]
    text_path = os.path.join(args.outdir, base + ".render.txt")
    with open(text_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")

    chartype = os.environ.get("PTY_RENDER_FONT", "")
    candidates = [chartype] if chartype else []
    default_monospace = fontconfig_match("monospace")
    if default_monospace:
        candidates.append(default_monospace)
    candidates += [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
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
    font_cache = {default_monospace: font} if default_monospace else {}
    glyph_font_paths = {}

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
    for y in range(args.rows):
        for x in range(args.cols):
            cell = screen.buffer[y][x]
            if not cell.data or cell.data == " ":
                continue
            fg, _ = cell_colors(cell)
            double_width = any(unicodedata.east_asian_width(char) in {"W", "F"} for char in cell.data)
            glyph_font = font
            if any(ord(char) > 127 for char in cell.data):
                codepoint = ord(cell.data[0])
                if codepoint not in glyph_font_paths:
                    glyph_font_paths[codepoint] = fontconfig_match(f"monospace:charset={codepoint:x}")
                fallback_path = glyph_font_paths[codepoint]
                if fallback_path:
                    if fallback_path not in font_cache:
                        try:
                            font_cache[fallback_path] = ImageFont.truetype(fallback_path, args.font_size)
                        except OSError:
                            font_cache[fallback_path] = font
                    glyph_font = font_cache[fallback_path]
            tile = Image.new("RGBA", (cw * (2 if double_width else 1), ch), (0, 0, 0, 0))
            ImageDraw.Draw(tile).text((0, 0), cell.data, font=glyph_font, fill=fg)
            img.paste(tile, (pad + x * cw, pad + y * ch), tile)
    png_path = os.path.join(args.outdir, base + ".png")
    img.save(png_path)

    print("rendered %s -> %s , %s" % (args.input, text_path, png_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
