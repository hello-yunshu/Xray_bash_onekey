#!/usr/bin/env python3
"""Render a right-to-left screen for review, clearly marked as a reference.

A PTY terminal does not perform the Unicode bidi algorithm: the bytes of a
Persian sentence arrive in logical order and the cells are filled left to right,
so the operator sees the words in reverse reading order with unjoined letters.
That is what the raw capture shows and what the product actually produces. To
let a reviewer read the same content, this renderer applies Arabic reshaping
(presentation forms, joined letters) and the bidi algorithm to the *text* that
was captured, and labels the image so it can never be mistaken for the raw PTY
screen.

Usage:
  rtl_render.py --text <capture.render.txt> --out <png> --title "<banner>"
"""
import argparse

import arabic_reshaper
from bidi.algorithm import get_display
from PIL import Image, ImageDraw, ImageFont

BG = "#1b1f27"
FG = "#d8dee9"
BANNER = "#e5c07b"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--font", default="/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
    ap.add_argument("--size", type=int, default=15)
    # DejaVuSans carries the Arabic block but not the Presentation Forms-B
    # glyphs, so reshaping would draw boxes. Reordering alone keeps the reading
    # order correct with isolated letter forms, which is what the font can show.
    ap.add_argument("--reshape", action="store_true")
    args = ap.parse_args()

    lines = open(args.text, encoding="utf-8").read().splitlines()
    font = ImageFont.truetype(args.font, args.size)
    small = ImageFont.truetype(args.font, 12)
    line_h = args.size + 7
    pad = 14
    width = 760
    height = pad * 2 + line_h * (len(lines) + 2)
    img = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(img)
    draw.text((pad, pad), args.title, font=small, fill=BANNER)
    y = pad + line_h * 1.4
    for raw in lines:
        text = raw.rstrip()
        if text:
            # libraqm performs the bidi algorithm and Arabic shaping itself, so
            # the logical string is passed through unchanged and anchored to the
            # right edge: pre-reordering here would reverse it twice.
            right = width - pad
            draw.text((right, y), text, font=font, fill=FG, direction="rtl", anchor="ra")
        y += line_h
    img.save(args.out)
    print("rtl reference -> %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
