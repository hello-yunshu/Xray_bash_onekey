#!/usr/bin/env python3
"""Render round-4 PTY transcripts into redacted, human-viewable frames.

Same cell model, fonts and redaction rules as the round-3 renderer
(`r3-harness/build_frames.py`), so a round-3 frame and a round-4 frame of the
same page can be placed side by side without the comparison being an artefact
of the renderer.

Three outputs:

1. `screens/`      one PNG per transcript, final screen.
2. `before-after/` round-3 frame vs round-4 frame for the pages this round
   changed, so the reviewer sees what moved.
3. `flows/`        multi-panel strips of the shortcuts that were fixed: the
   page as drawn, the state after the key, and the state after returning.

Usage: build_frames_r4.py --round4 <redacted dir> --round3-screens <dir> --out <dir>
"""
import argparse
import json
import re
import unicodedata
from pathlib import Path

import pyte
from PIL import Image, ImageDraw, ImageFont

REDACTIONS = [
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
     "00000000-0000-4000-8000-000000000000"),
    (re.compile(r"pbk=[A-Za-z0-9_-]+"), "pbk=REDACTED_PUBLIC_KEY"),
    (re.compile(r"sid=[A-Za-z0-9]+"), "sid=REDACTED"),
    (re.compile(r"shortId=[A-Za-z0-9]+"), "shortId=REDACTED"),
    (re.compile(r'"shortIds":\s*\[[^\]]*\]'), '"shortIds": ["REDACTED"]'),
    (re.compile(r'"shareUri":\s*"[^"]*"'), '"shareUri": "REDACTED"'),
    (re.compile(r'"oldShareUri":\s*"[^"]*"'), '"oldShareUri": "REDACTED"'),
]

DEFAULT_BG = (15, 19, 25)
FOREGROUND = {
    "default": (216, 222, 233), "black": (0, 0, 0), "red": (205, 0, 0),
    "green": (0, 205, 0), "yellow": (205, 205, 0), "blue": (0, 0, 238),
    "magenta": (205, 0, 205), "cyan": (0, 205, 205), "white": (229, 229, 229),
    "brightblack": (127, 127, 127), "brightred": (255, 0, 0),
    "brightgreen": (0, 255, 0), "brightyellow": (255, 255, 0),
    "brightblue": (92, 92, 255), "brightmagenta": (255, 0, 255),
    "brightcyan": (0, 255, 255), "brightwhite": (255, 255, 255),
}

# Transcripts produced by r4_shortcuts.py carry no geometry suffix; that harness
# always drives an 80x24 window.
DEFAULT_GEOMETRY = (80, 24)

# Pages this round touched. before = round-3 frame, after = round-4 frame.
# Pages this round changed. The "before" side is the pre-fix candidate
# (3acfc62 / idleleo 5d2f27ce) driven by the same harness, or the round-3 frame
# where the page markup itself moved; the "after" side is the final candidate.
COMPARISONS = [
    ("users page: ? must show help and stay on the page",
     "before/repro-users-question-zh", "verify-users-help-zh"),
    ("users page: L must return to the same task page",
     "before/repro-users-language-zh", "verify-users-language-zh"),
    ("certificate status: ? was an invalid option",
     "before/probe-cert-q", "verify-cert-status-help-zh"),
    ("add-user field: ? was taken as the user name",
     "before/probe-adduser-question-as-name", "input-page-help-zh"),
    ("certificate status: footer now advertises what it honours",
     "round3:cert-status-zh-80x24", "cert-status-zh-80x24"),
]

# Key pages in real interaction order: [transcript, caption]
# Key pages in real interaction order: [transcript, caption]
FLOWS = [
    ("users-shortcuts", "users page: ? then L", [
        ("verify-users-zh", "1. users page as drawn"),
        ("verify-users-help-zh", "2. after ?  (help shown)"),
        ("verify-users-help-return-zh", "3. after 0  (same users page)"),
        ("verify-users-language-zh", "4. after L  (language chooser)"),
        ("verify-users-after-language-en", "5. after 2  (same page, English)"),
        ("verify-users-after-language-back-en", "6. after 0  (parent page, English)"),
    ]),
    ("cert-detail-shortcuts", "certificate status: ?, invalid input, L, 0", [
        ("verify-cert-status-zh", "1. status page as drawn"),
        ("verify-cert-status-help-zh", "2. after ?  (help shown)"),
        ("verify-cert-status-invalid-zh", "3. after x  (rejected, page kept)"),
        ("verify-cert-status-language-zh", "4. after L  (language chooser)"),
        ("verify-cert-status-after-language-en", "5. after 2  (status page, English)"),
        ("verify-cert-menu-return-en", "6. after 0  (parent menu, English)"),
    ]),
    ("input-page-shortcuts", "add-user field: ?, L, cancel", [
        ("input-page-zh", "1. name field as drawn"),
        ("input-page-help-zh", "2. after ?  (help, name not taken)"),
        ("input-page-help-return-zh", "3. after 0  (field, still empty)"),
        ("input-page-after-language-en", "4. after L then 2  (field, English)"),
        ("input-page-cancel-en", "5. after 0  (cancelled, nothing written)"),
        ("input-page-after-cancel-en", "6. after 0  (users page, English)"),
    ]),
]


def parse_geometry(name: str) -> tuple[int, int]:
    match = re.search(r"-(\d+)x(\d+)$", name)
    if match:
        return int(match.group(1)), int(match.group(2))
    return DEFAULT_GEOMETRY


def color(value, default):
    if value in FOREGROUND:
        return FOREGROUND[value]
    if isinstance(value, str) and len(value) == 6:
        try:
            return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))
        except ValueError:
            pass
    return default


def redact(raw: bytes) -> tuple[bytes, list[dict]]:
    text = raw.decode("utf-8", errors="surrogateescape")
    seen = []
    for pattern, replacement in REDACTIONS:
        text, count = pattern.subn(replacement, text)
        if count:
            seen.append({"pattern": pattern.pattern, "matches": count, "replacement": replacement})
    return text.encode("utf-8", errors="surrogateescape"), seen


def load_fonts() -> dict[str, ImageFont.FreeTypeFont]:
    return {
        "ascii": ImageFont.truetype("/System/Library/Fonts/Menlo.ttc", 13),
        "cjk": ImageFont.truetype("/System/Library/Fonts/STHeiti Medium.ttc", 14),
        "hangul": ImageFont.truetype("/System/Library/Fonts/AppleSDGothicNeo.ttc", 14),
        "arabic": ImageFont.truetype("/System/Library/Fonts/Supplemental/Arial Unicode.ttf", 13),
        "label": ImageFont.truetype("/System/Library/Fonts/Menlo.ttc", 15),
    }


FONTS = load_fonts()
CELL_W, CELL_H, PADDING = 8, 22, 18


def pick_font(char: str) -> ImageFont.FreeTypeFont:
    name = unicodedata.name(char, "")
    wide = unicodedata.east_asian_width(char) in ("W", "F")
    if "HANGUL" in name:
        return FONTS["hangul"]
    if "ARABIC" in name or "\u0600" <= char <= "\u06ff" or "\ufb50" <= char <= "\ufdff":
        return FONTS["arabic"]
    if wide or any(script in name for script in ("CJK", "IDEOGRAPHIC", "HIRAGANA", "KATAKANA")):
        return FONTS["cjk"]
    return FONTS["ascii"]


def render(raw: bytes, columns: int, rows: int, output: Path) -> None:
    screen = pyte.Screen(columns, rows)
    pyte.Stream(screen).feed(raw.decode("utf-8", errors="replace"))
    image = Image.new(
        "RGB",
        (columns * CELL_W + 2 * PADDING, rows * CELL_H + 2 * PADDING),
        DEFAULT_BG,
    )
    draw = ImageDraw.Draw(image)
    for y in range(rows):
        for x in range(columns):
            cell = screen.buffer[y][x]
            background = color(cell.bg, DEFAULT_BG) if cell.bg != "default" else DEFAULT_BG
            x0, y0 = PADDING + x * CELL_W, PADDING + y * CELL_H
            draw.rectangle((x0, y0, x0 + CELL_W - 1, y0 + CELL_H - 1), fill=background)
    for y in range(rows):
        for x in range(columns):
            cell = screen.buffer[y][x]
            if not cell.data or cell.data == " ":
                continue
            x0, y0 = PADDING + x * CELL_W, PADDING + y * CELL_H
            draw.text(
                (x0, y0), cell.data,
                font=pick_font(cell.data[0]),
                fill=color(cell.fg, FOREGROUND["default"]),
            )
    output.parent.mkdir(parents=True, exist_ok=True)
    image.save(output)


def strip(panels: list[tuple[Path, str]], output: Path, title: str) -> None:
    """Lay the panels out two per row so a six-step flow stays readable.

    A single column of six 80x24 frames is 1500 pixels tall; scaled into a
    document it is unreadable, which defeats the purpose of the sheet.
    """
    images = [Image.open(path).convert("RGB") for path, _ in panels]
    cell_w = max(image.width for image in images)
    cell_h = max(image.height for image in images)
    columns = 2
    rows = (len(images) + columns - 1) // columns
    gap, header, caption = 16, 44, 26
    canvas = Image.new(
        "RGB",
        (columns * cell_w + (columns - 1) * gap, header + rows * (caption + cell_h + gap)),
        (24, 28, 36),
    )
    draw = ImageDraw.Draw(canvas)
    draw.text((12, 14), title, font=FONTS["label"], fill=(226, 232, 240))
    for index, (image, (_, text)) in enumerate(zip(images, panels)):
        column, row = index % columns, index // columns
        x = column * (cell_w + gap)
        y = header + row * (caption + cell_h + gap)
        draw.text((x + 12, y), text, font=FONTS["label"], fill=(148, 163, 184))
        canvas.paste(image, (x, y + caption))
    output.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(output)


def side_by_side(before: Path, after: Path, output: Path, label: str) -> None:
    left = Image.open(before).convert("RGB")
    right = Image.open(after).convert("RGB")
    height = max(left.height, right.height)
    gap, header = 24, 64
    canvas = Image.new("RGB", (left.width + right.width + gap, height + header), (24, 28, 36))
    canvas.paste(left, (0, header))
    canvas.paste(right, (left.width + gap, header))
    draw = ImageDraw.Draw(canvas)
    draw.text((10, 8), label, font=FONTS["label"], fill=(226, 232, 240))
    draw.text((10, 34), "BEFORE  round 3", font=FONTS["label"], fill=(220, 120, 120))
    draw.text((left.width + gap + 10, 34), "AFTER  round 4",
              font=FONTS["label"], fill=(140, 210, 140))
    output.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(output)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--round4", type=Path, required=True)
    parser.add_argument("--round3-screens", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    shots = args.out / "screens"
    shots.mkdir(parents=True, exist_ok=True)

    manifest: dict = {"renderer": "build_frames_r4.py", "cell": [CELL_W, CELL_H, PADDING],
                      "frames": [], "comparisons": [], "flows": []}

    for source in sorted(args.round4.glob("*.pty.log")):
        name = source.name[: -len(".pty.log")]
        raw = source.read_bytes()
        cleaned, hits = redact(raw)
        target = args.round4 / source.name
        if cleaned != raw:
            target.write_bytes(cleaned)
        columns, rows = parse_geometry(name)
        png = shots / f"{name}.png"
        render(cleaned, columns, rows, png)
        entry = {"name": name, "columns": columns, "rows": rows,
                 "transcript": str(target.relative_to(args.out.parent)),
                 "png": str(png.relative_to(args.out))}
        if hits:
            entry["redactions"] = hits
        manifest["frames"].append(entry)

    for label, before_name, after_name in COMPARISONS:
        if before_name.startswith("round3:"):
            before = args.round3_screens / f"{before_name.split(':', 1)[1]}.png"
        else:
            before = args.out / f"{before_name}.png"
        after = shots / f"{after_name}.png"
        if not before.exists() or not after.exists():
            manifest["comparisons"].append({"label": label, "skipped": str(before)})
            continue
        out = args.out / "before-after" / f"{after_name}.png"
        side_by_side(before, after, out, label)
        manifest["comparisons"].append({
            "label": label, "before": str(before), "after": str(after),
            "output": str(out.relative_to(args.out)),
        })

    for slug, title, steps in FLOWS:
        panels = []
        for name, caption in steps:
            png = shots / f"{name}.png"
            if not png.exists():
                manifest["flows"].append({"slug": slug, "skipped": name})
                panels = []
                break
            panels.append((png, caption))
        if not panels:
            continue
        out = args.out / "flows" / f"{slug}.png"
        strip(panels, out, title)
        manifest["flows"].append({"slug": slug, "title": title,
                                  "output": str(out.relative_to(args.out)),
                                  "steps": [name for name, _ in steps]})

    # The port preview renders a real share URI on purpose, and the business
    # JSON carries the same material. The transcripts are cleaned as they are
    # rendered; the JSON and log artefacts need the same pass or the delivered
    # tree still carries the live UUID, Reality key and short id.
    aux = []
    for pattern in ("business/*.json", "business/*.txt", "cli-i18n/*.txt", "rtl/*.txt"):
        for path in sorted(args.out.glob(pattern)):
            raw = path.read_bytes()
            cleaned, hits = redact(raw)
            if cleaned != raw:
                path.write_bytes(cleaned)
            if hits:
                aux.append({"path": str(path.relative_to(args.out)), "redactions": hits})
            else:
                aux.append({"path": str(path.relative_to(args.out)), "redactions": []})
    manifest["artefactRedactions"] = aux

    (args.out / "frame-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"frames={len(manifest['frames'])} comparisons={len(manifest['comparisons'])} "
          f"flows={len(manifest['flows'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
