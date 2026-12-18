#!/usr/bin/env python3
"""Turn round-3 PTY transcripts into redacted, hash-indexed, human-viewable frames.

Three jobs, in order:

1. redact credential material from the transcript bytes. The preview renders a
   real VLESS URI on purpose (that is the feature), so the stored evidence must
   not carry the live UUID, Reality public key or short id.
2. render the final screen of each transcript to PNG with the same cell model
   the earlier rounds used (pyte + Menlo/STHeiti), so a reviewer can look at the
   frame instead of reading escape codes.
3. build the before/after sheet for the pages that changed, using the frozen
   round-2 frames as "before".

Usage: build_frames.py --round3 <frames dir> --round2 <phase-h dir> --out <dir>
"""
import argparse
import json
import re
from pathlib import Path

import pyte
from PIL import Image, ImageDraw, ImageFont

REDACTIONS = [
    # VLESS UUID in a URI or a bare UUID anywhere in the frame.
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), "00000000-0000-4000-8000-000000000000"),
    (re.compile(r"pbk=[A-Za-z0-9_-]+"), "pbk=REDACTED"),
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

FRAMES = [
    ("home-zh-80x24", 80, 24), ("home-en-80x24", 80, 24), ("home-fr-80x24", 80, 24),
    ("home-fa-80x24", 80, 24), ("home-ru-80x24", 80, 24), ("home-ko-80x24", 80, 24),
    ("home-zh-40x24", 40, 24), ("home-zh-120x40", 120, 40),
    ("home-ascii-40x24", 40, 24), ("home-nocolor-en-80x24", 80, 24),
    ("home-new-zh-80x24", 80, 24), ("home-fault-zh-80x24", 80, 24),
    ("users-en-80x24", 80, 24), ("add-user-input-en-80x24", 80, 24),
    ("add-user-confirm-en-80x24", 80, 24), ("add-user-result-en-80x24", 80, 24),
    ("remove-select-en-80x24", 80, 24), ("remove-preview-en-80x24", 80, 24),
    ("remove-cancel-en-80x24", 80, 24),
    ("nodes-en-80x24", 80, 24), ("port-preview-en-80x24", 80, 24),
    ("port-preview-links-en-80x24", 80, 24),
    ("port-preview-links-en-80x40", 80, 40),
    ("result-error-en-80x24", 80, 24), ("result-error-details-en-80x24", 80, 24),
    ("result-cancel-en-80x24", 80, 24),
    ("result-apply-en-80x24", 80, 24), ("nodes-after-apply-en-80x24", 80, 24),
    ("cert-menu-zh-80x24", 80, 24), ("cert-status-zh-80x24", 80, 24),
    ("cert-renew-confirm-zh-80x24", 80, 24), ("cert-renew-cancel-zh-80x24", 80, 24),
    ("maintenance-zh-80x24", 80, 24), ("updates-menu-zh-80x24", 80, 24),
    ("language-zh-80x24", 80, 24), ("language-cancel-zh-80x24", 80, 24),
]

# page label: (round-2 transcript, round-2 columns, rows, round-3 frame name)
# The "before" side is re-rendered from the frozen round-2 transcript with the
# same cell model, because the round-2 PNGs were drawn with a font stack that
# turned every Chinese glyph into a box and would hide the very difference the
# comparison is meant to show.
COMPARISONS = [
    ("home-zh", "home-zh-80x24", 80, 24, "home-zh-80x24"),
    ("port-preview", "port-preview-80x24", 80, 24, "port-preview-en-80x24"),
    ("cert-status", "cert-status-80x24", 80, 24, "cert-status-zh-80x24"),
    ("cert-renew-confirm", "cert-renew-confirm-80x24", 80, 24, "cert-renew-confirm-zh-80x24"),
    ("result-cancel", "result-cancel-80x24", 80, 24, "result-cancel-en-80x24"),
    ("add-user-confirm", "add-user-confirm-80x24", 80, 24, "add-user-result-en-80x24"),
]


def color(value, default):
    if value in FOREGROUND:
        return FOREGROUND[value]
    if isinstance(value, str) and len(value) == 6:
        try:
            return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))
        except ValueError:
            pass
    return default


def redact(raw: bytes) -> tuple[bytes, list[str]]:
    text = raw.decode("utf-8", errors="surrogateescape")
    seen = []
    for pattern, replacement in REDACTIONS:
        text, count = pattern.subn(replacement, text)
        if count:
            # Record the whole pattern and the number of hits. An earlier version
            # truncated the pattern to fit "pattern+N hits" on one line, which made
            # the manifest unreadable ("[0-9a-f]{8}-[0-9a-f]{4}-[0-9x6").
            seen.append({"pattern": pattern.pattern, "matches": count, "replacement": replacement})
    return text.encode("utf-8", errors="surrogateescape"), seen


def strip_trailing_clear(text: str) -> str:
    """Drop a clear-screen that belongs to the page we are not showing yet.

    A transcript ends the moment the harness matched its token, which can be one
    read after the product started the next page (clear, then compute, then draw).
    Replaying that tail blanks the frame even though the page it captured was
    fully drawn. Only the trailing run of escapes/whitespace is removed, so the
    last page that was actually painted survives.
    """
    return re.sub(r"(?:\x1b\[[0-9;]*[HJm]|\x1b\][^\x07]*\x07|\s)+$", "", text)


def render(raw: bytes, columns: int, rows: int, output: Path) -> None:
    screen = pyte.Screen(columns, rows)
    pyte.Stream(screen).feed(strip_trailing_clear(raw.decode("utf-8", errors="replace")))
    ascii_font = ImageFont.truetype("/System/Library/Fonts/Menlo.ttc", 13)
    cjk_font = ImageFont.truetype("/System/Library/Fonts/STHeiti Medium.ttc", 14)
    hangul_font = ImageFont.truetype("/System/Library/Fonts/AppleSDGothicNeo.ttc", 14)
    # The Persian frame rendered as tofu because none of the three fonts above
    # carry Arabic script. Arial Unicode covers it; without it the only evidence
    # for one of the six shipped languages was unreadable.
    arabic_font = ImageFont.truetype("/System/Library/Fonts/Supplemental/Arial Unicode.ttf", 13)
    cell_w, cell_h, padding = 8, 22, 18
    image = Image.new("RGB", (columns * cell_w + 2 * padding, rows * cell_h + 2 * padding), DEFAULT_BG)
    draw = ImageDraw.Draw(image)
    for y in range(rows):
        for x in range(columns):
            cell = screen.buffer[y][x]
            x0, y0 = padding + x * cell_w, padding + y * cell_h
            background = color(cell.bg, DEFAULT_BG) if cell.bg != "default" else DEFAULT_BG
            draw.rectangle((x0, y0, x0 + cell_w - 1, y0 + cell_h - 1), fill=background)
    import unicodedata
    for y in range(rows):
        for x in range(columns):
            cell = screen.buffer[y][x]
            if not cell.data or cell.data == " ":
                continue
            x0, y0 = padding + x * cell_w, padding + y * cell_h
            fg = color(cell.fg, FOREGROUND["default"])
            char = cell.data[0]
            name = unicodedata.name(char, "")
            # Full-width punctuation (U+FF1A and friends) has a Latin-looking
            # Unicode name, so name matching alone sent it to Menlo and drew a
            # tofu box where the product had printed a Chinese colon.
            wide = unicodedata.east_asian_width(char) in ("W", "F")
            if "HANGUL" in name:
                font = hangul_font
            elif "ARABIC" in name or "\u0600" <= char <= "\u06ff" or "\ufb50" <= char <= "\ufdff":
                font = arabic_font
            elif wide or any(script in name for script in ("CJK", "IDEOGRAPHIC", "HIRAGANA", "KATAKANA")):
                font = cjk_font
            else:
                font = ascii_font
            draw.text((x0, y0), cell.data, font=font, fill=fg)
    output.parent.mkdir(parents=True, exist_ok=True)
    image.save(output)


def comparison(before: Path, after: Path, output: Path, label: str) -> None:
    left = Image.open(before).convert("RGB")
    right = Image.open(after).convert("RGB")
    height = max(left.height, right.height)
    gap, header = 24, 46
    canvas = Image.new("RGB", (left.width + right.width + gap, height + header), (24, 28, 36))
    canvas.paste(left, (0, header))
    canvas.paste(right, (left.width + gap, header))
    draw = ImageDraw.Draw(canvas)
    font = ImageFont.truetype("/System/Library/Fonts/Menlo.ttc", 16)
    draw.text((10, 14), "BEFORE  " + label, font=font, fill=(220, 120, 120))
    draw.text((left.width + gap + 10, 14), "AFTER  " + label, font=font, fill=(140, 210, 140))
    output.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(output)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--round3", type=Path, required=True)
    parser.add_argument("--round2", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    shots, logs = args.out / "screens", args.out / "redacted"
    logs.mkdir(parents=True, exist_ok=True)
    manifest = {"frames": [], "comparisons": [], "redacted": []}

    for name, columns, rows in FRAMES:
        source = args.round3 / f"{name}.pty.log"
        if not source.exists():
            print("missing " + source.name)
            continue
        raw, applied = redact(source.read_bytes())
        target = logs / f"{name}.pty.log"
        target.write_bytes(raw)
        png = shots / f"{name}.png"
        render(raw, columns, rows, png)
        manifest["frames"].append({
            "name": name, "columns": columns, "rows": rows,
            "transcript": str(target.relative_to(args.out)), "png": str(png.relative_to(args.out)),
            "redaction": applied,
        })
        if applied:
            manifest["redacted"].append({"name": name, "rules": applied})

    # The frames directory also holds transcripts that have no contract screen of
    # their own (cancelled flows, follow-up probes). They are still evidence, but
    # they must be delivered redacted like everything else, so redact them too and
    # keep the raw bytes out of the repository.
    known = {name for name, _, _ in FRAMES}
    for source in sorted(args.round3.glob("*.pty.log")):
        name = source.name[: -len(".pty.log")]
        if name in known:
            continue
        raw, applied = redact(source.read_bytes())
        (logs / source.name).write_bytes(raw)
        manifest.setdefault("transcriptsOnly", []).append({"name": name, "redaction": applied})

    before_dir = args.out / "before"
    for label, before_name, columns, rows, after_name in COMPARISONS:
        before_log = args.round2 / f"{before_name}.pty.log"
        after = shots / f"{after_name}.png"
        if not (before_log.exists() and after.exists()):
            print("skip comparison " + label)
            continue
        before_png = before_dir / f"{label}.png"
        raw, applied = redact(before_log.read_bytes())
        render(raw, columns, rows, before_png)
        out = args.out / "before-after" / f"{label}.png"
        comparison(before_png, after, out, label)
        manifest["comparisons"].append({
            "page": label,
            "before": str(before_png.relative_to(args.out)), "before_transcript": str(before_log),
            "after": str(after.relative_to(args.out)),
            "output": str(out.relative_to(args.out)),
        })

    # The business artefacts come from the same container and carry the same
    # credential material in their JSON output. Round 3 originally relied on a
    # hand edit here; that is exactly the step that silently rots, so the pass is
    # part of the build now and every substitution is recorded in the manifest.
    for source in sorted((args.out / "business").glob("*")):
        if not source.is_file() or source.suffix.lower() not in (".json", ".txt", ".err", ".out", ".log"):
            continue
        raw, applied = redact(source.read_bytes())
        if applied:
            source.write_bytes(raw)
            manifest.setdefault("businessRedaction", []).append({
                "name": source.name, "rules": applied,
            })

    (args.out / "frame-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("frames=%d comparisons=%d redacted=%d" % (len(manifest["frames"]), len(manifest["comparisons"]), len(manifest["redacted"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
