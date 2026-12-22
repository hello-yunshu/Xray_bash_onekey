#!/usr/bin/env python3
"""Detect catalog messages whose non-EN translation is still English.

Signal: translation shares >=80% of English words with source and contains no
localized script (Cyrillic/Hangul/CJK/Persian/Arabic block). Also lists
messages where the translation is byte-identical to source.
"""
import json, re, os

REPO = "/home/user/Doubao/chats/38461418136978434/Xray_bash_onekey"
EVID = os.path.join(REPO, "docs/release/pre-release-audit/evidence/round-20261222")
cat = json.load(open(os.path.join(REPO, "internal/i18n/catalog.json"), encoding="utf-8"))

def words(s):
    return set(w for w in re.findall(r"[A-Za-z][A-Za-z0-9_-]+", s.lower()) if len(w) > 1)

def has_script(s, blocks):
    return any(any(lo <= ord(c) <= hi for lo, hi in blocks) for c in s)

BLOCKS = {"ru": [(0x0400, 0x04FF)], "ko": [(0xAC00, 0xD7A3), (0x1100, 0x11FF)],
          "fa": [(0x0600, 0x06FF), (0x0750, 0x077F)], "zh": [(0x4E00, 0x9FFF)]}

out = []
for key, m in cat["messages"].items():
    src = m["source"]
    sw = words(src)
    for lang in ("zh", "fa", "ru", "ko"):
        tr = m["translations"][lang]
        tw = words(tr)
        if tr.strip() == src.strip():
            out.append({"lang": lang, "key": key, "kind": "identical-to-source",
                        "source": src, "translation": tr})
            continue
        if not has_script(tr, BLOCKS[lang]) and sw:
            overlap = len(sw & tw) / len(sw)
            if overlap >= 0.8:
                out.append({"lang": lang, "key": key, "kind": "english-residual",
                            "overlap": round(overlap, 2), "source": src, "translation": tr})

out.sort(key=lambda r: (r["lang"], r["key"]))
json.dump(out, open(os.path.join(EVID, "audit-ux-i18n-untranslated.json"), "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("suspect untranslated:", len(out))
for r in out:
    print(r["lang"], r["kind"], r["key"], "|", r["source"][:80], "=>", r["translation"][:80])
