#!/usr/bin/env python3
"""Classify the suspect-untranslated catalog entries into:
- noun_or_format: proper nouns, format placeholders, enum labels that stay English on purpose
- prose_untranslated: operator-facing sentence/prompt left in English for fa/ru/ko
Writes audit-ux-i18n-untranslated-classified.json
"""
import json, re, os

REPO = "/home/user/Doubao/chats/38461418136978434/Xray_bash_onekey"
EVID = os.path.join(REPO, "docs/release/pre-release-audit/evidence/round-20261222")
cat = json.load(open(os.path.join(REPO, "internal/i18n/catalog.json"), encoding="utf-8"))
sus = json.load(open(os.path.join(EVID, "audit-ux-i18n-untranslated.json"), encoding="utf-8"))

# Keys whose English value is a noun, placeholder or machine label (kept verbatim by design)
NOUN_PATTERNS = [
    r"^menu\.label\.", r"^menu\.port\.result\.arrow", r"^menu\.stats\.otherCounter",
    r"^menu\.bridge\.findingLine", r"^menu\.network\.firewall\.status\.ruleLine",
    r"^menu\.network\.block\.status\.geo", r"^menu\.users\.compact\.uuid",
    r"^menu\.doctor\.area\.nginx$", r"^menu\.nginx$", r"^menu\.xray$", r"^version$",
    r"^menu\.install\.reality\.transport", r"^menu\.install\.type\.transportSub",
    r"^menu\.backup\.result\.sha256", r"^menu\.tcp\.plan\.change",
]
NOUN_RES = [re.compile(p) for p in NOUN_PATTERNS]

def is_noun(key):
    return any(rx.search(key) for rx in NOUN_RES)

prose, noun = [], []
for r in sus:
    if is_noun(r["key"]):
        noun.append(r)
    else:
        prose.append(r)

# Per-language counts
by_lang = {}
for r in prose:
    by_lang.setdefault(r["lang"], []).append(r["key"])

out = {"noun_or_format": noun, "prose_untranslated": prose,
       "proseCountByLang": {k: len(v) for k, v in by_lang.items()},
       "proseKeysByLang": by_lang}
json.dump(out, open(os.path.join(EVID, "audit-ux-i18n-untranslated-classified.json"), "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
print("noun/format kept verbatim:", len(noun))
print("prose still English:", len(prose))
for lang, keys in by_lang.items():
    print(f"\n== {lang} ({len(keys)})")
    for k in keys:
        print("  ", k)
