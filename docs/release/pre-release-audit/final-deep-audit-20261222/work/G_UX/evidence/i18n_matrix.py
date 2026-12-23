#!/usr/bin/env python3
"""Agent G static i18n matrix audit over internal/i18n/catalog.json.

Read-only. Checks:
  1. missing / empty translations per language
  2. English residue: non-en translation byte-identical to an ASCII prose source
  3. Go fmt placeholder / verb contract divergence (positional %[n] normalized)
  4. literal catalog-key leakage in translated text
  5. protected technical tokens dropped by translation (word-boundary)
  6. RTL / bidirectional control characters
  7. forbidden glossary casing (nginx/NGINX/Vless/GRPC/XHTTP/cloudflare)
Outputs i18n_matrix_report.json next to this script.
"""
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[7]
CAT = ROOT / "internal/i18n/catalog.json"
GLOSS = ROOT / "i18n/glossary"

LANGS = ["zh", "en", "fr", "ru", "ko", "fa"]

PROTECTED = [
    "DNS", "TSIG", "EAB", "UUID", "SNI", "Reality", "REALITY", "VLESS", "TCP",
    "UDP", "WebSocket", "gRPC", "xHTTP", "HTTP-01", "DNS-01", "Xray", "Nginx",
    "systemd", "UUIDv5", "shortId", "pbk", "sid", "spiderX", "SHA-256", "ONLY",
    "Cloudflare", "TLS",
]

FORBIDDEN = ["nginx", "NGINX", "Vless", "GRPC", "XHTTP", "cloudflare"]

FMT_RE = re.compile(r"%(?:\[\d+\])?[+#0-9*.-]*[a-zA-Z%]")
KEY_LEAK_RE = re.compile(r"\b(?:cli|menu|help|status|config|update|backup|cert|rill)\.[a-zA-Z]")
RTL_MARKS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F}

# Words that may legitimately survive in a localized message (product/format).
INVARIANT_WORDS = {"Go", "Xray", "Nginx", "Reality", "REALITY", "VLESS", "UUID",
                   "DNS", "TSIG", "EAB", "SNI", "TLS", "TCP", "UDP", "gRPC", "xHTTP",
                   "WebSocket", "ONLY", "systemd", "SHA", "Rill", "RillML", "AI",
                   "HTTP", "pbk", "sid", "spiderX", "shortId", "UUIDv5", "Cloudflare"}


def fmt_dirs(s: str):
    out = []
    for m in FMT_RE.finditer(s):
        tok = m.group(0)
        if tok == "%%":
            continue
        tok = tok.replace(re.search(r"\[\d+\]", tok).group(0), "") if re.search(r"\[\d+\]", tok) else tok
        out.append(tok)
    return sorted(out)


def has_token(text: str, tok: str) -> bool:
    # Case-sensitive whole-token match; allow token to be adjacent to / . - _
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(tok) + r"(?![A-Za-z0-9])", text) is not None


def prose_words(text: str):
    return [w for w in re.findall(r"[A-Za-z]+", text) if w not in INVARIANT_WORDS]


def main():
    cat = json.loads(CAT.read_text(encoding="utf-8"))
    messages = cat["messages"]
    report = {"total_keys": len(messages), "languages": LANGS, "issues": [], "stats": defaultdict(dict)}

    def add(sev, lang, key, kind, detail):
        report["issues"].append({"severity": sev, "lang": lang, "key": key, "kind": kind, "detail": detail})

    for key, msg in messages.items():
        src = msg["source"]
        trans = msg.get("translations", {})
        for lang in LANGS:
            val = trans.get(lang)
            if val is None:
                add("P1", lang, key, "missing", "translation entry absent")
                continue
            if val.strip() == "":
                add("P1", lang, key, "empty", "translation is empty/whitespace")
                continue
            if lang != "en" and val == src and src.isascii():
                words = prose_words(src)
                if len(words) >= 2:
                    add("P2", lang, key, "english_residue_prose",
                        f"untranslated prose: {src!r}")
                else:
                    add("P3", lang, key, "english_residue_invariant",
                        f"preserved token/format: {src!r}")
            if fmt_dirs(src) != fmt_dirs(val):
                add("P1", lang, key, "placeholder_mismatch",
                    f"source={fmt_dirs(src)} translation={fmt_dirs(val)}")
            if KEY_LEAK_RE.search(val):
                add("P2", lang, key, "key_leak", "translation appears to contain a catalog key")
            if any(ord(c) in RTL_MARKS for c in val):
                add("P1", lang, key, "rtl_control", "bidirectional control character present")
            for tok in PROTECTED:
                if has_token(src, tok) and not has_token(val, tok):
                    add("P2", lang, key, "protected_token_dropped",
                        f"token {tok!r} in source but absent in translation")
            for bad in FORBIDDEN:
                if bad in src and bad in val:
                    add("P2", lang, key, "forbidden_casing", f"forbidden casing {bad!r}")
            if src.count("%%") != val.count("%%"):
                add("P1", lang, key, "percent_escape", "escaped %% count diverged")

    for lang in LANGS:
        issues = [i for i in report["issues"] if i["lang"] == lang]
        report["stats"][lang] = {
            "total": len(messages),
            "missing": sum(i["kind"] == "missing" for i in issues),
            "empty": sum(i["kind"] == "empty" for i in issues),
            "residue_prose": sum(i["kind"] == "english_residue_prose" for i in issues),
            "residue_invariant": sum(i["kind"] == "english_residue_invariant" for i in issues),
            "placeholder": sum(i["kind"] == "placeholder_mismatch" for i in issues),
            "token_dropped": sum(i["kind"] == "protected_token_dropped" for i in issues),
        }

    out = Path(__file__).with_name("i18n_matrix_report.json")
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"keys={len(messages)} issues={len(report['issues'])}")
    for lang in LANGS:
        print(lang, dict(report["stats"][lang]))


if __name__ == "__main__":
    main()
