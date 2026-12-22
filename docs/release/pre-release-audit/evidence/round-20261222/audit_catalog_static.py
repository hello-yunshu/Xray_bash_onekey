#!/usr/bin/env python3
"""Agent G static catalog audit for Xray_bash_onekey internal/i18n/catalog.json.

Independent reimplementation of the Go ValidateFormat contract plus coverage,
token-preservation, mixed-language, and bidi checks. Writes audit-ux-i18n-catalog.json.
"""
import json, re, sys, unicodedata, collections, os

REPO = "/home/user/Doubao/chats/38461418136978434/Xray_bash_onekey"
CAT = os.path.join(REPO, "internal/i18n/catalog.json")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit-ux-i18n-catalog.json")

LANGS = ["zh", "en", "fr", "fa", "ru", "ko"]

# fmt verbs recognized by Go fmt (mirror formatType in internal/i18n/format.go)
VERBS = set("sqwdboOxeEfFgtpvcUT")

def parse_fmt(value):
    """Return (percents, args: {idx: [verb,...]}, errors: [str])."""
    percents = 0
    args = collections.defaultdict(list)
    errors = []
    i = 0
    next_idx = 1
    n = len(value)
    while i < n:
        if value[i] != "%":
            i += 1
            continue
        i += 1
        if i >= n:
            errors.append("trailing %")
            break
        if value[i] == "%":
            percents += 1
            i += 1
            continue
        arg = 0
        # positional [n]
        if value[i] == "[":
            m = re.match(r"\[(\d+)\]", value[i:])
            if not m:
                errors.append("unterminated [")
                i = n
                break
            arg = int(m.group(1))
            i += m.end()
        # flags
        while i < n and value[i] in "+#0- ":
            i += 1
        # width
        if i < n and value[i] == "*":
            idx = arg or next_idx
            args[idx].append("*width")
            next_idx = idx + 1
            i += 1
        else:
            while i < n and value[i].isdigit():
                i += 1
        # precision
        if i < n and value[i] == ".":
            i += 1
            if i < n and value[i] == "*":
                idx = arg or next_idx
                args[idx].append("*precision")
                next_idx = idx + 1
                i += 1
            else:
                while i < n and value[i].isdigit():
                    i += 1
        if value[i] == "[":
            m = re.match(r"\[(\d+)\]", value[i:])
            if not m:
                errors.append("unterminated [")
                i = n
                break
            arg = int(m.group(1))
            i += m.end()
        if i >= n:
            errors.append("missing verb")
            break
        verb = value[i]
        i += 1
        if verb not in VERBS:
            errors.append(f"unsupported verb %{verb}")
        idx = arg or next_idx
        args[idx].append(f"verb:{verb}")
        next_idx = idx + 1
    return percents, dict(args), errors

def fmt_contract(sig):
    return {k: sorted(v) for k, v in sorted(sig.items())}

def main():
    cat = json.load(open(CAT, encoding="utf-8"))
    messages = cat["messages"]
    findings = []
    per_lang = {l: {"total": 0, "empty": 0, "format_mismatch": 0, "bidi": 0,
                    "missing_token": 0, "mixed_lang": 0} for l in LANGS}

    BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F}
    TOKEN_RE = re.compile(r"[A-Z][A-Z0-9]{2,}")
    FLAG_RE = re.compile(r"--[a-z][a-z0-9-]+")
    URL_RE = re.compile(r"https?://[^\s]+")
    # Common prose acronyms allowed to be absent in a translation (proper nouns kept)
    PROSE_WORDS = {"XRAY", "NGINX", "ACME", "TLS", "DNS", "TSIG", "EAB", "UUID",
                   "BBR", "TCP", "UDP", "URL", "CLI", "FA", "OCSP", "ALPN", "MTU",
                   "CDN", "SNI", "WS", "GRPC", "REALITY", "VLESS", "VMESS", "SS", "H2"}

    for key, msg in sorted(messages.items()):
        source = msg.get("source", "")
        ctx = msg.get("context", "")
        if not source:
            findings.append({"severity": "P1", "key": key, "issue": "empty source"})
        if not ctx:
            findings.append({"severity": "P3", "key": key, "issue": "missing context"})
        tr = msg.get("translations", {})
        src_perc, src_args, src_err = parse_fmt(source)
        if src_err:
            findings.append({"severity": "P1", "key": key, "issue": f"source fmt errors: {src_err}"})
        src_tokens = set(TOKEN_RE.findall(source)) | set(FLAG_RE.findall(source)) | set(URL_RE.findall(source))
        for lang in LANGS:
            per_lang[lang]["total"] += 1
            text = tr.get(lang, "")
            if not text:
                per_lang[lang]["empty"] += 1
                findings.append({"severity": "P1", "key": key, "lang": lang, "issue": "missing/empty translation"})
                continue
            if any(ord(c) in BIDI for c in text):
                per_lang[lang]["bidi"] += 1
                findings.append({"severity": "P1", "key": key, "lang": lang, "issue": "contains bidi control character"})
            t_perc, t_args, t_err = parse_fmt(text)
            if t_err or t_perc != src_perc or fmt_contract(t_args) != fmt_contract(src_args):
                per_lang[lang]["format_mismatch"] += 1
                findings.append({"severity": "P1", "key": key, "lang": lang,
                                 "issue": f"fmt mismatch: src perc={src_perc} args={fmt_contract(src_args)} errs={src_err}; "
                                          f"tr perc={t_perc} args={fmt_contract(t_args)} errs={t_err}"})
            # CLI flags / URLs must be preserved verbatim; descriptive ALL-CAPS
            # placeholders (DIR, DOMAIN, FILE, KID...) may be translated semantically.
            def norm_urls(s):
                out = []
                for u in URL_RE.findall(s):
                    out.append(u.rstrip(";):,."))
                return set(FLAG_RE.findall(s)) | set(out)
            t_flags = norm_urls(text)
            src_flags = norm_urls(source)
            missing_flags = sorted(tok for tok in src_flags if tok not in t_flags)
            if missing_flags:
                per_lang[lang]["missing_token"] += 1
                findings.append({"severity": "P1", "key": key, "lang": lang,
                                 "issue": f"CLI flag/URL dropped in translation: {missing_flags}",
                                 "source": source, "translation": text})
            # mixed-language heuristic: only for non-Latin scripts (zh/fa/ru/ko).
            # Strip flags, backticked commands and placeholders before measuring;
            # retained Latin words then indicate a bare prose phrase left in English.
            if lang in ("zh", "fa", "ru", "ko"):
                stripped = re.sub(r"`[^`]*`", " ", text)
                stripped = FLAG_RE.sub(" ", stripped)
                stripped = re.sub(r"https?://[^\s]+", " ", stripped)
                stripped = re.sub(r"\b(host:port|X\.Y\.Z|http\(s\) URL|DNS|TSIG|EAB|UUID|TLS|CDN|SNI|WS|gRPC)\b", " ", stripped)
                lat = sum(1 for c in stripped if "a" <= c.lower() <= "z")
                nonlat = sum(1 for c in stripped if not ("a" <= c.lower() <= "z") and c.isalpha())
                en_stop = {"the", "and", "you", "for", "file", "config", "user",
                           "install", "certificate", "service", "failed", "please", "select",
                           "menu", "status", "settings", "update", "error", "yes", "no",
                           "requires", "must", "already", "not", "are", "run", "open"}
                words = set(re.findall(r"[A-Za-z]+", stripped.lower()))
                stop_hits = sorted(words & en_stop)
                if nonlat > 0 and (lat / (lat + nonlat) > 0.5 or len(stop_hits) >= 2):
                    per_lang[lang]["mixed_lang"] += 1
                    findings.append({"severity": "P2", "key": key, "lang": lang,
                                     "issue": f"possible untranslated English prose (Latin share {lat}/{lat+nonlat}, stopwords {stop_hits})",
                                     "source": source, "translation": text})

    # Compare keys referenced from Go source against catalog
    go_keys = set()
    skel_re = re.compile(r'i18n\.T\(\s*[a-zA-Z_0-9]+\s*,\s*"([^"]+)"')
    for root, _, files in os.walk(os.path.join(REPO, "internal")):
        for f in files:
            if f.endswith(".go"):
                txt = open(os.path.join(root, f), encoding="utf-8").read()
                go_keys.update(skel_re.findall(txt))
    cat_keys = set(messages.keys())
    missing_in_cat = sorted(go_keys - cat_keys)

    # unreplaced fallback: translation equals the catalog key itself
    for key, msg in messages.items():
        for lang in LANGS:
            if msg["translations"].get(lang, "") == key:
                findings.append({"severity": "P1", "key": key, "lang": lang,
                                 "issue": "translation falls back to raw catalog key"})

    # reviewStatus distribution
    status_dist = collections.Counter(m.get("reviewStatus", "<none>") for m in messages.values())

    summary = {
        "schemaVersion": cat.get("schemaVersion"),
        "sourceLanguage": cat.get("sourceLanguage"),
        "messageCount": len(messages),
        "langs": LANGS,
        "perLang": per_lang,
        "goReferencedKeys": len(go_keys),
        "goKeysMissingInCatalog": missing_in_cat,
        "catalogKeysNotReferencedFromGo": sorted(cat_keys - go_keys)[:50],
        "reviewStatusDistribution": dict(status_dist),
        "findings": findings,
        "findingCount": len(findings),
    }
    json.dump(summary, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    print(json.dumps({k: v for k, v in summary.items() if k != "findings"}, ensure_ascii=False, indent=2))
    print("findings:", len(findings))
    for f in findings[:40]:
        print("-", f)

if __name__ == "__main__":
    main()
