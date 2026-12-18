#!/usr/bin/env python3
"""Classify the i18n checker's GAP output instead of hand-waving about it.

Three questions are answered from data:

  1. what kind of gap is it?  A format-only template (`"%s: %v\\n"`) whose
     visible text comes from i18n.T is not an untranslated message; a literal
     `key=value` line that scripts parse is a machine surface; a `usage:` line
     is an argument error. Anything left over is a real localisation gap.
  2. does the checker's "unknown key" complaint about the three dynamic
     prefixes (`menu.category.`, `menu.upstream.`, `menu.policy.`) hold? The
     keys are built at run time, so every concrete key is checked against the
     catalog for all six languages instead.
  3. is the catalog itself complete? Every message must carry six non-empty
     translations.

Usage: gap_classify.py --log <check.log> --catalog <catalog.json> --out <dir>
"""
import argparse
import collections
import json
import re
import os

LANGS = ["en", "zh", "fr", "fa", "ru", "ko"]

# Dynamic prefixes built with string concatenation in internal/cli/menu.go.
# menuActions/menuCategories in internal/cli/menu.go: the only keys built by
# concatenation are the seven category labels, the four maintenance groups,
# the four upstream kinds and the three guard policies.
CATEGORY_IDS = ["1", "2", "3", "4", "5", "6", "7"]
GROUP_KEYS = ["menu.group.updates", "menu.group.componentsGeoData",
              "menu.group.backupRestore", "menu.group.migrationRepair"]
UPSTREAM_KEYS = ["reality", "ws", "grpc", "xhttp"]
POLICY_KEYS = ["isolate", "reject", "decoy"]

FORMAT_ONLY = re.compile(r"^[^A-Za-z]*$")


def classify(message):
    """Return (bucket, reason) for one GAP message text."""
    body = message.strip()
    # A Python/Go format template carries no words of its own.
    stripped = re.sub(r"%[-+ #0-9.]*[sdtvqx]", "", body)
    stripped = stripped.replace("\\n", "").replace("\\t", "").replace("%%", "")
    if body and FORMAT_ONLY.match(stripped):
        return "format-only-template", "rendered text comes from i18n.T; only the layout is literal"
    low = body.lower()
    if low.startswith("usage:") or "usage:" in low:
        return "usage-error", "argument error text for the CLI help surface"
    if low.startswith("--") or " must be " in low or "cannot be combined" in low:
        return "usage-error", "argument validation error surfaced by the CLI"
    if re.search(r"\b[a-zA-Z]+=", body) or re.match(r"^\w+: ", body):
        return "machine-key-value", "key=value line parsed by scripts or logs"
    if body.endswith("\\n`") or body.endswith("\\n'"):
        return "raw-diagnostic", "raw diagnostic line"
    return "real-gap", "human-facing sentence without a catalog key"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--catalog", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    text = open(args.log, encoding="utf-8", errors="replace").read()
    gap_re = re.compile(r"^GAP: ([^:]+):(\d+): (.*?)(?:: '(.*)'|$)", re.M)
    dynamic_re = re.compile(r"^GAP: ([^:]+): i18n\.T uses unknown inventory/catalog key '(\S+)'$", re.M)

    buckets = collections.Counter()
    per_file = collections.Counter()
    samples = collections.defaultdict(list)
    total = 0
    for m in gap_re.finditer(text):
        path, line, rule, literal = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        total += 1
        bucket, reason = classify(literal)
        buckets[bucket] += 1
        per_file[os.path.basename(path)] += 1
        if len(samples[bucket]) < 4:
            samples[bucket].append({"file": path, "line": int(line),
                                    "literal": literal, "reason": reason})

    catalog = json.load(open(args.catalog, encoding="utf-8"))
    messages = catalog["messages"]

    # 1. every message carries six translations
    incomplete = []
    for key, entry in messages.items():
        tr = entry.get("translations") or {}
        missing = [l for l in LANGS if not str(tr.get(l, "")).strip()]
        if missing:
            incomplete.append({"key": key, "missing": missing})
        if not str(entry.get("source", "")).strip():
            incomplete.append({"key": key, "missing": ["source"]})

    # 2. every run-time built key exists in every language
    dynamic = []
    for key in GROUP_KEYS:
        entry = messages.get(key)
        if entry is None:
            dynamic.append({"key": key, "status": "missing"})
            continue
        tr = entry.get("translations") or {}
        gaps = [l for l in LANGS if not str(tr.get(l, "")).strip()]
        dynamic.append({"key": key, "status": "ok" if not gaps else "incomplete", "missing": gaps})
    for prefix, keys in (("menu.category.", CATEGORY_IDS),
                         ("menu.upstream.", UPSTREAM_KEYS),
                         ("menu.policy.", POLICY_KEYS)):
        for suffix in keys:
            key = prefix + suffix
            entry = messages.get(key)
            if entry is None:
                dynamic.append({"key": key, "status": "missing"})
                continue
            tr = entry.get("translations") or {}
            gaps = [l for l in LANGS if not str(tr.get(l, "")).strip()]
            dynamic.append({"key": key, "status": "ok" if not gaps else "incomplete",
                            "missing": gaps})

    # 3. which unknown-key complaints the checker raised
    complained = sorted({m.group(2) for m in dynamic_re.finditer(text)})

    real_gap_files = collections.Counter()
    for m in gap_re.finditer(text):
        path, literal = m.group(1), m.group(4) or ""
        if classify(literal)[0] == "real-gap":
            real_gap_files[os.path.basename(path)] += 1

    report = {
        "schemaVersion": 1,
        "checkerTotal": total + len(complained),
        "checkerRuleLines": total,
        "realGapPerFile": dict(real_gap_files.most_common()),
        "buckets": dict(buckets),
        "samples": samples,
        "perFile": dict(per_file.most_common()),
        "catalogMessages": len(messages),
        "catalogIncomplete": incomplete[:20],
        "catalogIncompleteCount": len(incomplete),
        "dynamicKeysChecked": len(dynamic),
        "dynamicKeysMissing": [d for d in dynamic if d["status"] != "ok"],
        "checkerUnknownKeyComplaints": complained,
        "realGapCount": buckets.get("real-gap", 0),
    }
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, "gap-classification.json")
    json.dump(report, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    print("total GAP lines: %d (%d rule lines + %d dynamic-key lines)" % (total + len(complained), total, len(complained)))
    for bucket, count in buckets.most_common():
        print("  %-22s %4d" % (bucket, count))
    print("catalog messages: %d (incomplete: %d)" % (len(messages), len(incomplete)))
    print("dynamic keys checked: %d (not ok: %d)" % (len(dynamic), len(report["dynamicKeysMissing"])))
    print("checker unknown-key complaints: %s" % (", ".join(complained) or "none"))
    print("wrote %s" % path)
    return 1 if report["realGapCount"] or incomplete or report["dynamicKeysMissing"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
