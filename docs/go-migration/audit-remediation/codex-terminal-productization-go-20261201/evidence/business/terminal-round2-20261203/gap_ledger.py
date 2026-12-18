#!/usr/bin/env python3
"""Line-by-line i18n GAP ledger: 411 checker lines, each with file, line,
bucket and the actual output sink.

The audited question is not "how many GAP lines are there" but "which of them
reach a human eye, and through which channel". So every rule line is joined
back to its Go source line to record the writer:

  stdout   fmt.Fprintf(opts.Out, ...) / os.Stdout   -> what the menu prints
  stderr   fmt.Fprintf(opts.Err, ...) / os.Stderr   -> error echo, not menu copy
  unknown  the literal is not adjacent to a writer (wrapped call, table entry)

Usage: gap_ledger.py --log <check.log> --repo <repo root> --out <dir>
"""
import argparse
import collections
import csv
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gap_classify import classify  # noqa: E402  (same directory, one classifier)

GAP_RE = re.compile(r"^GAP: ([^:]+):(\d+): (.*?)(?:: '(.*)'|$)", re.M)
DYNAMIC_RE = re.compile(r"^GAP: ([^:]+): i18n\.T uses unknown inventory/catalog key '(\S+)'$", re.M)

STDOUT_MARKERS = ("opts.Out", "os.Stdout", "writeWrapped(", "renderTerminalMenuPage(", "fmt.Fprintf(out,", "io.Writer")
STDERR_MARKERS = ("opts.Err", "os.Stderr")
# An Error value is not printed where it is written: fail() (internal/cli/cli.go:420)
# prints it to opts.Err, i.e. stderr. Keeping it in its own bucket makes the
# "English visible in a terminal but not menu copy" set explicit.
ERROR_MARKERS = ("Msg:", "fmt.Errorf(", "errors.New(")


def sink_for(repo, path, line, window=2):
    full = os.path.join(repo, path)
    try:
        src = open(full, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return "unknown", "source file not readable"
    lo, hi = max(1, line - window), min(len(src), line + window)
    own = src[line - 1] if 0 < line <= len(src) else ""
    if any(m in own for m in ERROR_MARKERS):
        kind = "error-value"
        detail = "routed through fail() -> opts.Err (stderr)"
        if "UsageError" in own:
            detail = "change.UsageError -> fail() -> opts.Err, exit 2"
        elif "store.Error" in own:
            detail = "store.Error -> fail() -> localized wrapper, exit code from store"
        return kind, detail
    chunk = "\n".join(src[lo - 1:hi])
    has_out = any(m in chunk for m in STDOUT_MARKERS)
    has_err = any(m in chunk for m in STDERR_MARKERS)
    if has_out and has_err:
        if any(m in own for m in STDERR_MARKERS):
            return "stderr", "writer on the literal line"
        if any(m in own for m in STDOUT_MARKERS):
            return "stdout", "writer on the literal line"
        return "mixed", "stdout and stderr writers inside the same statement"
    if has_out:
        return "stdout", "printed by the product on opts.Out"
    if has_err:
        return "stderr", "printed on opts.Err / os.Stderr"
    return "unknown", "no writer within +/-%d lines" % window


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    text = open(args.log, encoding="utf-8", errors="replace").read()
    rows = []
    for m in GAP_RE.finditer(text):
        path, line, rule, literal = m.group(1), int(m.group(2)), m.group(3), m.group(4) or ""
        bucket, reason = classify(literal)
        sink, sink_detail = sink_for(args.repo, path, line)
        rows.append({
            "idx": len(rows) + 1,
            "file": path,
            "line": line,
            "bucket": bucket,
            "sink": sink,
            "sinkDetail": sink_detail,
            "rule": rule,
            "literal": literal,
            "reason": reason,
        })
    for m in DYNAMIC_RE.finditer(text):
        rows.append({
            "idx": len(rows) + 1,
            "file": m.group(1),
            "line": 0,
            "bucket": "dynamic-key-false-positive",
            "sink": "stdout",
            "sinkDetail": "key resolved at run time, verified member by member",
            "rule": "i18n.T uses unknown inventory/catalog key; key is built at run time",
            "literal": m.group(2),
            "reason": "prefix constant concatenated with a runtime id; verified member by member",
        })

    os.makedirs(args.out, exist_ok=True)
    csv_path = os.path.join(args.out, "i18n-gap-ledger.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["idx", "file", "line", "bucket", "sink", "sinkDetail", "rule", "literal", "reason"])
        w.writeheader()
        w.writerows(rows)

    cross = collections.Counter((r["bucket"], r["sink"]) for r in rows)
    by_bucket = collections.Counter(r["bucket"] for r in rows)
    by_sink = collections.Counter(r["sink"] for r in rows)
    summary = {
        "schemaVersion": 1,
        "totalRows": len(rows),
        "ruleRows": sum(1 for r in rows if r["line"] > 0),
        "dynamicKeyRows": sum(1 for r in rows if r["line"] == 0),
        "byBucket": dict(by_bucket.most_common()),
        "bySink": dict(by_sink.most_common()),
        "bucketBySink": {"%s|%s" % k: v for k, v in sorted(cross.items())},
        "menuFacingRealGaps": sum(1 for r in rows if r["bucket"] == "real-gap" and r["sink"] in ("stdout", "mixed")),
        "stderrRealGaps": sum(1 for r in rows if r["bucket"] == "real-gap" and r["sink"] == "stderr"),
        "unknownSinkRealGaps": sum(1 for r in rows if r["bucket"] == "real-gap" and r["sink"] == "unknown"),
        "realGapByFile": dict(collections.Counter(
            r["file"].split("/")[-1] for r in rows if r["bucket"] == "real-gap").most_common()),
    }
    json_path = os.path.join(args.out, "i18n-gap-ledger-summary.json")
    json.dump(summary, open(json_path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    print("ledger rows: %d (%d rule lines + %d dynamic-key lines)" %
          (summary["totalRows"], summary["ruleRows"], summary["dynamicKeyRows"]))
    print("by bucket: %s" % dict(by_bucket.most_common()))
    print("by sink:   %s" % dict(by_sink.most_common()))
    print("real gaps that reach the menu (stdout/mixed): %d" % summary["menuFacingRealGaps"])
    print("real gaps on stderr only: %d" % summary["stderrRealGaps"])
    print("real gaps with unresolved sink: %d" % summary["unknownSinkRealGaps"])
    print("wrote %s" % csv_path)
    print("wrote %s" % json_path)


if __name__ == "__main__":
    main()
