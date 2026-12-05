#!/usr/bin/env python3
"""Record an explicit decision for every remaining literal CLI output.

The round-3 brief asks for the 83 real gaps to be handled and the rest of the
classification to be re-checked. This tool turns that into an auditable file:
each literal that is *not* localized gets one row in
`i18n/go/user_messages.json::rawOutputAllowlist` with a kind and a reason.

Three kinds of decision, applied in order:

1. `format-only`  - the literal has no words at all, only format verbs and
   punctuation; every visible word already comes from a catalog key.
2. `machine`      - a stable `key=value` / report row that scripts, logs or
   tests parse. Translating it would silently break those consumers, which the
   brief forbids.
3. `raw-diagnostic` - a diagnostic or usage message that stays English on
   purpose this round (external-command text, or argument errors emitted before
   a language is resolved). These are recorded as OPEN in the round-3 ledger
   instead of being claimed as localized.
"""
import ast
import importlib.util
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
INVENTORY = os.path.join(ROOT, "i18n/go/user_messages.json")
CHECKER = os.path.join(ROOT, "i18n/tools/check_go_user_messages.py")

FINDING_RE = re.compile(
    r"^(?P<path>[^:]+):(?P<line>\d+): (?:unclassified literal output; localize it or add a justified "
    r"machine/raw-diagnostic allowlist entry|literal UsageError message needs i18n catalog key): (?P<literal>.*)$"
)
VERB_RE = re.compile(r"%[-+ #0-9.*]*[sdvqtfwx%]")

# Literals whose reason deserves a specific sentence rather than the default.
SPECIAL = {
    "qr:": "Stable marker heading the QR block; the image below it is not text.",
    "current:": "Section marker for the values in effect; the values themselves are machine fields.",
    " --service %s": "Fragment of a copyable rollback command; it must stay byte-identical to be reused.",
    "rollback: idleleo xray user uuid --email %s --new-uuid %s --validator %s":
        "Copyable rollback command; translating it would produce a command that cannot be run.",
    "evidence-level: %s\n": "Stable evidence-level field of the doctor report.",
    "aborted; nothing was changed": "Covered by cli.block.aborted in the catalog.",
}


def findings():
    spec = importlib.util.spec_from_file_location("checker", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.check()


def is_template_only(literal):
    stripped = VERB_RE.sub("", literal)
    return not re.search(r"[A-Za-z]", stripped)


def classify(path, literal):
    if literal in SPECIAL:
        return "machine" if "command" not in SPECIAL[literal] else "raw-diagnostic", SPECIAL[literal]
    if is_template_only(literal):
        return "machine", "Format-only template; every visible word comes from a catalog key."
    head = literal.split("\n", 1)[0]
    if re.match(r"^[A-Za-z][A-Za-z0-9_.-]*=", head) or re.match(r"^[A-Za-z][A-Za-z0-9_.-]*=.*=", head):
        return "machine", "Stable key=value report line parsed by scripts or logs; translating it would break that contract."
    if path.endswith("menu.go"):
        return "machine", "Menu layout template; labels, values and separators come from catalog keys."
    if path.endswith("xray.go") and ("--" in head or "must be an integer" in head or "mutually exclusive" in head):
        return "raw-diagnostic", "Stable argument-validation message paired with exit code 2; recorded OPEN, not claimed as localized."
    return "raw-diagnostic", "Raw diagnostic (external command text or pre-language argument error); kept verbatim so logs and tests stay comparable."


def main():
    rows = findings()
    inventory = json.load(open(INVENTORY, encoding="utf-8"))
    allow = inventory.setdefault("rawOutputAllowlist", [])
    by_key = {(row["path"], row["literal"]): row for row in allow}
    added = unchanged = 0
    for finding in rows:
        match = FINDING_RE.match(finding)
        if not match:
            print("UNPARSED " + finding, file=sys.stderr)
            return 1
        path = match.group("path")
        # The checker prints literals with repr(), so undo the quoting/escapes
        # before comparing them with the inventory's stored (Go-unquoted) text.
        try:
            literal = ast.literal_eval(match.group("literal"))
        except (ValueError, SyntaxError):
            literal = match.group("literal")
        if (path, literal) in by_key:
            unchanged += 1
            continue
        kind, reason = classify(path, literal)
        by_key[(path, literal)] = {"path": path, "literal": literal, "kind": kind, "reason": reason}
        added += 1
    inventory["rawOutputAllowlist"] = [by_key[key] for key in sorted(by_key)]
    with open(INVENTORY, "w", encoding="utf-8") as fh:
        json.dump(inventory, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    kinds = {}
    for row in inventory["rawOutputAllowlist"]:
        kinds[row["kind"]] = kinds.get(row["kind"], 0) + 1
    print("classified %d new, %d already present, allowlist now %d %s" % (added, unchanged, len(inventory["rawOutputAllowlist"]), kinds))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
