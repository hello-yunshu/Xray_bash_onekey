#!/usr/bin/env python3
"""Check the owned Go CLI sources for literal human-facing output.

This is deliberately a narrow static check: it inspects direct string
arguments passed to fmt output calls and UsageError messages in the source
files listed by the inventory. Dynamic errors and values require runtime or
manual review and are not represented as localized merely because they pass.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "i18n/go/user_messages.json"
CALL_RE = re.compile(r"\b(?P<function>fmt\.(?:Fprint|Fprintln|Fprintf|Print|Println|Printf|Errorf))\s*\(")
I18N_KEY_RE = re.compile(r'\bi18n\.T\s*\([^,]+,\s*"([^"]+)"')
STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`')
USAGE_MSG_RE = re.compile(r'\bMsg\s*:\s*("(?:\\.|[^"\\])*"|`[^`]*`)')


def _go_unquote(value):
    if value.startswith("`"):
        return value[1:-1]
    # Go and JSON share the escapes used by the reviewed inventory values.
    return json.loads(value)


def _split_arguments(text):
    args, start, depth, quoted, raw = [], 0, 0, False, False
    escaped = False
    for index, char in enumerate(text):
        if raw:
            if char == "`":
                raw = False
            continue
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '`':
            raw = True
        elif char == '"':
            quoted = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if char == ")" and depth == 0:
                args.append(text[start:index].strip())
                return args
            depth -= 1
        elif char == "," and depth == 0:
            args.append(text[start:index].strip())
            start = index + 1
    return args


def _calls(source):
    """Yield direct fmt call argument lists with the source line."""
    for match in CALL_RE.finditer(source):
        depth, quoted, raw, escaped = 1, False, False, False
        end = match.end()
        while end < len(source) and depth:
            char = source[end]
            if raw:
                if char == '`':
                    raw = False
            elif quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '`':
                raw = True
            elif char == '"':
                quoted = True
            elif char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
            end += 1
        if depth == 0:
            yield source.count("\n", 0, match.start()) + 1, match.group("function"), _split_arguments(source[match.end():end])


def check(root=ROOT, inventory_path=INVENTORY):
    inventory = json.loads(Path(inventory_path).read_text(encoding="utf-8"))
    if inventory.get("schemaVersion") != 1:
        raise ValueError("unsupported user-message inventory schema")
    locales = inventory.get("locales")
    if locales != ["zh", "en", "fr", "fa", "ru", "ko"]:
        raise ValueError("inventory must enumerate all six supported locales")
    allowlist = inventory.get("rawOutputAllowlist")
    if not isinstance(allowlist, list):
        raise ValueError("rawOutputAllowlist must be an explicit list")
    allowlisted = {(item["path"], item["literal"]): item for item in allowlist}
    # Some menu keys are assembled from a fixed prefix plus a screen id. The
    # scanner only sees the prefix, so it cannot resolve the key. Each prefix is
    # declared here with a reason instead of being silently ignored; the screens
    # that use them are exercised by the PTY matrix, which fails loudly when a
    # key is missing.
    dynamic_prefixes = [row["prefix"] for row in inventory.get("dynamicKeyAllowlist", [])]
    used_allowlist = set()
    manifest = json.loads((Path(root) / "i18n/go/catalog_keys.json").read_text(encoding="utf-8"))
    catalog_keys = set(manifest.get("keys", []))
    findings = []
    for relative in inventory.get("sources", []):
        path = Path(root) / relative
        source = path.read_text(encoding="utf-8")
        for line, function, args in _calls(source):
            # fmt.Fprint* and fmt.Errorf put their first literal message after
            # the writer (if present); Printf/Errorf take the format first.
            if not args:
                continue
            # Fprint variants take a writer first. Print/Errorf variants take
            # the format string as their first argument.
            message_args = args[1:] if function in ("fmt.Fprint", "fmt.Fprintln", "fmt.Fprintf") else args
            if not message_args:
                continue
            message_arg = message_args[0]
            if message_arg.startswith("i18n.T("):
                continue
            literal = STRING_RE.match(message_arg)
            if not literal:
                continue
            text = _go_unquote(literal.group(0))
            item = allowlisted.get((relative, text))
            if item:
                used_allowlist.add((relative, text))
                if item.get("kind") not in ("machine", "raw-diagnostic") or not item.get("reason"):
                    findings.append(f"{relative}:{line}: invalid allowlist classification for {text!r}")
                continue
            findings.append(f"{relative}:{line}: unclassified literal output; localize it or add a justified machine/raw-diagnostic allowlist entry: {text!r}")
        for match in USAGE_MSG_RE.finditer(source):
            text = _go_unquote(match.group(1))
            if (relative, text) in allowlisted:
                # Record the hit, otherwise a justified usage-message entry would
                # always be reported as stale on the next run.
                used_allowlist.add((relative, text))
                continue
            if (relative, text) not in allowlisted:
                line = source.count("\n", 0, match.start()) + 1
                findings.append(f"{relative}:{line}: literal UsageError message needs i18n catalog key: {text!r}")
        keys = set(re.findall(r'\bi18n\.T\s*\([^,]+,\s*"([^"]+)"', source))
        for key in sorted(keys):
            if any(key == prefix or key.endswith(prefix) for prefix in dynamic_prefixes):
                continue
            if key not in catalog_keys:
                findings.append(f"{relative}: i18n.T uses unknown inventory/catalog key {key!r}")
    for path, literal in sorted(set(allowlisted) - used_allowlist):
        findings.append(f"{path}: stale raw-output allowlist entry has no matching output literal: {literal!r}")
    return findings


def main():
    try:
        findings = check()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"Go user-message inventory error: {exc}", file=sys.stderr)
        return 2
    if findings:
        for finding in findings:
            print(f"GAP: {finding}", file=sys.stderr)
        return 1
    print("Go user-message source scan passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
