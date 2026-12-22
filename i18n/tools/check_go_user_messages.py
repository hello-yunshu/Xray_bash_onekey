#!/usr/bin/env python3
"""Check all owned product Go sources for literal human-facing output.

Product sources are discovered from Git rather than from the legacy,
non-exhaustive inventory ``sources`` list. Only Go test files, testdata,
vendor trees and explicitly identified non-product helper programs are
excluded. The old ``sources`` list remains readable as a set of additional
files, but it is never a coverage boundary.

This is deliberately a narrow static check: it inspects direct string
arguments passed to fmt output calls and UsageError messages. Dynamic errors
and values require runtime or manual review and are not represented as
localized merely because they pass.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "i18n/go/user_messages.json"
CALL_RE = re.compile(r"\b(?P<function>fmt\.(?:Fprint|Fprintln|Fprintf|Print|Println|Printf|Errorf))\s*\(")
I18N_KEY_RE = re.compile(r'\bi18n\.T\s*\([^,]+,\s*"([^"]+)"')
STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`')
USAGE_MSG_RE = re.compile(r'\bMsg\s*:\s*("(?:\\.|[^"\\])*"|`[^`]*`)')

# These are not shipped management entrypoints or packages. Entries are exact
# repository-relative paths with a reason; adding a sibling does not inherit
# the exclusion. Do not use this for ordinary product code merely to silence
# a finding: classify its output in rawOutputAllowlist instead.
NON_PRODUCT_SOURCE_TOOLS = {
    "artifacts/intake-20261121/xray-audit-20261121/probe.go":
        "Temporary source-fragment transcription in the audit artifact tree.",
    "docs/go-migration/audit-remediation/codex-terminal-productization-20261129/source-contracts/menu-probe.go":
        "Isolated historical menu probe in a source-contract evidence directory.",
    "i18n/tools/go_fmt_validate.go":
        "Standalone translation-format validation helper, not a user-facing product binary.",
    "cmd/parity-adapter/main.go":
        "Phase 00 L0 differential-harness adapter; explicitly not a management entrypoint.",
    "tests/e2e-diff/drivers/p3_tls_target.go":
        "TLS origin used by the P3 end-to-end test harness.",
    "tests/go-parity/acme/verify_cert.go":
        "Test-only certificate-chain verification helper.",
    "tests/go-parity/parity/go/compat.go":
        "Test implementation of selected Bash pure functions; production compat code is scanned separately.",
    "tests/go-parity/prototype/bridge/bridge.go":
        "Sandbox-only bridge probe, explicitly unsuitable for production.",
    "tests/go-parity/prototype/main.go":
        "Entrypoint for the sandbox-only bridge prototype.",
    "docs/release/pre-release-audit/evidence/round-20261222/audit_probe/main.go":
        "Isolated release-audit probe in the evidence tree, not a product binary.",
}


def _is_format_only_layout(text):
    """True for structural fmt templates whose prose comes from arguments.

    Do not allow Latin words here: a hardcoded English sentence must remain a
    finding even when it also contains %s placeholders.
    """
    residue = re.sub(r"%(?:\[[0-9]+\])?[-+ #0-9.]*(?:\[[0-9]+\])?[a-zA-Z]", "", text)
    residue = residue.replace("%%", "")
    return not re.search(r"[A-Za-z]", residue)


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


def _run_git(root, arguments):
    try:
        result = subprocess.run(
            ["git", *arguments],
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ValueError(
            "git is required for complete Go source discovery; refusing to fall back to the legacy short sources list"
        ) from exc
    except OSError as exc:
        raise ValueError(f"cannot execute git for Go source discovery: {exc}") from exc
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(
            f"not a usable Git worktree at {root}; complete Go source discovery failed "
            f"(git rc={result.returncode}): {detail}"
        )
    return result.stdout


def _relative_source_path(value):
    if not isinstance(value, str) or not value:
        raise ValueError("Go source paths must be non-empty strings")
    if value.startswith("/") or "\\" in value:
        raise ValueError(f"Go source path must be repository-relative with '/' separators: {value!r}")
    if any(char in value for char in "*?["):
        raise ValueError(f"Go source paths must be exact files, not globs or directories: {value!r}")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Go source path escapes or is not normalized: {value!r}")
    if not value.endswith(".go"):
        raise ValueError(f"Go source path must name one .go file, not a directory: {value!r}")
    return value


def _excluded_source(relative):
    parts = relative.split("/")
    return (
        relative.endswith("_test.go")
        or any(part in ("vendor", "testdata") for part in parts[:-1])
        or relative in NON_PRODUCT_SOURCE_TOOLS
    )


def discover_product_sources(root, configured_sources=()):
    """Return a deterministic, complete source set or raise fail-closed.

    Cached files cover normal checkouts; all untracked files are also listed,
    including Git-ignored ones, so ignore rules cannot hide a product source.
    Only the explicit path/test/vendor exclusions below are applied.
    """
    root = Path(root).resolve()
    top_level = os.fsdecode(_run_git(root, ["rev-parse", "--show-toplevel"]).split(b"\0", 1)[0].strip())
    if not top_level or Path(top_level).resolve() != root:
        raise ValueError(
            f"check root {root} must be the Git worktree root (found {top_level!r}); "
            "refusing to infer a partial source set"
        )

    relative_paths = set()
    for option in ("--cached", "--others"):
        # Do not use --exclude-standard for untracked files: ignoring a newly
        # created product source must not silently remove its coverage. Path
        # exclusions below are explicit and independent of Git ignore rules.
        output = _run_git(root, ["ls-files", "-z", option, "--", "*.go"])
        relative_paths.update(os.fsdecode(item) for item in output.split(b"\0") if item)

    sources = set()
    for relative in relative_paths:
        _relative_source_path(relative)
        if not _excluded_source(relative):
            sources.add(relative)

    # schemaVersion 1 stored `sources` as the old scan boundary. Keep reading
    # it as additive input so existing inventories remain valid, but never use
    # it to restrict the Git-discovered set or reintroduce excluded files.
    for relative in configured_sources:
        relative = _relative_source_path(relative)
        if not _excluded_source(relative):
            sources.add(relative)

    for relative in sorted(sources):
        path = root / relative
        if not path.is_file():
            raise ValueError(f"discovered Go source is missing or not a regular file: {relative}")
    return sorted(sources)


def check_with_coverage(root=ROOT, inventory_path=INVENTORY):
    root = Path(root).resolve()
    inventory = json.loads(Path(inventory_path).read_text(encoding="utf-8"))
    if inventory.get("schemaVersion") != 1:
        raise ValueError("unsupported user-message inventory schema")
    locales = inventory.get("locales")
    if locales != ["zh", "en", "fr", "fa", "ru", "ko"]:
        raise ValueError("inventory must enumerate all six supported locales")
    allowlist = inventory.get("rawOutputAllowlist")
    if not isinstance(allowlist, list):
        raise ValueError("rawOutputAllowlist must be an explicit list")
    allowlisted = {}
    for item in allowlist:
        if not isinstance(item, dict):
            raise ValueError("each raw-output allowlist entry must be an object")
        # Paths are exact files, never directories or glob patterns. Keep the
        # original kind/reason handling at match time for schemaVersion 1
        # compatibility; an invalid entry that matches remains a GAP.
        relative = _relative_source_path(item["path"])
        if not isinstance(item.get("literal"), str):
            raise ValueError(f"raw-output allowlist literal must be a string for {relative}")
        allowlisted[(relative, item["literal"])] = item
    # Some menu keys are assembled from a fixed prefix plus a screen id. The
    # scanner only sees the prefix, so it cannot resolve the key. Each prefix is
    # declared here with a reason instead of being silently ignored; the screens
    # that use them are exercised by the PTY matrix, which fails loudly when a
    # key is missing.
    dynamic_prefixes = [row["prefix"] for row in inventory.get("dynamicKeyAllowlist", [])]
    used_allowlist = set()
    manifest = json.loads((root / "i18n/go/catalog_keys.json").read_text(encoding="utf-8"))
    catalog_keys = set(manifest.get("keys", []))
    sources = discover_product_sources(root, inventory.get("sources", []))
    findings = []
    for relative in sources:
        path = root / relative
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
            if not item and function != "fmt.Errorf" and _is_format_only_layout(text):
                # A format-only template has no source-language prose: all words
                # are supplied through i18n.T arguments. Structural newlines and
                # menu numbers do not require translation.
                item = {"kind": "format-only", "reason": "Layout-only format; every prose argument is catalog-localized."}
            if item:
                used_allowlist.add((relative, text))
                allowed_kinds = ("machine", "raw-diagnostic", "format-only")
                if function == "fmt.Errorf":
                    # Error wrapping is not itself terminal output. The CLI fail
                    # boundary supplies a localized summary and preserves this
                    # causal chain as detail. Direct writer/print calls never
                    # inherit this classification.
                    allowed_kinds += ("internal-error",)
                if item.get("kind") not in allowed_kinds or not item.get("reason"):
                    findings.append(f"{relative}:{line}: invalid allowlist classification for {text!r}")
                continue
            if function == "fmt.Errorf":
                findings.append(f"{relative}:{line}: unclassified internal error; classify as internal-error with the localized CLI boundary rationale, or localize a directly displayed message: {text!r}")
            else:
                findings.append(f"{relative}:{line}: unclassified literal output; localize it or add a justified machine/raw-diagnostic allowlist entry: {text!r}")
        for match in USAGE_MSG_RE.finditer(source):
            text = _go_unquote(match.group(1))
            if (relative, text) in allowlisted:
                # Record the hit, otherwise a justified usage-message entry would
                # always be reported as stale on the next run.
                used_allowlist.add((relative, text))
                entry = allowlisted[(relative, text)]
                if entry.get("kind") == "localized-usage":
                    key = entry.get("catalogKey")
                    if not isinstance(key, str) or key not in catalog_keys:
                        findings.append(f"{relative}:{line}: localized UsageError needs a valid catalogKey: {text!r}")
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
    return findings, len(sources)


def check(root=ROOT, inventory_path=INVENTORY):
    """Backward-compatible finding list used by inventory helper scripts."""
    findings, _ = check_with_coverage(root, inventory_path)
    return findings


def main():
    try:
        findings, source_count = check_with_coverage()
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"Go user-message inventory error: {exc}", file=sys.stderr)
        return 2
    if findings:
        for finding in findings:
            print(f"GAP: {finding}", file=sys.stderr)
        print(
            f"Go user-message scan failed: {len(findings)} findings across "
            f"{source_count} product Go sources",
            file=sys.stderr,
        )
        return 1
    print(f"Go user-message source scan passed ({source_count} product Go sources)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
