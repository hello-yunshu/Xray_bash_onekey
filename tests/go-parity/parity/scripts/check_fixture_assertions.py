#!/usr/bin/env python3
"""Fixture assertion-strength scanner (audit item H-04).

The old gate only rejected the literal substring `check(True`. A fixture can
still be weak in several other ways, so this scanner looks for:

  1. Constant-true / constant-false assertions:
     * `check(True`, `need(True`, `ok(True`, `bad(True`, `assert True`,
       `assert 1`, bare `assert`,
     * constant conditions `if True:` / `if 1:`,
     * constant boolean assignments such as `ok = True`, `passed = False`.
  2. Empty or assertion-free fixtures: no `check/need/ok/bad` call at all,
     or fewer than MIN_ASSERTIONS assertion calls.
  3. Command-existence / exit-code-only fixtures: the fixture runs a command
     (`self.run(`, `subprocess.run(`, `need_tool(`, `shutil.which(`) but
     never compares output, state, file presence or JSON content.
  4. Empty test body: `main(f)` containing only a docstring / `pass` /
     comments.

This is a static heuristic, not a proof of real behavior: the CI review still
has to confirm each fixture exercises actual system behavior.

Usage: check_fixture_assertions.py [PATH ...]
Exit: 0 clean, 1 violations, 2 usage/read error.
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FEATURES_DIR = ROOT / "features"

MIN_ASSERTIONS = 2

# Assertion call sites: self.check(/f.check(/fixture.check( or bare check(.
ASSERTION_RE = re.compile(
    r"(?:self|f|fixture)\.(check|need|ok|bad)\s*\(|"
    r"(?<![A-Za-z0-9_])(check|need|ok|bad)\s*\("
)
CONSTANT_ASSERT_RE = re.compile(
    r"(?:self|f|fixture)?\s*(?:check|need|ok|bad)\s*\(\s*(True|1)\b|assert\s+(True|1)\b"
)
BARE_ASSERT_RE = re.compile(r"^\s*assert\s*$")
CONSTANT_COND_RE = re.compile(r"^\s*if\s+(True|1)\s*:")
CONSTANT_ASSIGN_RE = re.compile(
    r"^\s*(?:ok|bad|passed|failed|result|flag)\s*=\s*(True|False|1|0)\s*$"
)
EXEC_RE = re.compile(
    r"(?:self|f|fixture)\.run\s*\(|subprocess\.(?:run|Popen|check_output)\s*\(|"
    r"(?:self|f|fixture)\.need_tool\s*\(|shutil\.which\s*\("
)
# Tokens that indicate a real output/state/content comparison happened.
COMPARE_TOKEN_RE = re.compile(
    r"\.stdout|\.out\b|\.err\b|\.text\b|json_of|==|!=|\bin\b|\bnot in\b|"
    r"is_file\(|is_dir\(|is_symlink\(|match\(|\.get\(|\.status\b|active|enabled|"
    r"contains|rc\s*==|rc\s*!=|HEX|PBK|SPIDERX"
)


def scan_text(name, text):
    """Return a list of violations: (line, rule, message)."""
    violations = []
    lines = text.splitlines()
    assertion_calls = 0
    exec_seen = False
    compare_seen = False

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if CONSTANT_ASSERT_RE.search(line):
            violations.append((lineno, "constant-assert",
                               "constant-true assertion (True/1) has no discriminating power"))
        if BARE_ASSERT_RE.match(line):
            violations.append((lineno, "bare-assert", "bare `assert` with no condition"))
        if CONSTANT_COND_RE.match(line):
            violations.append((lineno, "constant-condition", "constant `if True/1` condition"))
        if CONSTANT_ASSIGN_RE.match(line):
            violations.append((lineno, "constant-assign", "constant boolean assignment; do not hardcode a pass"))

        assertion_calls += len(ASSERTION_RE.findall(line))
        exec_seen = exec_seen or bool(EXEC_RE.search(line))
        compare_seen = compare_seen or bool(COMPARE_TOKEN_RE.search(line))

    if assertion_calls == 0:
        violations.append((0, "no-assertion",
                           "fixture has no check/need/ok/bad assertion call"))
    elif assertion_calls < MIN_ASSERTIONS:
        violations.append((0, "too-few-assertions",
                           f"fixture only has {assertion_calls} assertion call(s); "
                           f"minimum is {MIN_ASSERTIONS}"))

    if exec_seen and not compare_seen:
        violations.append((0, "rc-only",
                           "fixture runs a command but never compares output, state, file "
                           "presence or JSON content (exit-code/command-existence only)"))

    # Empty main body: locate `def main(f):` and inspect the following block.
    body_lines = []
    in_main = False
    for line in lines:
        if re.match(r"^def main\s*\(", line):
            in_main = True
            continue
        if in_main:
            if re.match(r"^def \w+\s*\(", line):
                break
            body_lines.append(line)
    non_body = [ln for ln in body_lines if ln.strip()
                and not ln.strip().startswith("#") and ln.strip() != "pass"]
    if body_lines and not non_body:
        violations.append((0, "empty-body", "main(f) body is empty (docstring/pass/comment only)"))

    return violations


def scan_path(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"ASSERTION SCAN ERROR: cannot read {path}: {exc}", file=sys.stderr)
        return None
    return [(Path(path).name, lineno, rule, msg) for lineno, rule, msg in scan_text(str(path), text)]


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", help="fixture files; default: features/F*_test.py")
    args = parser.parse_args(argv)

    paths = [Path(p) for p in args.paths] if args.paths else sorted(FEATURES_DIR.glob("F*_test.py"))
    if not paths:
        print("ASSERTION SCAN: no fixture files found", file=sys.stderr)
        return 2

    all_violations = []
    for path in paths:
        violations = scan_path(path)
        if violations is None:
            return 2
        all_violations.extend(violations)

    for name, lineno, rule, msg in all_violations:
        where = f":{lineno}" if lineno else ""
        print(f"{name}{where} [{rule}] {msg}")
    print(f"assertion scan: {len(all_violations)} violation(s) in {len(paths)} fixture(s)")
    return 1 if all_violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
