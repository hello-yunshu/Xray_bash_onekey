"""Static assertion-strength scanner regressions (audit item H-04).

Covers the variants the old `check(True` substring scan missed: constant-true
assertions, bare asserts, empty bodies, exit-code/command-existence-only
fixtures, constant boolean assignments and too few assertions.
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_fixture_assertions as scanner  # noqa: E402

STRONG = '''
def main(f):
    f.need(f.bash_repo is not None, "bash baseline present")
    r = f.run(["idleleo", "version"])
    f.check(r.rc == 0, "version rc=0", r.text)
    f.check(r.out.strip() == "idleleo 0.3.0", "version identifies idleleo")
'''

WEAK_CONSTANT = '''
def main(f):
    assert True
    f.check(True, "always true")
'''

WEAK_EMPTY = '''
def main(f):
    pass
'''

WEAK_RC_ONLY = '''
def main(f):
    f.run(["idleleo", "status"])
'''

WEAK_ASSIGN = '''
def main(f):
    ok = True
    f.check(ok, "ok")
'''

WEAK_TOO_FEW = '''
def main(f):
    f.check(True, "one")
'''


def rules(text):
    return [rule for _line, rule, _msg in scanner.scan_text("sample", text)]


class WeakAssertionScannerTests(unittest.TestCase):
    def test_strong_fixture_is_clean(self):
        self.assertEqual(rules(STRONG), [])

    def test_constant_true_assertions_flagged(self):
        rs = rules(WEAK_CONSTANT)
        self.assertIn("constant-assert", rs)

    def test_empty_body_flagged(self):
        rs = rules(WEAK_EMPTY)
        self.assertIn("empty-body", rs)
        self.assertIn("no-assertion", rs)

    def test_rc_only_fixture_flagged(self):
        self.assertIn("rc-only", rules(WEAK_RC_ONLY))

    def test_constant_assignment_flagged(self):
        self.assertIn("constant-assign", rules(WEAK_ASSIGN))

    def test_too_few_assertions_flagged(self):
        self.assertIn("too-few-assertions", rules(WEAK_TOO_FEW))

    def test_real_fixtures_have_assertions(self):
        # Regression: the scanner must not flag existing fixtures as
        # assertion-free or empty-bodied. Other weak-assertion rules are
        # reported separately and reviewed in CI.
        for fixture in sorted((ROOT / "features").glob("F*_test.py")):
            violations = scanner.scan_path(fixture)
            rules_ = {rule for _name, _line, rule, _msg in violations}
            self.assertNotIn("no-assertion", rules_, f"{fixture.name} has no assertion")
            self.assertNotIn("empty-body", rules_, f"{fixture.name} body is empty")

    def test_scan_path_reports_filename_and_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "F99_test.py"
            p.write_text(WEAK_CONSTANT, encoding="utf-8")
            violations = scanner.scan_path(p)
            self.assertTrue(violations)
            self.assertEqual(violations[0][0], "F99_test.py")

    def test_main_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            weak = Path(tmp) / "weak.py"
            weak.write_text(WEAK_EMPTY, encoding="utf-8")
            clean = Path(tmp) / "clean.py"
            clean.write_text(STRONG, encoding="utf-8")
            self.assertEqual(scanner.main([str(weak)]), 1)
            self.assertEqual(scanner.main([str(clean)]), 0)


if __name__ == "__main__":
    unittest.main()
