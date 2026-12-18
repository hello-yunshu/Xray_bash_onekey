import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TOOLS = os.path.join(os.path.dirname(__file__), "..", "tools")
sys.path.insert(0, TOOLS)

from check_go_user_messages import check


class GoUserMessageInventoryTest(unittest.TestCase):
    def setUp(self):
        self._temporary_directories = []

    def tearDown(self):
        for root in self._temporary_directories:
            shutil.rmtree(root, ignore_errors=True)

    def write_file(self, root, relative, source):
        path = os.path.join(root, *relative.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as stream:
            stream.write(source)

    def git(self, root, *arguments):
        subprocess.run(
            ["git", *arguments],
            cwd=root,
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )

    def setup_fixture(self, source, allowlist=None, locales=None, git=True):
        root = tempfile.mkdtemp()
        self._temporary_directories.append(root)
        os.makedirs(os.path.join(root, "i18n/go"))
        self.write_file(root, "internal/cli/example.go", source)
        with open(os.path.join(root, "i18n/go/catalog_keys.json"), "w", encoding="utf-8") as stream:
            json.dump({"keys": ["example.ok"]}, stream)
        inventory = {
            "schemaVersion": 1,
            "locales": locales or ["zh", "en", "fr", "fa", "ru", "ko"],
            # Kept deliberately short: legacy `sources` is additive metadata,
            # never the complete product-source boundary.
            "sources": ["internal/cli/example.go"],
            "rawOutputAllowlist": allowlist or [],
        }
        inventory_path = os.path.join(root, "i18n/go/user_messages.json")
        with open(inventory_path, "w", encoding="utf-8") as stream:
            json.dump(inventory, stream)
        if git:
            self.git(root, "init", "--quiet")
        return root, inventory_path

    def test_literal_human_output_is_reported_as_a_gap(self):
        root, inventory = self.setup_fixture('package cli\nfunc run() { fmt.Fprintln(opts.Out, "The service could not be restarted.") }\n')
        findings = check(root, inventory)
        self.assertTrue(any("unclassified literal output" in item for item in findings))

    def test_catalogued_output_is_allowed_and_unknown_ids_are_reported(self):
        source = 'package cli\nfunc run() { fmt.Fprintln(opts.Out, i18n.T(lang, "example.missing")) }\n'
        root, inventory = self.setup_fixture(source)
        findings = check(root, inventory)
        self.assertTrue(any("unknown inventory/catalog key 'example.missing'" in item for item in findings))

    def test_exact_machine_allowlist_requires_reason_and_classification(self):
        source = r'package cli' + "\n" + r'func run() { fmt.Fprintf(opts.Out, "component=%s action=%s\n", name, action) }' + "\n"
        allowlist = [{
            "path": "internal/cli/example.go",
            "literal": "component=%s action=%s\n",
            "kind": "machine",
            "reason": "Stable key/value output retained for CLI consumers.",
        }]
        root, inventory = self.setup_fixture(source, allowlist)
        self.assertEqual(check(root, inventory), [])

    def test_exact_raw_diagnostic_allowlist_still_covers_fmt_and_usage_messages(self):
        source = (
            'package cli\n'
            'func run() {\n'
            ' fmt.Fprintln(opts.Err, "external command failed")\n'
            ' _ = UsageError{Msg: "pre-language argument detail"}\n'
            '}\n'
        )
        allowlist = [
            {
                "path": "internal/cli/example.go",
                "literal": "external command failed",
                "kind": "raw-diagnostic",
                "reason": "External command text retained for diagnostics.",
            },
            {
                "path": "internal/cli/example.go",
                "literal": "pre-language argument detail",
                "kind": "raw-diagnostic",
                "reason": "Argument error emitted before the locale is resolved.",
            },
        ]
        root, inventory = self.setup_fixture(source, allowlist)
        self.assertEqual(check(root, inventory), [])

    def test_internal_error_classification_does_not_cover_direct_output(self):
        source = (
            'package cli\n'
            'func run() {\n'
            ' err := fmt.Errorf("metadata is unavailable: %w", cause)\n'
            ' fmt.Fprintln(opts.Err, "metadata is unavailable")\n'
            ' _ = err\n'
            '}\n'
        )
        allowlist = [{
            "path": "internal/cli/example.go",
            "literal": "metadata is unavailable: %w",
            "kind": "internal-error",
            "reason": "Returned error chain; CLI fail supplies a localized summary.",
        }]
        root, inventory = self.setup_fixture(source, allowlist)
        findings = check(root, inventory)
        self.assertFalse(any("metadata is unavailable: %w" in item for item in findings))
        self.assertTrue(any("metadata is unavailable" in item and "Fprintln" not in item for item in findings))

    def test_format_only_layout_is_not_treated_as_prose(self):
        source = 'package cli\nfunc run() { fmt.Fprintf(opts.Out, "%s\\n1  %s\\n0  %s\\n", title, add, cancel) }\n'
        root, inventory = self.setup_fixture(source)
        self.assertEqual(check(root, inventory), [])

    def test_allowlist_cannot_exempt_a_whole_file_or_another_path(self):
        source = (
            'package cli\n'
            'func run() {\n'
            ' fmt.Fprintln(opts.Out, "approved raw detail")\n'
            ' fmt.Fprintln(opts.Out, "still needs a decision")\n'
            '}\n'
        )
        allowlist = [{
            "path": "internal/cli/example.go",
            "literal": "approved raw detail",
            "kind": "raw-diagnostic",
            "reason": "Only this exact literal at this path is approved.",
        }]
        root, inventory = self.setup_fixture(source, allowlist)
        self.write_file(
            root,
            "internal/cli/other.go",
            'package cli\nfunc other() { fmt.Fprintln(opts.Out, "approved raw detail") }\n',
        )
        findings = check(root, inventory)
        self.assertTrue(any("example.go" in item and "still needs a decision" in item for item in findings))
        self.assertTrue(any("other.go" in item and "approved raw detail" in item for item in findings))
        self.assertFalse(any("example.go" in item and "approved raw detail" in item for item in findings))

    def test_new_unregistered_product_file_fails_tracked_or_untracked(self):
        for tracked in (True, False):
            with self.subTest(tracked=tracked):
                root, inventory = self.setup_fixture("package cli\n")
                self.write_file(
                    root,
                    "internal/cli/menu_new.go",
                    'package cli\nfunc runNew() { fmt.Fprintln(opts.Out, "new unregistered human output") }\n',
                )
                if tracked:
                    self.git(root, "add", "--", "internal/cli/menu_new.go")
                findings = check(root, inventory)
                self.assertTrue(any("internal/cli/menu_new.go" in item for item in findings))
                self.assertTrue(any("new unregistered human output" in item for item in findings))

    def test_gitignored_untracked_product_file_is_still_scanned(self):
        root, inventory = self.setup_fixture("package cli\n")
        self.write_file(root, ".gitignore", "internal/cli/menu_ignored.go\ninternal/cli/ignored-dir/\n")
        ignored_source = 'package cli\nfunc runIgnored() { fmt.Println("ignored does not mean out of scope") }\n'
        self.write_file(root, "internal/cli/menu_ignored.go", ignored_source)
        self.write_file(root, "internal/cli/ignored-dir/menu_hidden.go", ignored_source)
        findings = check(root, inventory)
        self.assertTrue(any("internal/cli/menu_ignored.go" in item for item in findings))
        self.assertTrue(any("internal/cli/ignored-dir/menu_hidden.go" in item for item in findings))

    def test_allowlist_path_must_be_one_exact_go_file(self):
        root, inventory_path = self.setup_fixture("package cli\n")
        with open(inventory_path, encoding="utf-8") as stream:
            inventory = json.load(stream)
        inventory["rawOutputAllowlist"] = [{
            "path": "internal/cli/example.go",
            "literal": "detail",
            "kind": "raw-diagnostic",
            "reason": "Exact output only.",
        }]
        for bad_path in (
            "internal/cli",
            "internal/cli/*.go",
            "internal/cli/**/*.go",
            "../outside.go",
            "/tmp/example.go",
        ):
            with self.subTest(path=bad_path):
                inventory["rawOutputAllowlist"][0]["path"] = bad_path
                with open(inventory_path, "w", encoding="utf-8") as stream:
                    json.dump(inventory, stream)
                with self.assertRaises(ValueError):
                    check(root, inventory_path)

    def test_invalid_allowlist_kind_or_reason_remains_a_gap_when_matched(self):
        source = 'package cli\nfunc run() { fmt.Println("needs a valid decision") }\n'
        root, inventory_path = self.setup_fixture(source)
        with open(inventory_path, encoding="utf-8") as stream:
            inventory = json.load(stream)
        for field, value in (("kind", "whole-file"), ("reason", "")):
            with self.subTest(field=field):
                inventory["rawOutputAllowlist"] = [{
                    "path": "internal/cli/example.go",
                    "literal": "needs a valid decision",
                    "kind": "raw-diagnostic",
                    "reason": "Valid reason.",
                    field: value,
                }]
                with open(inventory_path, "w", encoding="utf-8") as stream:
                    json.dump(inventory, stream)
                findings = check(root, inventory_path)
                self.assertTrue(any("invalid allowlist classification" in item for item in findings))

    def test_test_files_testdata_and_vendor_are_not_scanned(self):
        root, inventory = self.setup_fixture("package cli\n")
        ignored = 'package ignored\nfunc ignored() { fmt.Println("unclassified human output") }\n'
        self.write_file(root, "internal/cli/example_test.go", ignored)
        self.write_file(root, "internal/cli/testdata/fixture.go", ignored)
        self.write_file(root, "vendor/example.com/dependency/dependency.go", ignored)
        with open(inventory, encoding="utf-8") as stream:
            config = json.load(stream)
        # The legacy additive list must not reintroduce excluded paths either.
        config["sources"].extend([
            "internal/cli/example_test.go",
            "internal/cli/testdata/fixture.go",
            "vendor/example.com/dependency/dependency.go",
        ])
        with open(inventory, "w", encoding="utf-8") as stream:
            json.dump(config, stream)
        self.assertEqual(check(root, inventory), [])

    def test_exact_non_product_tool_exclusion_does_not_cover_siblings(self):
        root, inventory = self.setup_fixture("package cli\n")
        tool = 'package main\nfunc main() { fmt.Println("parity protocol output") }\n'
        self.write_file(root, "cmd/parity-adapter/main.go", tool)
        sibling = 'package main\nfunc main() { fmt.Println("new unclassified helper output") }\n'
        self.write_file(root, "cmd/parity-adapter/new_helper.go", sibling)
        findings = check(root, inventory)
        self.assertFalse(any("cmd/parity-adapter/main.go" in item for item in findings))
        self.assertTrue(any("cmd/parity-adapter/new_helper.go" in item for item in findings))

    def test_non_git_tree_fails_closed_instead_of_using_legacy_sources(self):
        root, inventory = self.setup_fixture("package cli\n", git=False)
        with self.assertRaisesRegex(ValueError, "git worktree|git repository"):
            check(root, inventory)

    def test_missing_git_fails_closed_instead_of_using_legacy_sources(self):
        root, inventory = self.setup_fixture("package cli\n")
        with mock.patch("subprocess.run", side_effect=FileNotFoundError("git")):
            with self.assertRaisesRegex(ValueError, "git"):
                check(root, inventory)

    def test_inventory_requires_all_six_locales(self):
        root, inventory = self.setup_fixture("package cli\n", locales=["en"])
        with self.assertRaisesRegex(ValueError, "all six supported locales"):
            check(root, inventory)


if __name__ == "__main__":
    unittest.main()
