import json
import os
import sys
import tempfile
import unittest

TOOLS = os.path.join(os.path.dirname(__file__), "..", "tools")
sys.path.insert(0, TOOLS)

from check_go_user_messages import check


class GoUserMessageInventoryTest(unittest.TestCase):
    def setup_fixture(self, source, allowlist=None, locales=None):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "internal/cli"))
        os.makedirs(os.path.join(root, "i18n/go"))
        with open(os.path.join(root, "internal/cli/example.go"), "w", encoding="utf-8") as stream:
            stream.write(source)
        with open(os.path.join(root, "i18n/go/catalog_keys.json"), "w", encoding="utf-8") as stream:
            json.dump({"keys": ["example.ok"]}, stream)
        inventory = {
            "schemaVersion": 1,
            "locales": locales or ["zh", "en", "fr", "fa", "ru", "ko"],
            "sources": ["internal/cli/example.go"],
            "rawOutputAllowlist": allowlist or [],
        }
        inventory_path = os.path.join(root, "i18n/go/user_messages.json")
        with open(inventory_path, "w", encoding="utf-8") as stream:
            json.dump(inventory, stream)
        return root, inventory_path

    def test_literal_human_output_is_reported_as_a_gap(self):
        root, inventory = self.setup_fixture('package cli\nfunc run() { fmt.Fprintln(opts.Out, "The service could not be restarted.") }\n')
        findings = check(root, inventory)
        self.assertTrue(any("unclassified literal output" in item for item in findings))

    def test_catalogued_output_is_allowed_and_unknown_ids_are_reported(self):
        source = 'package cli\nfunc run() { fmt.Fprintln(opts.Out, i18n.T(lang, "example.missing")) }\n'
        root, inventory = self.setup_fixture(source)
        self.assertTrue(any("unknown inventory/catalog key 'example.missing'" in item for item in check(root, inventory)))

    def test_exact_machine_allowlist_requires_reason_and_classification(self):
        source = 'package cli\nfunc run() { fmt.Fprintf(opts.Out, "component=%s action=%s\\n", name, action) }\n'
        allowlist = [{
            "path": "internal/cli/example.go",
            "literal": "component=%s action=%s\n",
            "kind": "machine",
            "reason": "Stable key/value output retained for CLI consumers.",
        }]
        root, inventory = self.setup_fixture(source, allowlist)
        self.assertEqual(check(root, inventory), [])

    def test_inventory_requires_all_six_locales(self):
        root, inventory = self.setup_fixture("package cli\n", locales=["en"])
        with self.assertRaisesRegex(ValueError, "all six supported locales"):
            check(root, inventory)


if __name__ == "__main__":
    unittest.main()
