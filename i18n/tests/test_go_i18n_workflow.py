import os
import sys
import unittest

TOOLS = os.path.join(os.path.dirname(__file__), "..", "tools")
sys.path.insert(0, TOOLS)

from check_go_i18n_workflow import validate


class GoI18nWorkflowSafetyTest(unittest.TestCase):
    def workflow(self):
        path = os.path.normpath(os.path.join(TOOLS, "../../.github/workflows/go-i18n.yml"))
        with open(path, encoding="utf-8") as stream:
            return stream.read()

    def test_repository_workflow_has_protected_secret_boundary(self):
        self.assertEqual(validate(), [])

    def test_unprotected_dispatch_ref_is_rejected(self):
        workflow = self.workflow().replace(
            "github.event_name == 'workflow_dispatch' && github.ref_protected == true",
            "github.event_name == 'workflow_dispatch'",
        )
        self.assertIn("protected ref", " ".join(validate(workflow_text=workflow)))

    def test_provider_secret_in_read_only_job_is_rejected(self):
        workflow = self.workflow().replace(
            "      - name: Validate Go catalog and existing translation tooling",
            "      env:\n        AI_API_KEY: ${{ secrets.AI_API_KEY }}\n      - name: Validate Go catalog and existing translation tooling",
        )
        self.assertIn("verify job", " ".join(validate(workflow_text=workflow)))


if __name__ == "__main__":
    unittest.main()
