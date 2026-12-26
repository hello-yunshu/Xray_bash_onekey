import os
import sys
import unittest

TOOLS = os.path.join(os.path.dirname(__file__), "..", "tools")
sys.path.insert(0, TOOLS)

from check_go_user_messages import check


class PublicGoMessageInventoryTest(unittest.TestCase):
    def test_product_go_sources_have_no_unclassified_literal_output(self):
        repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        inventory = os.path.join(repo, "i18n", "go", "user_messages.json")
        self.assertEqual(check(repo, inventory), [])


if __name__ == "__main__":
    unittest.main()
