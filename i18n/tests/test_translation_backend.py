import os
import sys
import unittest
from unittest.mock import Mock, patch

TOOLS = os.path.join(os.path.dirname(__file__), "..", "tools")
sys.path.insert(0, TOOLS)

import translation_backend


class TranslationBackendSourceTargetTest(unittest.TestCase):
    def test_qwen_accepts_chinese_as_the_requested_target_language(self):
        with patch.object(translation_backend, "_qwen_request", return_value="配置损坏：%s") as request:
            result = translation_backend.qwen_translate(
                "corrupt state: %s", "zh", source_lang="en"
            )
        self.assertEqual(result, "配置损坏：%s")
        request.assert_called_once()

    def test_qwen_residual_lookup_uses_chinese_as_its_source_language(self):
        calls = []

        def request(text, target, terms=None, source_lang="zh"):
            calls.append((text, target, source_lang))
            return ["Nodes 中", "Noeuds", "Nœuds partagés"][len(calls) - 1]

        with patch.object(translation_backend, "_qwen_request", side_effect=request):
            result = translation_backend.qwen_translate(
                "Nodes and sharing", "fr", source_lang="en"
            )
        self.assertEqual(result, "Nœuds partagés")
        self.assertEqual(calls[1], ("中", "fr", "zh"))
        self.assertEqual(calls[2][2], "en")

    def test_default_accept_rule_allows_chinese_only_for_chinese_target(self):
        self.assertTrue(translation_backend._default_accept("状态", "zh"))
        self.assertFalse(translation_backend._default_accept("状态", "fr"))
        self.assertFalse(translation_backend._default_accept("", "zh"))

    def test_english_technical_token_needs_no_provider_call(self):
        with patch.object(translation_backend, "_provider_chain", side_effect=AssertionError("provider call")):
            result = translation_backend.translate("Xray", "fr", source_lang="en")
        self.assertEqual(result, "Xray")

    def test_google_maps_chinese_target_to_deep_translator_locale(self):
        translator = Mock()
        translator.translate.return_value = "配置状态"
        with patch.object(translation_backend, "GoogleTranslator", return_value=translator) as factory:
            result = translation_backend.google_translate("config status", "zh", source_lang="en")
        self.assertEqual(result, "配置状态")
        factory.assert_called_once_with(source="en", target="zh-CN")

    def test_english_source_protects_technical_terms_not_regular_prose(self):
        protected_text, protected = translation_backend.protect_source_terms(
            "Idleleo uses Xray status %s with --root TLS",
            [
                {"source": "status", "target": "状态"},
                {"source": "TLS", "target": "TLS"},
            ],
            source_lang="en",
        )
        self.assertEqual(protected_text, "__TERM_0__ uses __TERM_1__ status __TERM_2__ with __TERM_3__ __TERM_4__")
        self.assertEqual(protected, ["Idleleo", "Xray", "%s", "--root", "TLS"])


if __name__ == "__main__":
    unittest.main()
