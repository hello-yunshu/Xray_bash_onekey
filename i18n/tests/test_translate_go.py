# color-test-fixture: deliberately supplies a literal ANSI escape as invalid translation input.
import copy
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = os.path.join(os.path.dirname(__file__), "..", "tools")
sys.path.insert(0, TOOLS)

import translate_go
from translation_backend import TranslationError


class GoCatalogGeneratorTest(unittest.TestCase):
    def base_doc(self):
        source = "Idleleo uses Xray."
        return {
            "schemaVersion": 1,
            "sourceLanguage": "en",
            "messages": {
                "test.message": {
                    "source": source,
                    "context": "test message",
                    "translations": {"en": source},
                    "sourceHash": translate_go.source_digest(source, "test message"),
                    "reviewStatus": "unreviewed",
                }
            },
        }

    def test_format_and_protected_tokens_are_enforced(self):
        translate_go.validate_translation("Xray port %d", "Xray port %d", "fr")
        translate_go.validate_translation("%s expires in %d days", "%[2]d jours : %[1]s", "fr")
        translate_go.validate_translation("%[3]*.[2]*[1]f", "%[3]*.[2]*[1]f", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("Xray port %d", "Xray port %s", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("Xray service", "service", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("First\nSecond", "Première seconde", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("Xray", "Xray\x1b[31m", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("Xray", "Xray\u202e", "fr")

    def test_provider_boundary_newlines_are_restored_but_interior_breaks_are_checked(self):
        source = "corrupt state: %s\n"
        translated = translate_go.preserve_boundary_newlines(source, "配置损坏：%s")
        self.assertEqual(translated, "配置损坏：%s\n")
        translate_go.validate_translation(source, translated, "zh")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("First\nSecond", "Première seconde", "fr")

    def test_generation_translates_all_locales_and_updates_cache_in_memory(self):
        doc = self.base_doc()
        cache_dir = tempfile.mkdtemp()
        with patch.object(translate_go, "translate", side_effect=lambda text, lang, **kwargs: text):
            caches = translate_go.process(doc, cache_dir=cache_dir)
        entry = doc["messages"]["test.message"]
        self.assertEqual(set(entry["translations"]), set(translate_go.LANGUAGES))
        self.assertEqual(entry["sourceHash"], translate_go.source_digest(entry["source"], entry["context"]))
        self.assertEqual(len(caches), 5)

    def test_check_mode_rejects_missing_translation_without_mutating_input(self):
        doc = self.base_doc()
        before = copy.deepcopy(doc)
        with self.assertRaises(TranslationError):
            translate_go.process(doc, check_only=True, cache_dir=tempfile.mkdtemp())
        self.assertEqual(doc, before)

    def test_source_change_retranslates_every_stale_locale(self):
        doc = self.base_doc()
        entry = doc["messages"]["test.message"]
        entry["sourceHash"] = "stale-source-hash"
        for lang in translate_go.LANGUAGES:
            if lang != "en":
                entry["translations"][lang] = "old cached text"
        with patch.object(translate_go, "translate", side_effect=lambda text, lang, **kwargs: text) as provider:
            translate_go.process(doc, cache_dir=tempfile.mkdtemp())
        self.assertEqual(provider.call_count, 5)
        self.assertTrue(all(value == entry["source"] for lang, value in entry["translations"].items() if lang != "en"))
        self.assertEqual(entry["sourceHash"], translate_go.source_digest(entry["source"], entry["context"]))

    def test_context_change_invalidates_cache_key(self):
        doc = self.base_doc()
        entry = doc["messages"]["test.message"]
        entry["context"] = "different meaning"
        with patch.object(translate_go, "translate", side_effect=lambda text, lang, **kwargs: text) as provider:
            translate_go.process(doc, cache_dir=tempfile.mkdtemp())
        self.assertEqual(provider.call_count, 5)

    def test_translation_cache_is_reused_without_provider_calls(self):
        cache_dir = tempfile.mkdtemp()
        first = self.base_doc()
        with patch.object(translate_go, "translate", side_effect=lambda text, lang, **kwargs: text) as provider:
            caches = translate_go.process(first, cache_dir=cache_dir)
        self.assertEqual(provider.call_count, 5)
        for path, cache in caches.items():
            translate_go.atomic_json(path, cache)
        second = self.base_doc()
        with patch.object(translate_go, "translate", side_effect=AssertionError("cache miss")):
            translate_go.process(second, cache_dir=cache_dir)
        self.assertEqual(set(second["messages"]["test.message"]["translations"]), set(translate_go.LANGUAGES))

    def test_refresh_unreviewed_retranslates_only_unreviewed_entries(self):
        doc = self.base_doc()
        source = "Xray certificate status"
        doc["messages"]["test.reviewed"] = {
            "source": source,
            "context": "certificate status",
            "translations": {"en": source},
            "sourceHash": translate_go.source_digest(source, "certificate status"),
            "reviewStatus": "reviewed",
        }
        for lang in translate_go.LANGUAGES:
            if lang != "en":
                doc["messages"]["test.reviewed"]["translations"][lang] = f"Xray status {lang}"

        def provider(text, lang, **kwargs):
            return f"Idleleo Xray refreshed {lang}"

        with patch.object(translate_go, "translate", side_effect=provider) as mocked:
            translate_go.process(
                doc,
                refresh_unreviewed=True,
                cache_dir=tempfile.mkdtemp(),
            )

        self.assertEqual(mocked.call_count, 5)
        self.assertTrue(all(
            value == f"Idleleo Xray refreshed {lang}"
            for lang, value in doc["messages"]["test.message"]["translations"].items()
            if lang != "en"
        ))
        self.assertTrue(all(
            value == f"Xray status {lang}"
            for lang, value in doc["messages"]["test.reviewed"]["translations"].items()
            if lang != "en"
        ))

    def test_refresh_unreviewed_reuses_cache_and_preserves_review_status(self):
        cache_dir = tempfile.mkdtemp()
        first = self.base_doc()
        with patch.object(translate_go, "translate", side_effect=lambda text, lang, **kwargs: f"Idleleo Xray {lang}") as provider:
            caches = translate_go.process(first, refresh_unreviewed=True, cache_dir=cache_dir)
        self.assertEqual(provider.call_count, 5)
        self.assertEqual(first["messages"]["test.message"]["reviewStatus"], "unreviewed")
        for path, cache in caches.items():
            translate_go.atomic_json(path, cache)

        second = self.base_doc()
        with patch.object(translate_go, "translate", side_effect=AssertionError("cache miss")):
            translate_go.process(second, refresh_unreviewed=True, cache_dir=cache_dir)
        self.assertEqual(second["messages"]["test.message"]["translations"]["fr"], "Idleleo Xray fr")
        self.assertEqual(second["messages"]["test.message"]["reviewStatus"], "unreviewed")

    def test_catalog_write_is_atomic_json(self):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, "catalog.json")
        translate_go.atomic_json(path, {"é": "文本"})
        with open(path, encoding="utf-8") as stream:
            self.assertEqual(json.load(stream), {"é": "文本"})
        self.assertEqual(os.listdir(folder), ["catalog.json"])


if __name__ == "__main__":
    unittest.main()
