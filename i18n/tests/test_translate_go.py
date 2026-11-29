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
        translate_go.validate_translation("Rate %#08x; %.2f; %t; %v; 100%%", "Débit %#08x; %.2f; %t; %v; 100%%", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("Xray port %d", "Xray port %s", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("%[0]d", "%[0]d", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("%[1]s %[1]d", "%[1]s %[1]d", "fr")
        with self.assertRaises(TranslationError):
            translate_go.validate_translation("wrap %w", "envelopper %w", "fr")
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
        entry["reviewStatus"] = "owner-accepted"
        entry["sourceHash"] = "stale-source-hash"
        for lang in translate_go.LANGUAGES:
            if lang != "en":
                entry["translations"][lang] = "old cached text"
        with patch.object(translate_go, "translate", side_effect=lambda text, lang, **kwargs: text) as provider:
            translate_go.process(doc, cache_dir=tempfile.mkdtemp())
        self.assertEqual(provider.call_count, 5)
        self.assertTrue(all(value == entry["source"] for lang, value in entry["translations"].items() if lang != "en"))
        self.assertEqual(entry["sourceHash"], translate_go.source_digest(entry["source"], entry["context"]))
        self.assertEqual(entry["reviewStatus"], "unreviewed")

    def test_context_change_keeps_manual_override_and_requires_review(self):
        doc = self.base_doc()
        entry = doc["messages"]["test.message"]
        entry["reviewStatus"] = "owner-accepted"
        entry["context"] = "updated meaning"
        override_value = "Idleleo Xray fr"
        with patch.object(translate_go, "load_overrides", return_value={entry["source"]: override_value}), \
             patch.object(translate_go, "translate", side_effect=AssertionError("override must be preserved")):
            translate_go.process(doc, cache_dir=tempfile.mkdtemp())
        self.assertEqual(entry["translations"]["fr"], override_value)
        self.assertEqual(entry["reviewStatus"], "unreviewed")

    def test_force_refresh_downgrades_previously_accepted_translations(self):
        doc = self.base_doc()
        entry = doc["messages"]["test.message"]
        entry["reviewStatus"] = "owner-accepted"
        for lang in translate_go.LANGUAGES:
            if lang != "en":
                entry["translations"][lang] = f"Idleleo Xray old {lang}"
        with patch.object(translate_go, "translate", side_effect=lambda text, lang, **kwargs: f"Idleleo Xray new {lang}"):
            translate_go.process(doc, force=True, cache_dir=tempfile.mkdtemp())
        self.assertEqual(entry["reviewStatus"], "unreviewed")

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

    def test_human_override_precedes_cache_and_provider(self):
        folder = tempfile.mkdtemp()
        doc = self.base_doc()
        entry = doc["messages"]["test.message"]
        cache_key = f"{translate_go.source_digest(entry['source'], entry['context'])}:test.message"
        for lang in translate_go.LANGUAGES:
            if lang == translate_go.SOURCE_LANGUAGE:
                continue
            with open(os.path.join(folder, f"cache_{lang}.json"), "w", encoding="utf-8") as stream:
                json.dump({cache_key: "stale cache value"}, stream)
        with patch.object(translate_go, "load_overrides", return_value={entry["source"]: entry["source"]}), \
             patch.object(translate_go, "translate", side_effect=AssertionError("override must precede provider")):
            translate_go.process(doc, cache_dir=folder)
        self.assertTrue(all(
            value == entry["source"]
            for lang, value in entry["translations"].items()
            if lang != "en"
        ))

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

    def test_owner_accepted_catalog_entry_is_valid_and_not_refreshed(self):
        doc = self.base_doc()
        entry = doc["messages"]["test.message"]
        entry["reviewStatus"] = "owner-accepted"
        for lang in translate_go.LANGUAGES:
            if lang != "en":
                entry["translations"][lang] = f"accepted Idleleo Xray {lang}"
        folder = tempfile.mkdtemp()
        catalog_path = os.path.join(folder, "catalog.json")
        manifest_path = os.path.join(folder, "keys.json")
        with open(catalog_path, "w", encoding="utf-8") as stream:
            json.dump(doc, stream)
        with open(manifest_path, "w", encoding="utf-8") as stream:
            json.dump({"schemaVersion": 1, "sourceLanguage": "en", "keys": ["test.message"]}, stream)
        with patch.object(translate_go, "KEY_MANIFEST", manifest_path):
            translate_go.load_catalog(catalog_path)

        with patch.object(translate_go, "translate", side_effect=AssertionError("accepted text was refreshed")):
            translate_go.process(doc, refresh_unreviewed=True, cache_dir=tempfile.mkdtemp())

        self.assertEqual(entry["reviewStatus"], "owner-accepted")
        self.assertEqual(entry["translations"]["fa"], "accepted Idleleo Xray fa")

    def test_catalog_write_is_atomic_json(self):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, "catalog.json")
        translate_go.atomic_json(path, {"é": "文本"})
        with open(path, encoding="utf-8") as stream:
            self.assertEqual(json.load(stream), {"é": "文本"})
        self.assertEqual(os.listdir(folder), ["catalog.json"])

    def test_catalog_loader_enforces_unique_keys_and_canonical_manifest(self):
        folder = tempfile.mkdtemp()
        catalog_path = os.path.join(folder, "catalog.json")
        manifest_path = os.path.join(folder, "keys.json")
        doc = self.base_doc()
        with open(catalog_path, "w", encoding="utf-8") as stream:
            json.dump(doc, stream)
        with open(manifest_path, "w", encoding="utf-8") as stream:
            json.dump({"schemaVersion": 1, "sourceLanguage": "en", "keys": ["test.message"]}, stream)
        with patch.object(translate_go, "KEY_MANIFEST", manifest_path):
            self.assertEqual(set(translate_go.load_catalog(catalog_path)["messages"]), {"test.message"})
            with open(manifest_path, "w", encoding="utf-8") as stream:
                json.dump({"schemaVersion": 1, "sourceLanguage": "en", "keys": ["other.message"]}, stream)
            with self.assertRaisesRegex(TranslationError, "key set differs"):
                translate_go.load_catalog(catalog_path)

        with open(catalog_path, "w", encoding="utf-8") as stream:
            stream.write('{"schemaVersion":1,"schemaVersion":1}')
        with self.assertRaisesRegex(TranslationError, "duplicate JSON key"):
            translate_go.load_catalog(catalog_path)

    def test_catalog_loader_rejects_unknown_locale_and_wrong_english_source(self):
        folder = tempfile.mkdtemp()
        catalog_path = os.path.join(folder, "catalog.json")
        manifest_path = os.path.join(folder, "keys.json")
        doc = self.base_doc()
        with open(manifest_path, "w", encoding="utf-8") as stream:
            json.dump({"schemaVersion": 1, "sourceLanguage": "en", "keys": ["test.message"]}, stream)
        with patch.object(translate_go, "KEY_MANIFEST", manifest_path):
            doc["messages"]["test.message"]["translations"]["xx"] = "unexpected"
            with open(catalog_path, "w", encoding="utf-8") as stream:
                json.dump(doc, stream)
            with self.assertRaisesRegex(TranslationError, "unknown locales"):
                translate_go.load_catalog(catalog_path)
            del doc["messages"]["test.message"]["translations"]["xx"]
            doc["messages"]["test.message"]["translations"]["en"] = "different source"
            with open(catalog_path, "w", encoding="utf-8") as stream:
                json.dump(doc, stream)
            with self.assertRaisesRegex(TranslationError, "English translation must equal source"):
                translate_go.load_catalog(catalog_path)

    def test_provider_partial_failure_does_not_write_catalog_or_cache(self):
        folder = tempfile.mkdtemp()
        catalog_path = os.path.join(folder, "catalog.json")
        manifest_path = os.path.join(folder, "keys.json")
        cache_dir = os.path.join(folder, "cache")
        doc = self.base_doc()
        for lang in translate_go.LANGUAGES:
            if lang != translate_go.SOURCE_LANGUAGE:
                doc["messages"]["test.message"]["translations"].pop(lang, None)
        with open(catalog_path, "w", encoding="utf-8") as stream:
            json.dump(doc, stream)
        with open(manifest_path, "w", encoding="utf-8") as stream:
            json.dump({"schemaVersion": 1, "sourceLanguage": "en", "keys": ["test.message"]}, stream)
        with open(catalog_path, "rb") as stream:
            before = stream.read()

        def provider(text, lang, **kwargs):
            if lang == "ru":
                raise TranslationError("simulated provider failure")
            return text

        with patch.object(translate_go, "KEY_MANIFEST", manifest_path), \
             patch.object(translate_go, "CACHE_DIR", cache_dir), \
             patch.object(translate_go, "translate", side_effect=provider):
            self.assertEqual(translate_go.main(["--catalog", catalog_path]), 1)

        with open(catalog_path, "rb") as stream:
            self.assertEqual(stream.read(), before)
        self.assertFalse(os.path.exists(cache_dir))


if __name__ == "__main__":
    unittest.main()
