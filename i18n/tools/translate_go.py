#!/usr/bin/env python3
"""Translate the embedded Go CLI catalog using the repository i18n pipeline.

The generator validates every locale in memory and atomically replaces the
catalog only after all messages pass formatting, protected-token, and glossary
checks. Use --check for an offline, read-only quality check.
"""

import argparse
import atexit
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unicodedata

from translation_backend import TranslationError, translate
from translation_glossary import check as glossary_check, provider_terms
from translation_overrides import load as load_overrides

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
CATALOG = os.path.join(ROOT, "internal/i18n/catalog.json")
KEY_MANIFEST = os.path.join(ROOT, "i18n/go/catalog_keys.json")
LANGUAGES = ("zh", "en", "fr", "fa", "ru", "ko")
SOURCE_LANGUAGE = "en"
CACHE_DIR = os.path.join(ROOT, "i18n/go")
PROTECTED_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:--[a-z][a-z0-9-]*|(?:idleleo|xray|nginx|reality|grpc|xhttp|websocket|"
    r"tls|sni|uuid|api|json|yaml|toml|http/3|quic|tcp|udp|ssh|acme|"
    r"systemctl|fail2ban|TTY|Go))(?![A-Za-z0-9])",
    re.IGNORECASE,
)
FMT_HELPER = os.path.join(os.path.dirname(__file__), "go_fmt_validate.go")
_FMT_LOCK = threading.Lock()
_FMT_PROCESS = None


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def source_digest(source, context):
    payload = json.dumps(
        {"source": source, "context": context, "format": format_signature(source)},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return digest(payload)


def format_signature(text):
    args = {}
    percents = 0
    next_arg = 1

    def index_at(pos):
        if pos >= len(text) or text[pos] != "[":
            return None, pos
        end = text.find("]", pos + 1)
        if end < 0 or not text[pos + 1:end].isdigit() or int(text[pos + 1:end]) < 1:
            raise TranslationError("invalid Go fmt argument index")
        return int(text[pos + 1:end]), end + 1

    i = 0
    while i < len(text):
        if text[i] != "%":
            i += 1
            continue
        i += 1
        if i >= len(text):
            raise TranslationError("trailing percent in Go fmt message")
        if text[i] == "%":
            percents += 1
            i += 1
            continue
        override, i = index_at(i)
        flags_start = i
        while i < len(text) and text[i] in "+#0- ":
            i += 1
        flags = text[flags_start:i]
        if i < len(text) and text[i] == "*":
            arg = override or next_arg
            args.setdefault(arg, []).append("int:width")
            next_arg = arg + 1
            override = None
            width = "*"
            i += 1
        else:
            start = i
            while i < len(text) and text[i].isdigit():
                i += 1
            width = text[start:i]
        precision = ""
        if i < len(text) and text[i] == ".":
            i += 1
            precision_index = None
            if i < len(text) and text[i] == "[":
                precision_index, end = index_at(i)
                if end < len(text) and text[end] == "*":
                    i = end
                else:
                    precision_index = None
            if i < len(text) and text[i] == "*":
                arg = precision_index or next_arg
                args.setdefault(arg, []).append("int:precision")
                next_arg = arg + 1
                precision = "*"
                i += 1
            else:
                start = i
                while i < len(text) and text[i].isdigit():
                    i += 1
                precision = text[start:i]
        explicit, end = index_at(i)
        if explicit is not None:
            override, i = explicit, end
        if i >= len(text):
            raise TranslationError("missing Go fmt verb")
        verb = text[i]
        i += 1
        type_by_verb = {
            **{v: "string" for v in "sq"},
            **{v: "int" for v in "db oOxXcU" if v != " "},
            **{v: "float" for v in "eEfFgG"},
            "t": "bool", "p": "pointer", "v": "any", "T": "any",
        }
        if verb not in type_by_verb:
            raise TranslationError(f"unsupported Go fmt verb %{verb}")
        arg = override or next_arg
        shape = f"{type_by_verb[verb]}:verb:{verb}:flags={flags}:width={width}:precision={precision}"
        args.setdefault(arg, []).append(shape)
        next_arg = arg + 1
    return (tuple((index, tuple(sorted(shapes))) for index, shapes in sorted(args.items())), percents)


def _sample_arguments(signature):
    """Build typed representative arguments for Go's real fmt implementation."""
    shaped, _ = signature
    by_index = {}
    for index, uses in shaped:
        types = {use.split(":", 1)[0] for use in uses}
        if len(types) != 1:
            raise TranslationError("one Go fmt argument is used with incompatible types")
        by_index[index] = next(iter(types))
    if not by_index:
        return []
    samples = []
    for index in range(1, max(by_index) + 1):
        kind = by_index.get(index, "string")
        if kind in ("int",):
            value = {"type": "int", "value": 7}
        elif kind == "float":
            value = {"type": "float", "value": 1.25}
        elif kind == "bool":
            value = {"type": "bool", "value": True}
        elif kind == "pointer":
            value = {"type": "pointer", "value": 1}
        elif kind in ("string", "any"):
            value = {"type": "string", "value": "example.invalid"}
        else:
            raise TranslationError("unsupported Go fmt argument type %s" % kind)
        samples.append(value)
    return samples


def _format_helper():
    global _FMT_PROCESS
    if _FMT_PROCESS is not None and _FMT_PROCESS.poll() is None:
        return _FMT_PROCESS
    if not shutil.which("go"):
        raise TranslationError("Go toolchain is required to verify fmt output")
    _FMT_PROCESS = subprocess.Popen(
        ["go", "run", FMT_HELPER],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    return _FMT_PROCESS


def _go_fmt_output_is_valid(source, translated, signature):
    request = {
        "source": source,
        "translated": translated,
        "arguments": _sample_arguments(signature),
    }
    with _FMT_LOCK:
        process = _format_helper()
        try:
            process.stdin.write(json.dumps(request, ensure_ascii=False) + "\n")
            process.stdin.flush()
            line = process.stdout.readline()
        except (BrokenPipeError, OSError) as exc:
            raise TranslationError("Go fmt validator process failed") from exc
        if not line:
            error = process.stderr.read().strip()
            raise TranslationError("Go fmt validator produced no result%s" % (": " + error if error else ""))
        try:
            result = json.loads(line)
        except json.JSONDecodeError as exc:
            raise TranslationError("Go fmt validator returned invalid JSON") from exc
    if not result.get("valid"):
        raise TranslationError("Go fmt sample rejected: %s" % result.get("error", "invalid output"))


def _close_format_helper():
    process = _FMT_PROCESS
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is not None:
            stream.close()


atexit.register(_close_format_helper)


def protected_tokens(text):
    return sorted(match.group(0).lower() for match in PROTECTED_RE.finditer(text))


def validate_translation(source, translated, lang):
    if not isinstance(translated, str) or not translated.strip():
        raise TranslationError(f"{lang}: empty translation")
    if source.count("\n") != translated.count("\n"):
        raise TranslationError(f"{lang}: semantic line breaks changed")
    for char in translated:
        code = ord(char)
        if unicodedata.category(char) == "Cc" and char not in "\n\t":
            raise TranslationError(f"{lang}: control character U+{code:04X} is forbidden")
        if 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069 or code in (0x200E, 0x200F):
            raise TranslationError(f"{lang}: bidi control U+{code:04X} is forbidden")
    if format_signature(source) != format_signature(translated):
        raise TranslationError(f"{lang}: Go fmt directives changed")
    _go_fmt_output_is_valid(source, translated, format_signature(source))
    if protected_tokens(source) != protected_tokens(translated):
        raise TranslationError(f"{lang}: protected command/protocol tokens changed")
    glossary = glossary_check(lang, source, translated)
    if glossary["errors"]:
        raise TranslationError(f"{lang}: {'; '.join(glossary['errors'])}")


def preserve_boundary_newlines(source, translated):
    """Restore source boundary newlines that translation providers often drop.

    Only leading/trailing line breaks are normalized. Interior line breaks are
    left untouched and remain protected by validate_translation.
    """
    source_leading = len(source) - len(source.lstrip("\n"))
    source_trailing = len(source) - len(source.rstrip("\n"))
    body = translated.strip("\n")
    return "\n" * source_leading + body + "\n" * source_trailing


def load_catalog(path):
    with open(path, encoding="utf-8") as stream:
        doc = json.load(stream, object_pairs_hook=_unique_object)
    if not isinstance(doc, dict):
        raise TranslationError("catalog root must be a JSON object")
    if doc.get("schemaVersion") != 1 or doc.get("sourceLanguage") != SOURCE_LANGUAGE:
        raise TranslationError("catalog schema/sourceLanguage must be 1/en")
    if not isinstance(doc.get("messages"), dict) or not doc["messages"]:
        raise TranslationError("catalog messages must be a non-empty object")
    with open(KEY_MANIFEST, encoding="utf-8") as stream:
        manifest = json.load(stream, object_pairs_hook=_unique_object)
    if (
        not isinstance(manifest, dict)
        or manifest.get("schemaVersion") != 1
        or manifest.get("sourceLanguage") != SOURCE_LANGUAGE
    ):
        raise TranslationError("Go message key manifest is invalid")
    expected = manifest.get("keys")
    if not isinstance(expected, list) or not expected:
        raise TranslationError("Go message key manifest is invalid")
    if any(not isinstance(key, str) for key in expected):
        raise TranslationError("Go message key manifest keys must be strings")
    if expected != sorted(set(expected)):
        raise TranslationError("Go message key manifest must be unique and sorted")
    actual = set(doc["messages"])
    expected_set = set(expected)
    if actual != expected_set:
        missing, unknown = sorted(expected_set - actual), sorted(actual - expected_set)
        raise TranslationError("catalog key set differs from manifest (missing=%s unknown=%s)" % (missing[:5], unknown[:5]))
    for key, entry in doc["messages"].items():
        if not re.fullmatch(r"[a-z][A-Za-z0-9_.-]*", key):
            raise TranslationError("invalid message key %r" % key)
        if not isinstance(entry, dict):
            raise TranslationError("%s: message must be a JSON object" % key)
        source, context = entry.get("source"), entry.get("context")
        if not isinstance(source, str) or not source.strip() or not isinstance(context, str) or not context.strip():
            raise TranslationError("%s: source and context are required" % key)
        source_hash = entry.get("sourceHash")
        if not isinstance(source_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", source_hash):
            raise TranslationError("%s: sourceHash must be a SHA-256 digest" % key)
        if entry.get("reviewStatus") not in ("unreviewed", "reviewed", "owner-accepted"):
            raise TranslationError(
                "%s: reviewStatus must be unreviewed, reviewed, or owner-accepted" % key
            )
        translations = entry.get("translations")
        if not isinstance(translations, dict):
            raise TranslationError("%s: translations must be a JSON object" % key)
        unknown_languages = sorted(set(translations) - set(LANGUAGES))
        if unknown_languages:
            raise TranslationError("%s: unknown locales %s" % (key, unknown_languages))
        if translations.get(SOURCE_LANGUAGE) != source:
            raise TranslationError("%s: English translation must equal source" % key)
    return doc


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise TranslationError("duplicate JSON key %r" % key)
        result[key] = value
    return result


def load_cache(lang, cache_dir=CACHE_DIR):
    path = os.path.join(cache_dir, f"cache_{lang}.json")
    try:
        with open(path, encoding="utf-8") as stream:
            data = json.load(stream)
        if not isinstance(data, dict):
            raise TranslationError(f"cache {path} must be a JSON object")
        return path, data
    except FileNotFoundError:
        return path, {}


def atomic_json(path, value):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".catalog-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)


def process(doc, *, check_only=False, force=False, refresh_unreviewed=False, cache_dir=CACHE_DIR):
    pending_caches = {}
    changed_by_generation = set()
    stale_by_key = {
        key: entry.get("sourceHash") != source_digest(entry.get("source", ""), entry.get("context", ""))
        for key, entry in doc["messages"].items()
    }
    for lang in LANGUAGES:
        if lang == SOURCE_LANGUAGE:
            continue
        overrides = load_overrides("go", lang)
        cache_path, cache = load_cache(lang, cache_dir)
        pending_caches[cache_path] = cache
        for key, entry in doc["messages"].items():
            source = entry.get("source", "")
            if not source or not entry.get("context"):
                raise TranslationError(f"{key}: source and context are required")
            expected_hash = source_digest(source, entry["context"])
            translations = entry.setdefault("translations", {})
            existing = translations.get(lang)
            stale = stale_by_key[key]
            refresh = force or (
                refresh_unreviewed
                and not check_only
                and entry.get("reviewStatus") == "unreviewed"
            )
            if existing and not stale and not refresh:
                try:
                    validate_translation(source, existing, lang)
                except TranslationError as exc:
                    raise TranslationError(f"{key}/{lang}: {exc}") from exc
                continue
            if check_only:
                raise TranslationError(f"{key}/{lang}: missing or stale translation")
            override = overrides.get(source)
            cache_key = f"{expected_hash}:{key}"
            if override is not None:
                translated = override
                cached_or_overridden = True
            elif cache_key in cache:
                translated = cache[cache_key]
                cached_or_overridden = True
            else:
                translated = None
                cached_or_overridden = False
            if cached_or_overridden:
                try:
                    validate_translation(source, translated, lang)
                except TranslationError as exc:
                    raise TranslationError(f"{key}/{lang}: {exc}") from exc
            else:
                translated = translate(
                    source,
                    lang,
                    terms=provider_terms(lang, source),
                    source_lang=SOURCE_LANGUAGE,
                )
                translated = preserve_boundary_newlines(source, translated)
                try:
                    validate_translation(source, translated, lang)
                except TranslationError as exc:
                    raise TranslationError(f"{key}/{lang}: {exc}") from exc
                cache[cache_key] = translated
            translations[lang] = translated
            changed_by_generation.add(key)
    # Update source hashes only after every locale has passed its gates.
    for key, entry in doc["messages"].items():
        # Generated text is a candidate regardless of whether it came from an
        # override, cache, provider, source change, or explicit refresh. None
        # of these mechanisms constitute owner approval.
        if key in changed_by_generation:
            entry["reviewStatus"] = "unreviewed"
        entry["sourceHash"] = source_digest(entry["source"], entry["context"])
    return pending_caches


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", default=CATALOG, help="catalog JSON path")
    parser.add_argument("--check", action="store_true", help="validate without writing")
    parser.add_argument("--force", action="store_true", help="retranslate all non-English values")
    parser.add_argument(
        "--refresh-unreviewed",
        action="store_true",
        help="generate review candidates for entries marked unreviewed",
    )
    args = parser.parse_args(argv)
    if args.check and args.refresh_unreviewed:
        parser.error("--refresh-unreviewed cannot be combined with --check")
    try:
        doc = load_catalog(args.catalog)
        caches = process(
            doc,
            check_only=args.check,
            force=args.force,
            refresh_unreviewed=args.refresh_unreviewed,
        )
        if not args.check:
            atomic_json(args.catalog, doc)
            for path, cache in caches.items():
                if cache:
                    atomic_json(path, cache)
        print(f"Go catalog {'validated' if args.check else 'generated'}: {len(doc['messages'])} messages")
        return 0
    except (OSError, json.JSONDecodeError, TranslationError) as exc:
        print(f"Go catalog error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
