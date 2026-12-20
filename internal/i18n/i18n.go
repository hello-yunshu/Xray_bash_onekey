// Package i18n provides the built-in, offline CLI messages and menu catalog.
package i18n

import (
	"fmt"
	"unicode"
	"unicode/utf8"
)

var supported = map[string]bool{"zh": true, "en": true, "fr": true, "fa": true, "ru": true, "ko": true}

// Supported reports whether lang is one of the six accepted language codes.
func Supported(lang string) bool { return supported[lang] }

// Complete reports whether lang has a complete embedded Go catalog.
func Complete(lang string) bool {
	if !Supported(lang) {
		return false
	}
	ensureCatalog()
	for _, key := range MessageKeys() {
		if _, ok := builtIn[lang][key]; !ok {
			return false
		}
	}
	return true
}

// FallbackNotice is retained for compatibility. All advertised catalogs are
// complete (enforced by the catalog tests); unknown languages do not produce a
// fallback notice. When the catalog has not been loaded yet, a supported
// language needs no notice, which keeps machine-readable commands from paying
// the catalog parse cost.
func FallbackNotice(lang string) string {
	if !Supported(lang) {
		return ""
	}
	if !loaded.Load() {
		return ""
	}
	if Complete(lang) {
		return ""
	}
	return T("en", "lang_incomplete", lang)
}

// T returns a localized message, falling back to English and then the key.
func T(lang, key string, args ...any) string {
	ensureCatalog()
	msg, ok := catalog(lang)[key]
	if !ok {
		msg, ok = builtIn["en"][key]
		if !ok {
			msg = key
		}
	}
	if len(args) == 0 {
		return msg
	}
	return fmt.Sprintf(msg, args...)
}

// ValidateCatalog checks the embedded document's required metadata, locales,
// message coverage, Unicode content, and Go fmt argument contracts.
func ValidateCatalog() error {
	ensureCatalog()
	if canonical.SchemaVersion != 1 || canonical.SourceLanguage != "en" {
		return fmt.Errorf("unsupported catalog schema/source: %d/%q", canonical.SchemaVersion, canonical.SourceLanguage)
	}
	if len(canonical.Messages) == 0 {
		return fmt.Errorf("catalog has no messages")
	}
	for key, message := range canonical.Messages {
		if key == "" || message.Source == "" || message.Context == "" {
			return fmt.Errorf("message %q has missing source or context", key)
		}
		if len(message.Translations) != len(languages) {
			return fmt.Errorf("message %q has %d locale values", key, len(message.Translations))
		}
		if message.Translations["en"] != message.Source {
			return fmt.Errorf("message %q English value differs from source", key)
		}
		for _, lang := range languages {
			value, ok := message.Translations[lang]
			if !ok || value == "" {
				return fmt.Errorf("message %q has no %s translation", key, lang)
			}
			if !validCatalogText(value) {
				return fmt.Errorf("message %q/%s contains invalid UTF-8 or terminal controls", key, lang)
			}
			if err := ValidateFormat(message.Source, value); err != nil {
				return fmt.Errorf("message %q/%s: %w", key, lang, err)
			}
		}
	}
	return nil
}

func validCatalogText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return false
		}
		if r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f {
			return false
		}
	}
	return true
}
