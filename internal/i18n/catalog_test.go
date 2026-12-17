package i18n

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
)

func TestCatalogHasEveryCanonicalMessageInAllLanguages(t *testing.T) {
	for _, language := range languages {
		if !Supported(language) || !Complete(language) {
			t.Fatalf("language %q is not advertised as complete", language)
		}
		for _, key := range MessageKeys() {
			message, ok := builtIn[language][key]
			if !ok || strings.TrimSpace(message) == "" {
				t.Errorf("%s is missing %s", language, key)
			}
		}
	}
}

func TestChineseCatalogHasNoAccidentalKoreanOrJapaneseText(t *testing.T) {
	for _, key := range MessageKeys() {
		value := builtIn["zh"][key]
		for _, r := range value {
			if unicode.Is(unicode.Hangul, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) {
				t.Errorf("zh/%s contains unexpected Korean/Japanese rune %q: %q", key, r, value)
				break
			}
		}
	}
}

func TestDoctorRuntimeParseRussianSaysParsedNotMerelyReadable(t *testing.T) {
	got := T("ru", "cli.doctor.check.runtimeParsesNoValidator")
	if !strings.Contains(got, "успешно разобрана") {
		t.Fatalf("Russian doctor runtime message weakens successful parsing: %q", got)
	}
}

func TestDoctorRuntimeParseKoreanKeepsWordBoundary(t *testing.T) {
	got := T("ko", "cli.doctor.check.runtimeParsesNoValidator")
	if !strings.Contains(got, "구성을 분석할") {
		t.Fatalf("Korean doctor runtime message lost a word boundary: %q", got)
	}
}

func TestCatalogFormatStringsFormatWithoutDiagnostics(t *testing.T) {
	arguments := map[string][]any{
		"help":            {"0.2.0-test"},
		"version":         {"0.2.0-test"},
		"corrupt":         {"DETAIL"},
		"schema_high":     {"DETAIL"},
		"unsupported":     {"DETAIL"},
		"permission":      {"DETAIL"},
		"drift":           {"DETAIL"},
		"validation":      {8, "DETAIL"},
		"service_failed":  {9, "DETAIL"},
		"recovery":        {"DETAIL"},
		"io_error":        {"DETAIL"},
		"lang_incomplete": {"fr"},
	}
	for _, language := range languages {
		for key, args := range arguments {
			got := fmt.Sprintf(T(language, key), args...)
			if strings.Contains(got, "%!") {
				t.Errorf("%s/%s: invalid fmt output %q", language, key, got)
			}
		}
	}
}
