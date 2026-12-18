package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
)

func TestLocalizedUsageMessageExactFamilies(t *testing.T) {
	for _, tc := range []struct {
		message string
		key     string
	}{
		{"port must be between 1 and 65535", "cli.usage.portRange"},
		{"inbound index out of range", "cli.usage.inboundIndexRange"},
		{"inbound is not an object", "cli.usage.inboundNotObject"},
		{"runtime config must be an object", "cli.usage.runtimeConfigObject"},
	} {
		if got := usageMessageKeys[tc.message]; got != tc.key {
			t.Fatalf("mapping for %q = %q, want %q", tc.message, got, tc.key)
		}
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			want := i18n.T(lang, tc.key)
			if got := localizedUsageMessage(lang, tc.message); got != want {
				t.Errorf("%s %q = %q, want translated %q", lang, tc.message, got, want)
			}
		}
	}
}

func TestBridgeFailUsesLocalizedBoundaryAndPreservesCodeAndCause(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var errOut bytes.Buffer
		code := bridgeFail(Options{Err: &errOut}, config{lang: lang}, &legacybridge.Error{Code: 6, Msg: "prepare first"})
		if code != 6 {
			t.Fatalf("%s bridge exit code=%d, want 6", lang, code)
		}
		if !strings.Contains(errOut.String(), "prepare first") {
			t.Errorf("%s bridge diagnostic was not preserved: %q", lang, errOut.String())
		}
		if lang != "en" && !strings.Contains(errOut.String(), i18n.T(lang, "cli.usage.rawWithLocalizedSummary", "prepare first")) {
			t.Errorf("%s bridge error lacked localized summary: %q", lang, errOut.String())
		}
	}
}

func TestUnmappedUsageMessageKeepsDiagnosticBehindSummary(t *testing.T) {
	const raw = "real-root changes require manager metadata"
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		got := localizedUsageMessage(lang, raw)
		if got == raw && lang != "en" {
			t.Errorf("%s unmapped message lost localized summary: %q", lang, got)
		}
		if !strings.Contains(got, raw) {
			t.Errorf("%s unmapped message did not preserve raw diagnostic: %q", lang, got)
		}
	}
}
