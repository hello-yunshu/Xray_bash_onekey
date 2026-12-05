package cli

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestComponentUpdateMissingManifestUsesSelectedLanguage(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := componentUpdateCommand(context.Background(), Options{Out: &out, Err: &errOut}, config{lang: lang}, "xray", nil)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if got, want := errOut.String(), i18n.T(lang, "cli.component.update.manifestRequired"); got != want+"\n" {
				t.Fatalf("localized usage message = %q, want %q", got, want+"\n")
			}
		})
	}
}

func TestXrayEditPortValidationUsesSelectedLanguage(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			_, err := editRequestFromFlags([]string{"--port", "0"}, lang)
			if err == nil {
				t.Fatal("invalid port unexpectedly accepted")
			}
			if got, want := err.Error(), fmt.Sprintf(i18n.T(lang, "cli.xray.edit.portRange"), "--port"); got != want {
				t.Fatalf("localized validation = %q, want %q", got, want)
			}
		})
	}
}
