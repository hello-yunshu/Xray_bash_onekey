package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestXrayTLSRequiresExplicitVersion locks the fixed CLI contract of
// `idleleo xray tls`: the TLS version must be passed explicitly, and an
// unsupported value is rejected locally with usage and exit code 2 before any
// managed Nginx file is touched.
func TestXrayTLSRequiresExplicitVersion(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"missing version", []string{"xray", "tls"}},
		{"unsupported version", []string{"xray", "tls", "--version", "tls1.2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			var out, errOut bytes.Buffer
			argv := append([]string{"--root", root, "--lang", "en"}, tc.args...)
			rc := Run(context.Background(), argv, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
			if rc != 2 {
				t.Fatalf("rc=%d want 2; stdout=%q stderr=%q", rc, out.String(), errOut.String())
			}
			combined := out.String() + errOut.String()
			if !strings.Contains(combined, "--version") {
				t.Fatalf("usage must mention --version: %q", combined)
			}
		})
	}
}
