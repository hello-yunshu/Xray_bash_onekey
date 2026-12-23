package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestXrayTLSWithoutVersionShowsCurrentView(t *testing.T) {
	root := fixture(t)
	if err := os.MkdirAll(filepath.Join(root, "etc/nginx/conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "xray", "tls", "--json")
	if code != 0 {
		t.Fatalf("xray tls rc=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, `"mode"`) || !strings.Contains(out, `"version"`) {
		t.Fatalf("xray tls without --version must return a read-only status view, got %q", out)
	}
}
