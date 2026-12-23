package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStatsEnableRemovesLegacyStatusConfig(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	legacy := filepath.Join(root, "etc/idleleo/conf/xray/status_config.json")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte(`{"stats":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "stats", "enable", "--sandbox", root, "--validator", "/bin/true", "--service", "/bin/true", "--json")
	if code != 0 {
		t.Fatalf("stats enable rc=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy status_config.json survived stats enable: %v", err)
	}
}
