package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestSyncLegacyShellVersionPreservesFieldsAndMode(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, LegacyInstallConfigRel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	original := "{\n  \"port\": 443,\n  \"tls\": \"Reality\",\n  \"shell_version\": \"3.3.7\",\n  \"serverNames\": \"www.example.com\",\n  \"future_field\": {\"keep\": true}\n}\n"
	if err := os.WriteFile(p, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	paths := host.Paths{Root: root}
	changed, err := SyncLegacyShellVersion(paths, "0.3.0-test")
	if err != nil || !changed {
		t.Fatalf("first sync changed=%v err=%v", changed, err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", info.Mode().Perm())
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("synced file is not JSON: %v", err)
	}
	if cfg["shell_version"] != "0.3.0-test" {
		t.Fatalf("shell_version = %v", cfg["shell_version"])
	}
	if cfg["port"].(float64) != 443 || cfg["tls"] != "Reality" || cfg["serverNames"] != "www.example.com" {
		t.Fatalf("other fields changed: %#v", cfg)
	}
	if future, ok := cfg["future_field"].(map[string]any); !ok || future["keep"] != true {
		t.Fatalf("unknown field lost: %#v", cfg["future_field"])
	}
	changed, err = SyncLegacyShellVersion(paths, "0.3.0-test")
	if err != nil || changed {
		t.Fatalf("second identical sync changed=%v err=%v", changed, err)
	}
	// Bash startup syncs its own version again; Go must still be able to parse it.
	if changed, err := SyncLegacyShellVersion(paths, "3.3.7"); err != nil || !changed {
		t.Fatalf("sync back to Bash changed=%v err=%v", changed, err)
	}
}

func TestSyncLegacyShellVersionAbsentAndSymlink(t *testing.T) {
	root := t.TempDir()
	paths := host.Paths{Root: root}
	if changed, err := SyncLegacyShellVersion(paths, "dev"); err != nil || changed {
		t.Fatalf("absent file: changed=%v err=%v", changed, err)
	}
	p := filepath.Join(root, LegacyInstallConfigRel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target.json")
	if err := os.WriteFile(target, []byte(`{"shell_version":"3.3.7"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncLegacyShellVersion(paths, "dev"); err == nil {
		t.Fatal("symlink install_config must be refused")
	}
	raw, _ := os.ReadFile(target)
	if string(raw) != `{"shell_version":"3.3.7"}` {
		t.Fatalf("symlink target was modified: %s", raw)
	}
}
