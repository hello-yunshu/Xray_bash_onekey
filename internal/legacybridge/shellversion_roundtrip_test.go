package legacybridge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestShellVersionBashGoBashRoundTrip(t *testing.T) {
	root := sandbox(t, "reality-direct")
	legacy := filepath.Join(root, "etc/idleleo/conf/install_config.json")
	raw, err := os.ReadFile(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var before map[string]any
	if err := json.Unmarshal(raw, &before); err != nil {
		t.Fatal(err)
	}
	bashVersion, _ := before["shell_version"].(string)
	if bashVersion == "" {
		t.Fatalf("fixture has no shell_version: %s", raw)
	}
	if _, err := ImportMetadata(ImportOptions{Root: root}); err != nil {
		t.Fatal(err)
	}
	meta, _, err := store.LoadMetadata(host.Paths{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if meta.Install == nil || meta.Install.ShellVersion != bashVersion {
		t.Fatalf("imported shellVersion = %#v, want %q", meta.Install, bashVersion)
	}
	// Go manager owns the host now and records its own version.
	goVersion := "0.3.0-roundtrip"
	meta.Install.ShellVersion = goVersion
	if changed, err := store.SyncLegacyShellVersion(host.Paths{Root: root}, goVersion); err != nil || !changed {
		t.Fatalf("Go sync changed=%v err=%v", changed, err)
	}
	afterGo, _ := os.ReadFile(legacy)
	var goCfg map[string]any
	if err := json.Unmarshal(afterGo, &goCfg); err != nil {
		t.Fatal(err)
	}
	if goCfg["shell_version"] != goVersion {
		t.Fatalf("Go shell_version = %v", goCfg["shell_version"])
	}
	for k, v := range before {
		if k == "shell_version" {
			continue
		}
		if got, ok := goCfg[k]; !ok || !jsonEqual(got, v) {
			t.Fatalf("field %q changed or lost after Go sync: before=%v after=%v", k, v, got)
		}
	}
	// Returning to Bash: Bash syncs its script version at startup, then the
	// legacy config must remain importable with every pre-existing field.
	if changed, err := store.SyncLegacyShellVersion(host.Paths{Root: root}, bashVersion); err != nil || !changed {
		t.Fatalf("Bash sync changed=%v err=%v", changed, err)
	}
	if err := os.Remove(filepath.Join(root, "etc/idleleo/v1/metadata.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportMetadata(ImportOptions{Root: root}); err != nil {
		t.Fatalf("re-import after returning to Bash: %v", err)
	}
	meta2, _, err := store.LoadMetadata(host.Paths{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if meta2.Install == nil || meta2.Install.ShellVersion != bashVersion {
		t.Fatalf("round-trip shellVersion = %#v, want %q", meta2.Install, bashVersion)
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
