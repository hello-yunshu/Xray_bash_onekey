package deploy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/buildinfo"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestInstallSyncsLegacyShellVersionWithoutDroppingFields(t *testing.T) {
	oldVersion := buildinfo.Version
	buildinfo.Version = "0.3.0-c315-test"
	t.Cleanup(func() { buildinfo.Version = oldVersion })

	root := sandbox(t)
	oldEngine := engineVersion
	engineVersion = func(context.Context, string) string { return "26.10.31" }
	t.Cleanup(func() { engineVersion = oldEngine })
	legacy := filepath.Join(root, store.LegacyInstallConfigRel)
	if err := os.MkdirAll(filepath.Dir(legacy), 0o750); err != nil {
		t.Fatal(err)
	}
	original := `{
  "port": 8443,
  "tls": "Reality",
  "shell_version": "3.3.7",
  "xray_version": "26.10.31",
  "host": "203.0.113.5",
  "serverNames": "www.example.org",
  "user_note": "keep-me"
}
`
	if err := os.WriteFile(legacy, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: xraycfg.ModeReality,
		Domain: "www.example.org", Target: "www.example.org:443",
		ServerNames: []string{"www.example.org"}, Port: 8443, NoService: true,
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	meta, _, err := store.LoadMetadata(host.Paths{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if meta.Install == nil || meta.Install.ShellVersion != buildinfo.Version {
		t.Fatalf("metadata shellVersion = %#v, want %q", meta.Install, buildinfo.Version)
	}
	if meta.Install.EngineVersion == "" || meta.Install.Port != 8443 || meta.Install.Target != "www.example.org:443" {
		t.Fatalf("existing snapshot fields were damaged: %#v", meta.Install)
	}
	raw, err := os.ReadFile(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("legacy config invalid: %v", err)
	}
	if cfg["shell_version"] != buildinfo.Version {
		t.Fatalf("shell_version = %v, want %q", cfg["shell_version"], buildinfo.Version)
	}
	if cfg["xray_version"] != "26.10.31" || cfg["user_note"] != "keep-me" || cfg["host"] != "203.0.113.5" {
		t.Fatalf("legacy fields lost: %#v", cfg)
	}
	info, err := os.Stat(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", info.Mode().Perm())
	}
}

func TestInstallRollsBackWhenLegacyShellSyncFails(t *testing.T) {
	oldVersion := buildinfo.Version
	buildinfo.Version = "0.3.0-c315-test"
	t.Cleanup(func() { buildinfo.Version = oldVersion })

	root := sandbox(t)
	legacy := filepath.Join(root, store.LegacyInstallConfigRel)
	if err := os.MkdirAll(filepath.Dir(legacy), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("{broken"), 0o640); err != nil {
		t.Fatal(err)
	}
	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: xraycfg.ModeReality,
		Domain: "www.example.org", Target: "www.example.org:443",
		ServerNames: []string{"www.example.org"}, Port: 8443, NoService: true,
	})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected a rolled-back validation error, got %v", err)
	}
	raw, readErr := os.ReadFile(legacy)
	if readErr != nil || string(raw) != "{broken" {
		t.Fatalf("legacy config was not restored: %q err=%v", raw, readErr)
	}
	for _, rel := range []string{"etc/idleleo/conf/xray/config.json", "usr/local/bin/xray", "etc/systemd/system/xray.service"} {
		if _, statErr := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(statErr) {
			t.Fatalf("rollback left %s: %v", rel, statErr)
		}
	}
}
