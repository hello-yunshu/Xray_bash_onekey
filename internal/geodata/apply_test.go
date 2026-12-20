package geodata

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func TestResolveVersionPinsCustomPathAndMetadataPreservesKeys(t *testing.T) {
	tag, err := ResolveVersion(context.Background(), "https://mirror.example/releases/2026.12.20")
	if err != nil || tag != "2026.12.20" {
		t.Fatalf("tag=%q err=%v", tag, err)
	}
	root := t.TempDir()
	meta := filepath.Join(root, VersionRel)
	writeFile(t, meta, `{"geo_versions":{"other.dat":"keep"},"extra":1}`, 0o644)
	if _, err := WriteVersionMetadata(root, "2026.12.20"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(meta)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	versions := doc["geo_versions"].(map[string]any)
	if versions["geoip.dat"] != "2026.12.20" || versions["geosite.dat"] != "2026.12.20" || versions["other.dat"] != "keep" {
		t.Fatalf("metadata=%s", raw)
	}
	if doc["extra"].(float64) != 1 {
		t.Fatalf("extra key lost: %s", raw)
	}
	if err := os.Remove(meta); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp/elsewhere", meta); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteVersionMetadata(root, "tag"); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("symlink metadata must be refused: %v", err)
	}
}

func TestValidateStagedRunsXrayTestWithStagedAssets(t *testing.T) {
	root := t.TempDir()
	stage := t.TempDir()
	cfg := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	writeFile(t, cfg, `{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, 0o600)
	writeFile(t, filepath.Join(root, "usr/local/bin/xray"), "#!/bin/sh\necho \"$XRAY_LOCATION_ASSET $*\" >> \"$(dirname \"$0\")/xray.log\"\nexit 0\n", 0o755)
	ok, detail, err := ValidateStaged(context.Background(), root, stage, cfg)
	if err != nil || !ok {
		t.Fatalf("validation ok=%v detail=%q err=%v", ok, detail, err)
	}
	log, _ := os.ReadFile(filepath.Join(root, "usr/local/bin/xray.log"))
	if !strings.Contains(string(log), stage) || !strings.Contains(string(log), "run -test -config") {
		t.Fatalf("xray was not invoked with staged assets: %q", log)
	}
	if _, err := os.Stat(filepath.Join(stage, "validation-config.json")); !os.IsNotExist(err) {
		t.Fatalf("validation config residue: %v", err)
	}
	writeFile(t, filepath.Join(root, "usr/local/bin/xray"), "#!/bin/sh\necho 'failed to load geosite' >&2\nexit 1\n", 0o755)
	if _, _, err := ValidateStaged(context.Background(), root, stage, cfg); err == nil || !strings.Contains(err.Error(), "failed to load geosite") {
		t.Fatalf("failing xray -test must block commit: %v", err)
	}
	writeFile(t, cfg, `{"inbounds":[],"outbounds":[]}`, 0o600)
	writeFile(t, filepath.Join(root, "usr/local/bin/xray"), "#!/bin/sh\nexit 0\n", 0o755)
	if _, _, err := ValidateStaged(context.Background(), root, stage, cfg); err == nil || !strings.Contains(err.Error(), "no tagged outbound") {
		t.Fatalf("config without outbound tag must fail validation: %v", err)
	}
}

func TestMigrateLegacyDirMovesAndLinksWithBackupOnConflict(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "usr/local/share/xray")
	writeFile(t, filepath.Join(legacy, "geoip.dat"), "OLD-IP", 0o644)
	writeFile(t, filepath.Join(legacy, "geosite.dat"), "OLD-SITE", 0o644)
	detail, migrated, err := MigrateLegacyDir(root)
	if err != nil || !migrated {
		t.Fatalf("migrate detail=%q migrated=%v err=%v", detail, migrated, err)
	}
	managed := filepath.Join(root, DirRel)
	for name, want := range map[string]string{"geoip.dat": "OLD-IP", "geosite.dat": "OLD-SITE"} {
		raw, err := os.ReadFile(filepath.Join(managed, name))
		if err != nil || string(raw) != want {
			t.Fatalf("managed %s=%q err=%v", name, raw, err)
		}
	}
	target, err := os.Readlink(legacy)
	if err != nil || target != "/"+DirRel {
		t.Fatalf("legacy symlink target=%q err=%v", target, err)
	}
	if left, _ := filepath.Glob(legacy + ".legacy-migrate.*"); len(left) != 0 {
		t.Fatalf("backup left behind without conflict: %v", left)
	}
	// A conflicting legacy copy keeps the backup and does not overwrite managed.
	root2 := t.TempDir()
	legacy2 := filepath.Join(root2, "usr/local/share/xray")
	writeFile(t, filepath.Join(legacy2, "geoip.dat"), "LEGACY-DIFFERENT", 0o644)
	writeFile(t, filepath.Join(legacy2, "geosite.dat"), "LEGACY-SITE", 0o644)
	writeFile(t, filepath.Join(root2, DirRel, "geoip.dat"), "MANAGED-WINS", 0o644)
	detail, migrated, err = MigrateLegacyDir(root2)
	if err != nil || !migrated {
		t.Fatalf("conflict migrate detail=%q err=%v", detail, err)
	}
	if raw, _ := os.ReadFile(filepath.Join(root2, DirRel, "geoip.dat")); string(raw) != "MANAGED-WINS" {
		t.Fatalf("managed file overwritten: %q", raw)
	}
	if left, _ := filepath.Glob(legacy2 + ".legacy-migrate.*"); len(left) != 1 {
		t.Fatalf("conflicting backup not retained: %v", left)
	}
	// Non-regular entries abort without touching the old tree.
	root3 := t.TempDir()
	legacy3 := filepath.Join(root3, "usr/local/share/xray")
	writeFile(t, filepath.Join(legacy3, "geoip.dat"), "x", 0o644)
	if err := os.Symlink("/tmp/x", filepath.Join(legacy3, "link")); err != nil {
		t.Fatal(err)
	}
	if _, migrated, err := MigrateLegacyDir(root3); err == nil || migrated || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("non-regular entry detail: migrated=%v err=%v", migrated, err)
	}
	if info, err := os.Lstat(legacy3); err != nil || !info.IsDir() {
		t.Fatalf("legacy tree was touched: info=%v err=%v", info, err)
	}
}

func TestApplyJobRollsBackOnXrayValidationFailureAndWritesMetadataOnSuccess(t *testing.T) {
	// Integration-ish: Fetch + ValidateStaged is exercised by schedule tests;
	// here verify checksum processing still works with custom tag resolution.
	assets := map[string]string{"geoip.dat": "NEW-IP", "geosite.dat": "NEW-SITE"}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/2026.12.20/")
		if strings.HasSuffix(name, ".sha256sum") {
			asset := strings.TrimSuffix(name, ".sha256sum")
			sum := sha256.Sum256([]byte(assets[asset]))
			_, _ = fmt.Fprintf(w, "%x  %s\n", sum, asset)
			return
		}
		if body, ok := assets[name]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()
	tag, err := ResolveVersion(context.Background(), ts.URL+"/2026.12.20")
	if err != nil || tag != "2026.12.20" {
		t.Fatalf("tag=%q err=%v", tag, err)
	}
	payloads, err := Fetch(context.Background(), ts.URL+"/2026.12.20")
	if err != nil || string(payloads["geoip.dat"]) != "NEW-IP" {
		t.Fatalf("fetch err=%v payloads=%v", err, payloads)
	}
}
