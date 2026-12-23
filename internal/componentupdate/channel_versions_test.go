package componentupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestChannelVersionsURLFallsBackToShared(t *testing.T) {
	ch := Channel{
		SchemaVersion: 1,
		VersionsURL:   "https://cdn.example.invalid/xray_shell_versions.json",
		ComponentsVersions: map[string]string{
			KindXray: "https://cdn.example.invalid/xray-versions.json",
		},
	}
	if got := ch.VersionsURLFor(KindNginx); got != ch.VersionsURL {
		t.Errorf("nginx versions URL = %q, want shared %q", got, ch.VersionsURL)
	}
	if got := ch.VersionsURLFor(KindXray); got != ch.ComponentsVersions[KindXray] {
		t.Errorf("xray versions URL = %q, want per-component %q", got, ch.ComponentsVersions[KindXray])
	}
	if (Channel{}).VersionsURLFor(KindNginx) != "" {
		t.Error("empty channel must yield an empty versions URL so callers keep production defaults")
	}
}

func TestChannelLoadAcceptsVersionsURLAndRejectsUnsafe(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, host.SandboxMarker), host.SandboxMarkerValue+"\n", 0o644)
	path := filepath.Join(root, ChannelRel)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	good := `{"schemaVersion":1,"manifestUrl":"https://example.invalid/manifest.json",` +
		`"versionsUrl":"https://example.invalid/xray_shell_versions.json"}`
	if err := os.WriteFile(path, []byte(good), 0o640); err != nil {
		t.Fatal(err)
	}
	ch, err := LoadChannel(root)
	if err != nil {
		t.Fatalf("valid versions URL rejected: %v", err)
	}
	if ch.VersionsURL != "https://example.invalid/xray_shell_versions.json" {
		t.Fatalf("versions URL = %q", ch.VersionsURL)
	}

	bad := `{"schemaVersion":1,"manifestUrl":"https://example.invalid/manifest.json",` +
		`"versionsUrl":"file:///tmp/versions.json"}`
	if err := os.WriteFile(path, []byte(bad), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadChannel(root); err == nil {
		t.Fatal("unsafe versions URL accepted")
	}
}
