package componentupdate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestComponentChannelConfigureAndLoad(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, host.SandboxMarker), host.SandboxMarkerValue+"\n", 0o644)
	if _, err := LoadChannel(root); !errors.Is(err, ErrChannelNotConfigured) {
		t.Fatalf("missing channel: %v", err)
	}
	want := "https://updates.example.invalid/components/manifest.json"
	ch, err := ConfigureChannel(root, want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := LoadChannel(root)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ch, got) || got.ManifestURL != want || got.SchemaVersion != 1 {
		t.Fatalf("unexpected channel: configured=%+v loaded=%+v", ch, got)
	}
	path := filepath.Join(root, ChannelRel)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("channel mode = %o, want 640", info.Mode().Perm())
	}
	if _, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".component-channel-*")); err != nil {
		t.Fatal(err)
	} else if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".component-channel-*")); len(matches) != 0 {
		t.Fatalf("temporary channel files remain: %v", matches)
	}
}

func TestComponentChannelRejectsUnsafeURLsAndSchema(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, host.SandboxMarker), host.SandboxMarkerValue+"\n", 0o644)
	for _, raw := range []string{"", "file:///tmp/manifest.json", "http://example.com/manifest.json"} {
		if _, err := ConfigureChannel(root, raw); err == nil {
			t.Errorf("unsafe URL accepted: %q", raw)
		}
	}
	path := filepath.Join(root, ChannelRel)
	writeFile(t, path, "{\"schemaVersion\":2,\"manifestUrl\":\"https://example.com/manifest.json\"}\n", 0o640)
	if _, err := LoadChannel(root); err == nil {
		t.Fatal("unsupported channel schema accepted")
	}
}
