package componentupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestComponentChannelPerComponentManifestURLs(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o600); err != nil {
		t.Fatal(err)
	}
	xrayURL := "https://updates.example.invalid/xray/manifest.json"
	nginxURL := "https://updates.example.invalid/nginx/manifest.json"
	if _, err := ConfigureChannelComponent(root, KindXray, xrayURL); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigureChannelComponent(root, KindNginx, nginxURL); err != nil {
		t.Fatal(err)
	}
	ch, err := LoadChannel(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := ch.ManifestURLFor(KindXray); got != xrayURL {
		t.Fatalf("xray URL=%q, want %q", got, xrayURL)
	}
	if got := ch.ManifestURLFor(KindNginx); got != nginxURL {
		t.Fatalf("nginx URL=%q, want %q", got, nginxURL)
	}
	if _, err := ConfigureChannelComponent(root, "bogus", xrayURL); err == nil {
		t.Fatal("unknown component accepted")
	}
}
