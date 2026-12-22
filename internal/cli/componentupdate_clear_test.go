package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
)

func TestManualComponentUpdateClearsPersistedFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o600); err != nil {
		t.Fatal(err)
	}
	oldScript := "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Xray 1.8.20'; exit 0; fi\nif [ \"$1\" = run ]; then exit 0; fi\nexit 0\n"
	candidate := []byte("#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Xray 1.8.24'; exit 0; fi\nif [ \"$1\" = run ]; then exit 0; fi\nexit 0\n")
	if err := os.MkdirAll(filepath.Join(root, "usr/local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr/local/bin/xray"), []byte(oldScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/idleleo/conf/xray"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/idleleo/conf/xray/config.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	asset := filepath.Join(dir, "xray")
	if err := os.WriteFile(asset, candidate, 0o644); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDLELEO_RELEASE_PUBKEY_FILE", pubPath)
	sum := sha256.Sum256(candidate)
	m := map[string]any{
		"schemaVersion": 1,
		"component":     "xray",
		"version":       "1.8.24",
		"sha256":        hex.EncodeToString(sum[:]),
		"sizeBytes":     len(candidate),
		"url":           asset,
	}
	unsigned, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := release.CanonicalManifest(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	m["signature"] = "ed25519:" + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, "xray-1.8.24.json")
	if err := os.WriteFile(manifest, b, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := schedule.RecordComponentFailureWithIdentity(root, "xray", "1.8.24", manifest, hex.EncodeToString(sum[:]),
		"previous auto-update failure", "2026-12-22T01:00:00Z", "idleleo update xray --manifest "+manifest); err != nil {
		t.Fatal(err)
	}
	if _, skip := schedule.ShouldSkipComponentFailure(root, "xray", "1.8.24", manifest, hex.EncodeToString(sum[:])); !skip {
		t.Fatal("test setup did not persist a suppressible failure")
	}

	code, out, errOut := run(t, "--root", root, "update", "xray", "--manifest", manifest, "--no-restart")
	if code != 0 {
		t.Fatalf("manual update failed rc=%d out=%s err=%s", code, out, errOut)
	}
	if _, skip := schedule.ShouldSkipComponentFailure(root, "xray", "1.8.24", manifest, hex.EncodeToString(sum[:])); skip {
		t.Fatalf("manual update success did not clear persisted failure: %s %s", out, errOut)
	}
	records, err := schedule.ComponentFailures(root)
	if err != nil || len(records) != 0 {
		t.Fatalf("failure records after manual update = %+v, err=%v", records, err)
	}
}
