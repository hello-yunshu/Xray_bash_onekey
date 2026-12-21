package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func signLegacyManifestForTest(t *testing.T, m release.Manifest) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(t.TempDir(), "release.pub.pem")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDLELEO_RELEASE_PUBKEY_FILE", pubPath)
	m.Signature = ""
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := release.CanonicalManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, canonical)
	m.Signature = "ed25519:" + base64.StdEncoding.EncodeToString(sig)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newLegacyUpdateSandbox(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".idleleo-phase01-sandbox"), []byte("I_ACCEPT_DISPOSABLE_SANDBOX\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestLegacyUpdateScriptNoChannelAndNonTTYExitCodes(t *testing.T) {
	root := newLegacyUpdateSandbox(t)
	code, out, errOut := run(t, "--root", root, "--lang", "en", "--json", "-u", "--yes")
	if code != 3 {
		t.Fatalf("-u no channel rc=%d out=%q err=%q", code, out, errOut)
	}
	if want := "no Go release channel configured"; !contains(errOut, want) {
		t.Fatalf("missing %q in stderr: %q", want, errOut)
	}
	// Without a TTY and without a command the interactive menu must refuse
	// immediately with exit code 2 instead of blocking for input.
	code, out, errOut = run(t, "--root", root, "--lang", "en")
	if code != 2 || !contains(errOut, "no TTY") {
		t.Fatalf("non-TTY menu rc=%d out=%q err=%q", code, out, errOut)
	}
}

func TestLegacyUpdateScriptAllowMajorCLIExitCodes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("release manifests only carry Linux assets; full path is covered on Linux CI/containers")
	}
	root := newLegacyUpdateSandbox(t)
	asset := []byte("\x7fELF")
	manifest := release.Manifest{
		SchemaVersion: release.SchemaVersion, Channel: release.ChannelName, Version: "1.0.0",
		Assets: map[string]release.Asset{
			"linux-" + runtime.GOARCH: {Name: "asset", SHA256: store.HashBytes(asset), Size: int64(len(asset))},
		},
	}
	body := signLegacyManifestForTest(t, manifest)
	mux := http.NewServeMux()
	mux.HandleFunc("/go/manifest.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	mux.HandleFunc("/go/asset", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(asset) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Seed state as an installed 2.0.0 manager so the manifest is a
	// cross-major downgrade. No asset download is reached before the guard.
	statePath := filepath.Join(root, "var/lib/idleleo/release/state.json")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte(`{"schemaVersion":1,"version":"2.0.0","sha256":"old","appliedAt":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "--lang", "en", "--json", "update", "configure",
		"--manifest-url", srv.URL+"/go/manifest.json", "--container")
	if code != 0 {
		t.Fatalf("configure rc=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run(t, "--root", root, "--lang", "en", "--json", "-u", "--yes")
	if code != 4 {
		t.Fatalf("downgrade without --allow-major rc=%d out=%q err=%q", code, out, errOut)
	}
	if !contains(out, `"action":"refused-downgrade"`) && !contains(out, `"action": "refused-downgrade"`) {
		t.Fatalf("JSON did not report refused-downgrade: %q", out)
	}
	// With --allow-major the version guard is crossed; this synthetic asset is
	// not a real ELF so apply fails later with exit 1, proving the CLI passed
	// the downgrade branch without weakening any check.
	code, out, errOut = run(t, "--root", root, "--lang", "en", "--json", "-u", "--yes", "--allow-major")
	if code == 4 || code == 0 {
		t.Fatalf("allow-major should not be refused as downgrade nor succeed with fake ELF: rc=%d out=%q err=%q", code, out, errOut)
	}
}

func TestLegacyUpdateScriptTamperedSignatureLeavesInstallUntouched(t *testing.T) {
	root := newLegacyUpdateSandbox(t)
	manifest := release.Manifest{
		SchemaVersion: release.SchemaVersion, Channel: release.ChannelName, Version: "1.0.0",
		Assets: map[string]release.Asset{
			"linux-" + runtime.GOARCH: {Name: "asset", SHA256: store.HashBytes([]byte("x")), Size: 1},
		},
	}
	// Sign with a key that is not the configured trust anchor.
	body := signLegacyManifestForTest(t, manifest)
	trustDir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(trustDir, "other.pub.pem")
	if err := os.WriteFile(trustPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/go/manifest.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	mux.HandleFunc("/go/asset", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	install := filepath.Join(root, "opt/idleleo/bin/idleleo")
	if err := os.MkdirAll(filepath.Dir(install), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(install, []byte("old binary\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := run(t, "--root", root, "--lang", "en", "update", "configure",
		"--manifest-url", srv.URL+"/go/manifest.json", "--container"); code != 0 {
		t.Fatalf("configure rc=%d out=%q err=%q", code, out, errOut)
	}
	t.Setenv("IDLELEO_RELEASE_PUBKEY_FILE", trustPath)
	code, _, errOut := run(t, "--root", root, "--lang", "en", "-u", "--yes", "--container")
	if code == 0 {
		t.Fatalf("tampered signature apply succeeded: %q", errOut)
	}
	if got, _ := os.ReadFile(install); string(got) != "old binary\n" {
		t.Fatalf("install changed after signature refusal: %q", got)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})())
}
