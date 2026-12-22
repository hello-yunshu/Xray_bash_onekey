package componentupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
)

func newTestSigner(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDLELEO_RELEASE_PUBKEY_FILE", pubPath)
	return priv
}

func signMap(t *testing.T, m map[string]any, priv ed25519.PrivateKey) []byte {
	t.Helper()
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
	return b
}

func externalNginxManifestSigned(t *testing.T, version string, data []byte, priv ed25519.PrivateKey) []byte {
	t.Helper()
	sha := sha256Hex(data)
	arch := "x86"
	if runtime.GOARCH == "arm64" {
		arch = "arm"
	}
	m := map[string]any{
		"schema_version": 1, "tag": "v" + version, "generated_at": "2026-12-22T00:00:00Z",
		"versions": map[string]string{"nginx_build": version, "nginx": "1.30.6", "openssl": "3.5.0", "jemalloc": "5.3.0", "pcre2": "10.45", "zlib": "1.3.1"},
		"assets":   []any{map[string]any{"arch": arch, "filename": "xray-nginx-custom-" + arch + ".tar.gz", "sha256": sha, "size_bytes": len(data), "binary_sha256": sha, "link_mode": "static", "versions": map[string]string{"nginx_build": version}}},
	}
	return signMap(t, m, priv)
}

func candidateManifestSigned(t *testing.T, dir, version string, asset string, data []byte, priv ed25519.PrivateKey) string {
	t.Helper()
	sum := sha256.Sum256(data)
	m := map[string]any{"schemaVersion": 1, "component": KindNginx, "version": version, "sha256": hex.EncodeToString(sum[:]), "sizeBytes": len(data), "url": asset}
	b := signMap(t, m, priv)
	p := filepath.Join(dir, "candidate-"+version+".json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func externalNginxManifest(t *testing.T, version string, data []byte) []byte {
	t.Helper()
	arch := "x86"
	if runtime.GOARCH == "arm64" {
		arch = "arm"
	}
	sha := sha256Hex(data)
	assetName := "xray-nginx-custom-" + arch + ".tar.gz"
	m := map[string]any{
		"schema_version": 1,
		"tag":            "v" + version,
		"generated_at":   "2026-12-22T00:00:00Z",
		"versions": map[string]string{
			"nginx_build": version, "nginx": "1.30.6", "openssl": "3.5.0",
			"jemalloc": "5.3.0", "pcre2": "10.45", "zlib": "1.3.1",
		},
		"assets": []any{map[string]any{
			"arch": arch, "filename": assetName, "sha256": sha,
			"size_bytes": len(data), "binary_sha256": sha, "link_mode": "static",
			"versions": map[string]string{"nginx_build": version},
		}},
	}
	return signedManifestBytes(t, m)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestRollbackLayer2RestoresTestedVersion(t *testing.T) {
	root := sandbox(t)
	seedNginx(t, root, "1.24.0")
	// Make layer 1's restored copy unhealthy so recovery proceeds to layer 2.
	writeFile(t, filepath.Join(root, "usr/local/nginx/sbin/nginx"), nginxScript(t, "1.24.0", false), 0o755)
	managedConfig := "events {}\nhttp { include /etc/idleleo/conf/nginx/*.conf; }\n"
	oldConfig := filepath.Join(root, "usr/local/nginx/conf/nginx.conf")
	writeFile(t, oldConfig, managedConfig, 0o640)

	dir := t.TempDir()
	healthyTested := tarGz(t, map[string]string{
		"nginx/sbin/nginx":      nginxScript(t, "1.24.0", true),
		"nginx/conf/nginx.conf": "events {}\n",
	})
	var manifestBytes []byte
	arch := "x86"
	if runtime.GOARCH == "arm64" {
		arch = "arm"
	}
	assetName := "xray-nginx-custom-" + arch + ".tar.gz"
	var gotManifest bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.24.0/release-manifest.json":
			gotManifest = true
			_, _ = w.Write(manifestBytes)
		case "/v1.24.0/" + assetName:
			_, _ = w.Write(healthyTested)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	bad := tarGz(t, map[string]string{
		"nginx/sbin/nginx":      nginxScript(t, "1.24.2", false),
		"nginx/conf/nginx.conf": "events {}\n",
	})
	badAsset := filepath.Join(dir, "bad.tar.gz")
	writeFile(t, badAsset, string(bad), 0o644)
	priv := newTestSigner(t)
	badManifest := candidateManifestSigned(t, dir, "1.24.2", badAsset, bad, priv)
	manifestBytes = externalNginxManifestSigned(t, "1.24.0", healthyTested, priv)

	report, err := Apply(context.Background(), Spec{
		Root: root, Component: KindNginx, ManifestSource: badManifest,
		TestedVersion: "1.24.0", TestedManifestSource: srv.URL + "/v1.24.0/release-manifest.json",
	})
	if !errors.Is(err, ErrHealth) {
		t.Fatalf("expected ErrHealth after layer-2 recovery, got %v", err)
	}
	if !gotManifest {
		t.Fatal("layer 2 did not fetch the tested_version manifest")
	}
	if !report.RolledBack || report.RollbackLayer != 2 || report.RestoredVersion != "1.24.0" {
		t.Fatalf("unexpected layer-2 report: %+v", report)
	}
	got, _ := os.ReadFile(filepath.Join(root, "usr/local/nginx/sbin/nginx"))
	if string(got) != nginxScript(t, "1.24.0", true) {
		t.Fatalf("layer 2 did not install the healthy tested_version:\n%s", got)
	}
	gotConfig, _ := os.ReadFile(oldConfig)
	if string(gotConfig) != managedConfig {
		t.Fatalf("layer 2 lost managed nginx config: %q", gotConfig)
	}
}

func TestRollbackLayer3FailsClosedWithDiagnostics(t *testing.T) {
	root := sandbox(t)
	seedNginx(t, root, "1.24.0")
	writeFile(t, filepath.Join(root, "usr/local/nginx/sbin/nginx"), nginxScript(t, "1.24.0", false), 0o755)
	dir := t.TempDir()
	bad := tarGz(t, map[string]string{
		"nginx/sbin/nginx":      nginxScript(t, "1.24.2", false),
		"nginx/conf/nginx.conf": "events {}\n",
	})
	badAsset := filepath.Join(dir, "bad.tar.gz")
	writeFile(t, badAsset, string(bad), 0o644)
	badManifest := manifestFor(t, dir, KindNginx, "1.24.2", badAsset, bad)

	report, err := Apply(context.Background(), Spec{
		Root: root, Component: KindNginx, ManifestSource: badManifest,
		TestedVersion:        "1.24.0",
		TestedManifestSource: "http://127.0.0.1:1/missing/release-manifest.json",
	})
	if !errors.Is(err, ErrRollback) {
		t.Fatalf("expected ErrRollback after all layers fail, got %v", err)
	}
	if report.RollbackLayer != 3 || len(report.Diagnostics) == 0 {
		t.Fatalf("unexpected layer-3 report: %+v", report)
	}
	joined := strings.Join(report.Diagnostics, "; ")
	if !strings.Contains(joined, "layer2") || !strings.Contains(joined, "layer3") {
		t.Fatalf("diagnostics missing layer details: %s", joined)
	}
}

func TestLoadTestedNginxManifestRejectsMismatchedVersion(t *testing.T) {
	data := tarGz(t, map[string]string{"nginx/sbin/nginx": nginxScript(t, "1.24.0", true)})
	manifestBytes := externalNginxManifest(t, "1.24.0", data)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(manifestBytes)
	}))
	defer srv.Close()
	_, err := loadTestedNginxManifest(context.Background(), Spec{
		TestedManifestSource: srv.URL + "/release-manifest.json",
	}, "1.24.1")
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected mismatch error, got %v", err)
	}
	_ = json.Valid(manifestBytes)
	var _ nginx.Manifest
}

func TestLoadTestedNginxManifestUsesCustomSourceDirectory(t *testing.T) {
	data := tarGz(t, map[string]string{"nginx/sbin/nginx": nginxScript(t, "1.24.0", true)})
	manifestBytes := externalNginxManifest(t, "1.24.0", data)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mirror/custom-manifest.json" {
			_, _ = w.Write(manifestBytes)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	m, err := loadTestedNginxManifest(context.Background(), Spec{
		TestedManifestSource: srv.URL + "/mirror/custom-manifest.json",
	}, "1.24.0")
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	arch := "x86"
	if runtime.GOARCH == "arm64" {
		arch = "arm"
	}
	want := srv.URL + "/mirror/xray-nginx-custom-" + arch + ".tar.gz"
	if m.URL != want {
		t.Fatalf("asset URL = %q, want %q", m.URL, want)
	}
}

func TestRollbackLayer1RestartFailureFallsToLayer2AndKeepsBackup(t *testing.T) {
	oldEnabled, oldRestart, oldStop := serviceRestartEnabled, restartService, stopService
	t.Cleanup(func() {
		serviceRestartEnabled, restartService, stopService = oldEnabled, oldRestart, oldStop
	})
	restartCalls := 0
	serviceRestartEnabled = func(string) bool { return true }
	restartService = func(context.Context, string) error {
		restartCalls++
		if restartCalls == 1 {
			return errors.New("restart layer1 failed")
		}
		return nil
	}

	root := sandbox(t)
	seedNginx(t, root, "1.24.0")
	managedConfig := "events {}\nhttp { include /etc/idleleo/conf/nginx/*.conf; }\n"
	oldConfig := filepath.Join(root, "usr/local/nginx/conf/nginx.conf")
	writeFile(t, oldConfig, managedConfig, 0o640)

	dir := t.TempDir()
	healthyTested := tarGz(t, map[string]string{
		"nginx/sbin/nginx":      nginxScript(t, "1.24.0", true),
		"nginx/conf/nginx.conf": "events {}\n",
	})
	arch := "x86"
	if runtime.GOARCH == "arm64" {
		arch = "arm"
	}
	assetName := "xray-nginx-custom-" + arch + ".tar.gz"
	priv := newTestSigner(t)
	manifestBytes := externalNginxManifestSigned(t, "1.24.0", healthyTested, priv)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.24.0/release-manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/v1.24.0/" + assetName:
			_, _ = w.Write(healthyTested)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	bad := tarGz(t, map[string]string{
		"nginx/sbin/nginx":      nginxScript(t, "1.24.2", false),
		"nginx/conf/nginx.conf": "events {}\n",
	})
	badAsset := filepath.Join(dir, "bad.tar.gz")
	writeFile(t, badAsset, string(bad), 0o644)
	badManifest := candidateManifestSigned(t, dir, "1.24.2", badAsset, bad, priv)

	report, err := Apply(context.Background(), Spec{
		Root: root, Component: KindNginx, ManifestSource: badManifest,
		TestedVersion: "1.24.0", TestedManifestSource: srv.URL + "/v1.24.0/release-manifest.json",
	})
	if !errors.Is(err, ErrHealth) {
		t.Fatalf("expected ErrHealth after layer-2 recovery, got %v", err)
	}
	if !report.RolledBack || report.RollbackLayer != 2 || !report.Health || !report.Restarted || report.RestoredVersion != "1.24.0" {
		t.Fatalf("unexpected layer-2 report after layer-1 restart failure: %+v", report)
	}
	if restartCalls < 2 {
		t.Fatalf("restart calls = %d, want layer 1 failure then layer 2 success", restartCalls)
	}
	if report.BackupPath == "" {
		t.Fatal("missing backup path")
	}
	if _, err := os.Stat(report.BackupPath); err != nil {
		t.Fatalf("original backup was consumed by layer 1: %v", err)
	}
	joined := strings.Join(report.Diagnostics, "; ")
	if !strings.Contains(joined, "service restart failed") || !strings.Contains(joined, "layer1") {
		t.Fatalf("layer-1 restart failure missing from diagnostics: %s", joined)
	}
	got, _ := os.ReadFile(filepath.Join(root, "usr/local/nginx/sbin/nginx"))
	if string(got) != nginxScript(t, "1.24.0", true) {
		t.Fatalf("layer 2 did not install tested_version:\n%s", got)
	}
	gotConfig, _ := os.ReadFile(oldConfig)
	if string(gotConfig) != managedConfig {
		t.Fatalf("layer 2 lost managed nginx config: %q", gotConfig)
	}
}

func TestRollbackLayer3RestartFailureReportsUnhealthyAndRetainsBackup(t *testing.T) {
	oldEnabled, oldRestart, oldStop := serviceRestartEnabled, restartService, stopService
	t.Cleanup(func() {
		serviceRestartEnabled, restartService, stopService = oldEnabled, oldRestart, oldStop
	})
	stopCalled := false
	serviceRestartEnabled = func(string) bool { return true }
	restartService = func(context.Context, string) error { return errors.New("restart still failing") }
	stopService = func(context.Context, string) error {
		stopCalled = true
		return nil
	}

	root := sandbox(t)
	seedNginx(t, root, "1.24.0")
	writeFile(t, filepath.Join(root, "usr/local/nginx/conf/nginx.conf"),
		"events {}\nhttp { include /etc/idleleo/conf/nginx/*.conf; }\n", 0o640)
	dir := t.TempDir()
	bad := tarGz(t, map[string]string{
		"nginx/sbin/nginx":      nginxScript(t, "1.24.2", false),
		"nginx/conf/nginx.conf": "events {}\n",
	})
	badAsset := filepath.Join(dir, "bad.tar.gz")
	writeFile(t, badAsset, string(bad), 0o644)
	badManifest := manifestFor(t, dir, KindNginx, "1.24.2", badAsset, bad)

	report, err := Apply(context.Background(), Spec{
		Root: root, Component: KindNginx, ManifestSource: badManifest,
		TestedVersion:        "1.24.0",
		TestedManifestSource: "http://127.0.0.1:1/missing/custom-manifest.json",
	})
	if !errors.Is(err, ErrRollback) {
		t.Fatalf("expected ErrRollback after all layers fail, got %v", err)
	}
	if report.RollbackLayer != 3 || report.Health || report.Restarted || !report.RolledBack {
		t.Fatalf("layer-3 failure must report health=false/restarted=false: %+v", report)
	}
	if !stopCalled {
		t.Fatal("layer 3 did not try to stop the failed service")
	}
	if report.BackupPath == "" {
		t.Fatal("missing backup path")
	}
	if _, err := os.Stat(report.BackupPath); err != nil {
		t.Fatalf("backup was not retained through layer 3: %v", err)
	}
	joined := strings.Join(report.Diagnostics, "; ")
	if !strings.Contains(joined, "backup retained") {
		t.Fatalf("layer-3 diagnostics do not confirm retained backup: %s", joined)
	}
}
