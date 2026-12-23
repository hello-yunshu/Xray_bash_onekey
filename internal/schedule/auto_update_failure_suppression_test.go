package schedule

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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/componentupdate"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
)

func TestAutoUpdateJobSuppressesIdenticalFailedComponentTarget(t *testing.T) {
	root := sandbox(t)
	write(t, root, "usr/local/bin/xray", "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Xray 1.8.20'; exit 0; fi\nif [ \"$1\" = run ]; then exit 1; fi\nexit 0\n", 0o755)
	write(t, root, "etc/idleleo/conf/xray/config.json", "{}\n", 0o644)

	candidate := []byte("#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Xray 1.8.24'; exit 0; fi\nif [ \"$1\" = run ]; then exit 1; fi\nexit 0\n")
	sum := sha256.Sum256(candidate)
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

	assetHits := 0
	var manifestBytes []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/xray":
			assetHits++
			_, _ = w.Write(candidate)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	m := map[string]any{
		"schemaVersion": 1,
		"component":     componentupdate.KindXray,
		"version":       "1.8.24",
		"sha256":        hex.EncodeToString(sum[:]),
		"sizeBytes":     len(candidate),
		"url":           srv.URL + "/xray",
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
	manifestBytes, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, componentupdate.ChannelRel, `{"schemaVersion":1,"manifestUrl":"`+srv.URL+`/manifest.json"}`, 0o640)

	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := host.AcquireUpdate(paths.LockFile())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()

	first := autoUpdateJob(context.Background(), root, "2026-12-22T01:00:00Z", lock)
	if first.Result != "failed" || !strings.Contains(first.Detail, "xray=failed") {
		t.Fatalf("first auto-update result=%+v", first)
	}
	if assetHits != 1 {
		t.Fatalf("first run asset downloads = %d, want 1", assetHits)
	}
	records, err := ComponentFailures(root)
	if err != nil || len(records) != 1 || records[0].Attempts != 1 {
		t.Fatalf("failure records after first run = %+v, err=%v", records, err)
	}

	second := autoUpdateJob(context.Background(), root, "2026-12-22T02:00:00Z", lock)
	if second.Result != "failed" || !strings.Contains(second.Detail, "skipped: target 1.8.24 already failed") {
		t.Fatalf("second auto-update did not report suppressed target: %+v", second)
	}
	if assetHits != 1 {
		t.Fatalf("suppressed retry downloaded the asset again: hits=%d", assetHits)
	}
	records, err = ComponentFailures(root)
	if err != nil || len(records) != 1 || records[0].Attempts != 1 {
		t.Fatalf("suppressed retry incremented failure attempts: %+v, err=%v", records, err)
	}
	if !strings.Contains(second.Detail, "manual: idleleo update xray --manifest "+srv.URL+"/manifest.json") {
		t.Fatalf("suppressed target did not include real retry command: %+v", second)
	}
}

func TestAutoUpdateJobAppliesConfiguredXrayChannelEndToEnd(t *testing.T) {
	root := sandbox(t)
	write(t, root, "usr/local/bin/xray", "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Xray 1.8.20'; exit 0; fi\nif [ \"$1\" = run ]; then exit 0; fi\nexit 0\n", 0o755)
	write(t, root, "etc/idleleo/conf/xray/config.json", "{}\n", 0o644)
	candidate := []byte("#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Xray 1.8.24'; exit 0; fi\nif [ \"$1\" = run ]; then exit 0; fi\nexit 0\n")
	sum := sha256.Sum256(candidate)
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
	var manifestBytes []byte
	assetHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/xray":
			assetHits++
			_, _ = w.Write(candidate)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	m := map[string]any{
		"schemaVersion": 1,
		"component":     componentupdate.KindXray,
		"version":       "1.8.24",
		"sha256":        hex.EncodeToString(sum[:]),
		"sizeBytes":     len(candidate),
		"url":           srv.URL + "/xray",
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
	manifestBytes, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, componentupdate.ChannelRel, `{"schemaVersion":1,"manifestUrl":"`+srv.URL+`/manifest.json"}`, 0o640)
	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := host.AcquireUpdate(paths.LockFile())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()

	res := autoUpdateJob(context.Background(), root, "2026-12-22T01:00:00Z", lock)
	if res.Result != "ok" || !strings.Contains(res.Detail, "xray=update 1.8.20->1.8.24") {
		t.Fatalf("auto-update result=%+v", res)
	}
	if res.Result == "degraded" || strings.Contains(res.Detail, "retained") {
		t.Fatalf("configured channel must not report legacy cron degradation: %+v", res)
	}
	if assetHits != 1 {
		t.Fatalf("asset downloads = %d, want 1", assetHits)
	}
	got, err := os.ReadFile(filepath.Join(root, "usr/local/bin/xray"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(candidate) {
		t.Fatalf("installed xray is not the channel candidate: %q", got)
	}
	records, err := ComponentFailures(root)
	if err != nil || len(records) != 0 {
		t.Fatalf("unexpected failure records after success: %+v err=%v", records, err)
	}
}
