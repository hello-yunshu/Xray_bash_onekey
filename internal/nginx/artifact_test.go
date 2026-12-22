package nginx

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
)

var nginxTestPriv ed25519.PrivateKey

func TestMain(m *testing.M) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	nginxTestPriv = priv
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	dir, err := os.MkdirTemp("", "nginx-manifest-key-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "pub.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		panic(err)
	}
	os.Setenv("IDLELEO_RELEASE_PUBKEY_FILE", path)
	os.Exit(m.Run())
}

// signedManifestBytes signs the canonical manifest with the test-only Ed25519
// key whose public anchor is installed by TestMain.
func signedManifestBytes(t *testing.T, m Manifest) []byte {
	t.Helper()
	m.Signature = ""
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := release.CanonicalManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(nginxTestPriv, canonical)
	m.Signature = "ed25519:" + base64.StdEncoding.EncodeToString(sig)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func fakeELF(arch string) []byte {
	b := make([]byte, 64)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1})
	machine := uint16(183)
	if arch == "x86" {
		machine = 62
	}
	b[18] = byte(machine)
	b[19] = byte(machine >> 8)
	copy(b[20:], []byte("fake-nginx-binary"))
	return b
}

func tarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.body)), Typeflag: e.typ}
		if e.link != "" {
			hdr.Linkname = e.link
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type tarEntry struct {
	name string
	body []byte
	mode int64
	typ  byte
	link string
}

func manifestFor(t *testing.T, arch string, artifact []byte, bin []byte) Manifest {
	t.Helper()
	sum := sha256.Sum256(artifact)
	binSum := sha256.Sum256(bin)
	return Manifest{
		SchemaVersion: 1,
		Tag:           "v2026.10.15.7679",
		Versions:      Versions{NginxBuild: "2026.10.15.7679", Nginx: "1.30.6"},
		Assets: []Asset{{
			Arch:         arch,
			Filename:     "xray-nginx-custom-" + arch + ".tar.gz",
			SHA256:       hex.EncodeToString(sum[:]),
			SizeBytes:    int64(len(artifact)),
			BinarySHA256: hex.EncodeToString(binSum[:]),
			LinkMode:     "glibc",
		}},
	}
}

func TestParseManifestRejectsInvalidRecords(t *testing.T) {
	base := Manifest{
		SchemaVersion: 1,
		Tag:           "v2026.10.15.7679",
		Versions:      Versions{NginxBuild: "2026.10.15.7679"},
		Assets:        []Asset{{Arch: "arm"}},
	}
	raw, _ := json.Marshal(base)
	if _, err := ParseManifest(raw); err != nil {
		t.Fatalf("baseline manifest should parse: %v", err)
	}
	cases := map[string]func(*Manifest){
		"schema": func(m *Manifest) { m.SchemaVersion = 2 },
		"tag":    func(m *Manifest) { m.Tag = "v2026.10.15.0" },
		"build":  func(m *Manifest) { m.Versions.NginxBuild = "../escape" },
		"dup":    func(m *Manifest) { m.Assets = append(m.Assets, Asset{Arch: "arm"}) },
		"noarch": func(m *Manifest) { m.Assets[0].Arch = "" },
	}
	for name, mutate := range cases {
		m := base
		m.Assets = append([]Asset(nil), base.Assets...)
		mutate(&m)
		raw, _ := json.Marshal(m)
		if _, err := ParseManifest(raw); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestResolveDownloadsAndVerifies(t *testing.T) {
	bin := fakeELF("arm")
	artifact := tarGz(t, []tarEntry{
		{name: "nginx/", typ: tar.TypeDir, mode: 0o755},
		{name: "nginx/sbin/", typ: tar.TypeDir, mode: 0o755},
		{name: "nginx/sbin/nginx", typ: tar.TypeReg, mode: 0o755, body: bin},
		{name: "nginx/conf/nginx.conf", typ: tar.TypeReg, mode: 0o644, body: []byte("events {}\n")},
	})
	m := manifestFor(t, "arm", artifact, bin)
	mRaw := signedManifestBytes(t, m)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/versions.json":
			io.WriteString(w, `{"nginx_build_online_version":"2026.10.15.7679"}`)
		case r.URL.Path == "/releases/v2026.10.15.7679/release-manifest.json":
			w.Write(mRaw)
		case r.URL.Path == "/releases/v2026.10.15.7679/xray-nginx-custom-arm.tar.gz":
			w.Write(artifact)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	art, err := Resolve(context.Background(), Options{
		VersionsURLs:   []string{srv.URL + "/versions.json"},
		ReleaseBaseURL: srv.URL + "/releases",
		Arch:           "arm",
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if art.Build != "2026.10.15.7679" || art.Version.Nginx != "1.30.6" {
		t.Fatalf("unexpected artifact: %+v", art)
	}
	dest := t.TempDir()
	if err := Extract(art.Data, dest); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "nginx/sbin/nginx"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bin) {
		t.Fatal("extracted binary differs")
	}
	if err := VerifyBinary(filepath.Join(dest, "nginx/sbin/nginx"), art.Asset.BinarySHA256, "arm"); err != nil {
		t.Fatalf("VerifyBinary: %v", err)
	}
}

func TestDefaultClientTimeoutMatchesBash(t *testing.T) {
	if got := (Options{}).client().Timeout; got != 300*time.Second {
		t.Fatalf("default download timeout = %v, want 300s", got)
	}
}

func TestDownloadVerifiedRetriesTransientFailures(t *testing.T) {
	bin := fakeELF("arm")
	artifact := tarGz(t, []tarEntry{{name: "nginx/sbin/nginx", typ: tar.TypeReg, mode: 0o755, body: bin}})
	a := manifestFor(t, "arm", artifact, bin).Assets[0]

	var (
		mu    sync.Mutex
		calls int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n < 3 {
			http.Error(w, "upstream busy", http.StatusServiceUnavailable)
			return
		}
		w.Write(artifact)
	}))
	defer srv.Close()

	got, err := DownloadVerified(context.Background(),
		&http.Client{Timeout: 10 * time.Second}, srv.URL+"/xray-nginx-custom-arm.tar.gz", a)
	if err != nil {
		t.Fatalf("DownloadVerified should succeed on the third attempt: %v", err)
	}
	if !bytes.Equal(got, artifact) {
		t.Fatal("retried download returned a different artifact")
	}
	if calls != 3 {
		t.Fatalf("expected 3 attempts (2 retries), got %d", calls)
	}
}

func TestDownloadVerifiedStopsAfterTwoRetries(t *testing.T) {
	bin := fakeELF("arm")
	artifact := tarGz(t, []tarEntry{{name: "nginx/sbin/nginx", typ: tar.TypeReg, mode: 0o755, body: bin}})
	a := manifestFor(t, "arm", artifact, bin).Assets[0]

	var (
		mu    sync.Mutex
		calls int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		http.Error(w, "upstream busy", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if _, err := DownloadVerified(context.Background(),
		&http.Client{Timeout: 10 * time.Second}, srv.URL+"/xray-nginx-custom-arm.tar.gz", a); err == nil {
		t.Fatal("persistent 503 must fail the download")
	}
	if calls != 3 {
		t.Fatalf("expected 3 attempts before giving up, got %d", calls)
	}
}

func TestDownloadVerifiedDoesNotRetryDigestMismatch(t *testing.T) {
	bin := fakeELF("arm")
	artifact := tarGz(t, []tarEntry{{name: "nginx/sbin/nginx", typ: tar.TypeReg, mode: 0o755, body: bin}})
	a := manifestFor(t, "arm", artifact, bin).Assets[0]
	a.SHA256 = strings.Repeat("0", 64)

	var (
		mu    sync.Mutex
		calls int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.Write(artifact)
	}))
	defer srv.Close()

	if _, err := DownloadVerified(context.Background(),
		&http.Client{Timeout: 10 * time.Second}, srv.URL+"/xray-nginx-custom-arm.tar.gz", a); err == nil {
		t.Fatal("digest mismatch must fail")
	}
	if calls != 1 {
		t.Fatalf("digest mismatch must not be retried, got %d attempts", calls)
	}
}

func TestResolveRejectsBadDigest(t *testing.T) {
	bin := fakeELF("x86")
	artifact := tarGz(t, []tarEntry{{name: "nginx/sbin/nginx", typ: tar.TypeReg, mode: 0o755, body: bin}})
	m := manifestFor(t, "x86", artifact, bin)
	m.Assets[0].SHA256 = strings.Repeat("0", 64)
	mRaw := signedManifestBytes(t, m)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "versions.json"):
			io.WriteString(w, `{"nginx_build_online_version":"2026.10.15.7679"}`)
		case strings.HasSuffix(r.URL.Path, "release-manifest.json"):
			w.Write(mRaw)
		default:
			w.Write(artifact)
		}
	}))
	defer srv.Close()
	if _, err := Resolve(context.Background(), Options{
		VersionsURLs:   []string{srv.URL + "/versions.json"},
		ReleaseBaseURL: srv.URL,
		Arch:           "x86",
	}); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch, got %v", err)
	}
}

func TestExtractRejectsUnsafeEntries(t *testing.T) {
	cases := map[string][]tarEntry{
		"traversal":  {{name: "nginx/../../etc/passwd", typ: tar.TypeReg, mode: 0o644, body: []byte("x")}},
		"absolute":   {{name: "/etc/passwd", typ: tar.TypeReg, mode: 0o644, body: []byte("x")}},
		"outside":    {{name: "other/file", typ: tar.TypeReg, mode: 0o644, body: []byte("x")}},
		"symlink":    {{name: "nginx/link", typ: tar.TypeSymlink, link: "/etc/passwd"}},
		"hardlink":   {{name: "nginx/link", typ: tar.TypeLink, link: "nginx/sbin/nginx"}},
		"charDevice": {{name: "nginx/dev", typ: tar.TypeChar}},
	}
	for name, entries := range cases {
		err := Extract(tarGz(t, entries), t.TempDir())
		if err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestVerifyBinaryRejectsWrongArchAndDigest(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "nginx")
	if err := os.WriteFile(p, fakeELF("arm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBinary(p, "", "arm"); err != nil {
		t.Fatalf("arm binary should verify: %v", err)
	}
	if err := VerifyBinary(p, "", "x86"); err == nil {
		t.Fatal("arm binary must fail the x86 machine check")
	}
	if err := VerifyBinary(p, strings.Repeat("a", 64), "arm"); err == nil {
		t.Fatal("wrong digest must fail")
	}
	if err := os.WriteFile(p, []byte("not elf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBinary(p, "", "arm"); err == nil {
		t.Fatal("non-ELF must fail")
	}
}

func TestArchMapping(t *testing.T) {
	got, err := Arch()
	if err != nil {
		t.Fatal(err)
	}
	if got != "arm" && got != "x86" {
		t.Fatalf("unexpected arch %q", got)
	}
}

func writeArtifactCache(t *testing.T, dir, arch string, m Manifest, artifact []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	versions, _ := json.Marshal(BuildVersion{NginxBuildOnlineVersion: m.Versions.NginxBuild})
	manifest := signedManifestBytes(t, m)
	files := map[string][]byte{
		"versions.json":         versions,
		"release-manifest.json": manifest,
	}
	asset, err := m.AssetForArch(arch)
	if err != nil {
		t.Fatal(err)
	}
	files[asset.Filename] = artifact
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResolveFromCacheNeverTouchesTheNetwork(t *testing.T) {
	bin := fakeELF("arm")
	artifact := tarGz(t, []tarEntry{
		{name: "nginx/sbin/", typ: tar.TypeDir, mode: 0o755},
		{name: "nginx/sbin/nginx", typ: tar.TypeReg, mode: 0o755, body: bin},
	})
	m := manifestFor(t, "arm", artifact, bin)
	dir := t.TempDir()
	writeArtifactCache(t, dir, "arm", m, artifact)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("cache hit still requested %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	art, err := Resolve(context.Background(), Options{
		CacheDir:       dir,
		Arch:           "arm",
		VersionsURLs:   []string{srv.URL + "/versions.json"},
		ReleaseBaseURL: srv.URL,
		Client:         srv.Client(),
	})
	if err != nil {
		t.Fatalf("Resolve from cache: %v", err)
	}
	if art.Build != "2026.10.15.7679" || !bytes.Equal(art.Data, artifact) {
		t.Fatalf("unexpected artifact: build=%q len=%d", art.Build, len(art.Data))
	}
	if !strings.HasPrefix(art.AssetURL, dir) || !strings.HasPrefix(art.ManifestURL, dir) {
		t.Fatalf("cache URLs must point into %s: %+v", dir, art)
	}
}

func TestResolveFromCacheRejectsCorruptArtifact(t *testing.T) {
	bin := fakeELF("arm")
	artifact := tarGz(t, []tarEntry{{name: "nginx/sbin/nginx", typ: tar.TypeReg, mode: 0o755, body: bin}})
	m := manifestFor(t, "arm", artifact, bin)
	m.Assets[0].SHA256 = strings.Repeat("0", 64)
	dir := t.TempDir()
	writeArtifactCache(t, dir, "arm", m, artifact)

	_, err := Resolve(context.Background(), Options{CacheDir: dir, Arch: "arm"})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch from the cache, got %v", err)
	}
}

func TestResolveFromCacheRejectsPartialCache(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "release-manifest.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Resolve(context.Background(), Options{CacheDir: dir, Arch: "arm"})
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected an incomplete-cache error, got %v", err)
	}
}

func TestResolveFromCacheRejectsBuildMismatch(t *testing.T) {
	bin := fakeELF("arm")
	artifact := tarGz(t, []tarEntry{{name: "nginx/sbin/nginx", typ: tar.TypeReg, mode: 0o755, body: bin}})
	m := manifestFor(t, "arm", artifact, bin)
	dir := t.TempDir()
	writeArtifactCache(t, dir, "arm", m, artifact)
	versions, _ := json.Marshal(BuildVersion{NginxBuildOnlineVersion: "2026.10.15.1"})
	if err := os.WriteFile(filepath.Join(dir, "versions.json"), versions, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(context.Background(), Options{CacheDir: dir, Arch: "arm"}); err == nil {
		t.Fatal("versions.json and manifest builds must agree")
	}
}
