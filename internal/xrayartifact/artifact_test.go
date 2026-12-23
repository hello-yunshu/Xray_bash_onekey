package xrayartifact

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeELF builds the smallest buffer elfMachine accepts for one architecture.
func fakeELF(machine uint16, body ...byte) []byte {
	data := make([]byte, 24+len(body))
	copy(data, []byte{0x7f, 'E', 'L', 'F'})
	data[18] = byte(machine & 0xff)
	data[19] = byte(machine >> 8)
	copy(data[24:], body)
	return data
}

func zipWith(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// releaseServer serves a version feed, one release asset and its digest. The
// digest is computed from the served bytes unless the test overrides it.
type releaseServer struct {
	version string
	binary  []byte
	digest  string
	hits    map[string]int
}

func (s *releaseServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	s.hits = map[string]int{}
	mux := http.NewServeMux()
	archive := zipWith(t, "xray", s.binary)
	mux.HandleFunc("/versions.json", func(w http.ResponseWriter, r *http.Request) {
		s.hits["versions"]++
		_, _ = w.Write([]byte(`{"xray_online_version":"` + s.version + `"}`))
	})
	mux.HandleFunc("/dl/v"+s.version+"/"+func() string {
		name, _ := AssetName("amd64")
		return name
	}(), func(w http.ResponseWriter, r *http.Request) {
		s.hits["archive"]++
		_, _ = w.Write(archive)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, ".dgst") {
			http.NotFound(w, r)
			return
		}
		s.hits["digest"]++
		digest := s.digest
		if digest == "" {
			digest = sha256Hex(archive)
		}
		_, _ = w.Write([]byte("SHA1= 0000\nSHA2-256= " + digest + "\nMD5= 1111\n"))
	})
	return httptest.NewServer(mux)
}

func TestResolveDownloadsVerifiesAndCaches(t *testing.T) {
	srv := &releaseServer{version: "26.11.9", binary: fakeELF(0x3e, 'x', 'r', 'a', 'y')}
	ts := srv.start(t)
	defer ts.Close()
	cache := t.TempDir()

	art, err := Resolve(context.Background(), Options{
		Root:         t.TempDir(),
		VersionsURLs: []string{ts.URL + "/versions.json"},
		ReleaseBase:  ts.URL + "/dl",
		Arch:         "amd64",
		CacheDir:     cache,
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if art.Source != "release" || art.Version != "26.11.9" {
		t.Fatalf("artifact = %#v", art)
	}
	if art.SHA256 != sha256Hex(art.fileBytes(t)) {
		t.Fatal("reported SHA-256 does not match the written binary")
	}
	data, err := os.ReadFile(art.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, srv.binary) {
		t.Fatal("cached binary differs from the release payload")
	}
	if fi, err := os.Stat(art.Path); err != nil || fi.Mode().Perm()&0111 == 0 {
		t.Fatalf("cached binary is not executable: %v %v", fi, err)
	}

	// A second resolve must reuse the verified cache without new downloads.
	before := srv.hits["archive"]
	again, err := Resolve(context.Background(), Options{
		Root:         t.TempDir(),
		VersionsURLs: []string{ts.URL + "/versions.json"},
		ReleaseBase:  ts.URL + "/dl",
		Arch:         "amd64",
		CacheDir:     cache,
	})
	if err != nil {
		t.Fatalf("second resolve: %v", err)
	}
	if again.Source != "cache" {
		t.Fatalf("second resolve source = %q, want cache", again.Source)
	}
	if srv.hits["archive"] != before {
		t.Fatal("cache hit re-downloaded the archive")
	}
}

// fileBytes is a test helper reading the artifact back for hash comparison.
func (a Artifact) fileBytes(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(a.Path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestResolveRejectsDigestMismatch(t *testing.T) {
	srv := &releaseServer{
		version: "26.11.9",
		binary:  fakeELF(0x3e),
		digest:  strings.Repeat("a", 64),
	}
	ts := srv.start(t)
	defer ts.Close()

	_, err := Resolve(context.Background(), Options{
		Root:         t.TempDir(),
		VersionsURLs: []string{ts.URL + "/versions.json"},
		ReleaseBase:  ts.URL + "/dl",
		Arch:         "amd64",
		CacheDir:     t.TempDir(),
	})
	if !errors.Is(err, ErrDigest) {
		t.Fatalf("resolve error = %v, want digest mismatch", err)
	}
}

func TestResolveRejectsWrongArchitecture(t *testing.T) {
	// The upstream amd64 asset carries an arm64 ELF: the installer must not see it.
	srv := &releaseServer{version: "26.11.9", binary: fakeELF(0xb7)}
	ts := srv.start(t)
	defer ts.Close()

	_, err := Resolve(context.Background(), Options{
		Root:         t.TempDir(),
		VersionsURLs: []string{ts.URL + "/versions.json"},
		ReleaseBase:  ts.URL + "/dl",
		Arch:         "amd64",
		CacheDir:     t.TempDir(),
	})
	if !errors.Is(err, ErrArch) {
		t.Fatalf("resolve error = %v, want architecture rejection", err)
	}
}

func TestResolvePrefersManagedBinary(t *testing.T) {
	root := t.TempDir()
	managed := filepath.Join(root, "usr/local/bin/xray")
	if err := os.MkdirAll(filepath.Dir(managed), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed, fakeELF(0x3e), 0o755); err != nil {
		t.Fatal(err)
	}
	art, err := Resolve(context.Background(), Options{
		Root:         root,
		Arch:         "amd64",
		VersionsURLs: []string{"http://127.0.0.1:1/versions.json"},
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if art.Source != "managed" || art.Path != managed {
		t.Fatalf("artifact = %#v, want the managed runtime", art)
	}
}

func TestResolveReportsUnusableVersionFeed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"xray_online_version":"not-a-version"}`))
	}))
	defer ts.Close()

	_, err := Resolve(context.Background(), Options{
		Root:         t.TempDir(),
		VersionsURLs: []string{ts.URL},
		CacheDir:     t.TempDir(),
		Arch:         "amd64",
	})
	if !errors.Is(err, ErrSource) {
		t.Fatalf("resolve error = %v, want source rejection", err)
	}
}

func TestAssetNameCoversSupportedArchitectures(t *testing.T) {
	for arch, want := range map[string]string{
		"amd64": "Xray-linux-64.zip",
		"arm64": "Xray-linux-arm64-v8a.zip",
		"arm":   "Xray-linux-arm32-v7a.zip",
	} {
		got, err := AssetName(arch)
		if err != nil || got != want {
			t.Fatalf("AssetName(%q) = %q/%v, want %q", arch, got, err, want)
		}
	}
	if _, err := AssetName("riscv64"); !errors.Is(err, ErrArch) {
		t.Fatalf("AssetName(riscv64) error = %v, want ErrArch", err)
	}
}
