package rill

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTripleAndReleaseVersionValidation(t *testing.T) {
	for arch, want := range map[string]string{
		"":      "x86_64-linux-musl",
		"amd64": "x86_64-linux-musl",
		"arm64": "aarch64-linux-musl",
		"arm":   "arm-linux-musleabihf",
	} {
		triple, asset, ok := Triple(arch)
		if !ok || triple != want || asset != "rill-xray-agent-install-"+want {
			t.Fatalf("Triple(%q) = %q %q %v", arch, triple, asset, ok)
		}
	}
	if _, _, ok := Triple("riscv64"); ok {
		t.Fatal("unsupported architecture accepted")
	}
	for _, good := range []string{"3.3.7", "3.4.0", "10.20.30"} {
		if err := ValidateReleaseVersion(good); err != nil {
			t.Fatalf("version %s rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"3.3.6", "3.3", "v3.3.7", "03.3.7", "3.3.7-rc1", ""} {
		if err := ValidateReleaseVersion(bad); err == nil {
			t.Fatalf("version %q accepted", bad)
		}
	}
}

func TestLoadPinAndSHA256SUMS(t *testing.T) {
	dir := t.TempDir()
	bundleSHA := strings.Repeat("a", 64)
	helperSHA := strings.Repeat("b", 64)
	raw, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"bundleSha256":  bundleSHA,
		"nativeHelpers": map[string]any{
			"x86_64-linux-musl": map[string]string{"asset": "rill-xray-agent-install-x86_64-linux-musl", "sha256": helperSHA},
		},
	})
	pinPath := filepath.Join(dir, "pin.json")
	if err := os.WriteFile(pinPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	pin, err := LoadPin(pinPath)
	if err != nil {
		t.Fatal(err)
	}
	if pin.BundleSha256 != bundleSHA || pin.NativeHelpers["x86_64-linux-musl"].SHA256 != helperSHA {
		t.Fatalf("pin = %+v", pin)
	}
	// Symlinks and malformed digests are rejected.
	link := filepath.Join(dir, "pin-link.json")
	if err := os.Symlink(pinPath, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPin(link); err == nil {
		t.Fatal("symlink pin accepted")
	}
	badPin := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPin, []byte(`{"bundleSha256":"xyz"}`), 0o644)
	if _, err := LoadPin(badPin); err == nil {
		t.Fatal("invalid pin accepted")
	}

	asset := "rill-xray-agent-xray-bundle.tar.gz"
	sums := []byte(bundleSHA + "  " + asset + "\n" + helperSHA + " *helper\n")
	got, err := ParseSHA256SUMS(sums, asset)
	if err != nil || got != bundleSHA {
		t.Fatalf("parse = %q, %v", got, err)
	}
	for _, bad := range [][]byte{
		[]byte("not a sums line\n"),
		[]byte(bundleSHA + "  " + asset + "\n" + bundleSHA + "  " + asset + "\n"),
		[]byte(helperSHA + "  other\n"),
	} {
		if _, err := ParseSHA256SUMS(bad, asset); err == nil {
			t.Fatalf("bad SHA256SUMS accepted: %q", bad)
		}
	}
}

func writeBundle(t *testing.T, member string, body []byte, symlink bool) (path, digest string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "bundle.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{Name: member, Mode: 0o755, Size: int64(len(body))}
	if symlink {
		hdr = &tar.Header{Name: member, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/bin/sh"}
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if !symlink {
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return path, hex.EncodeToString(sum[:])
}

func TestExtractHelperVerifiesMemberAndMode(t *testing.T) {
	triple, _, _ := HostTriple()
	member := HelperMember(triple)
	body := []byte("#!/bin/sh\necho helper\n")
	bundle, _ := writeBundle(t, member, body, false)
	dest := filepath.Join(t.TempDir(), "helper")
	if err := ExtractHelper(bundle, triple, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(body) {
		t.Fatalf("extracted helper = %q, %v", got, err)
	}
	info, _ := os.Stat(dest)
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("helper mode = %o, want 700", info.Mode().Perm())
	}

	// Missing member and symlink member are refused.
	other, _ := writeBundle(t, "assets/zig/other/bin/x", body, false)
	if err := ExtractHelper(other, triple, filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("missing member accepted")
	}
	linkBundle, _ := writeBundle(t, member, nil, true)
	if err := ExtractHelper(linkBundle, triple, filepath.Join(t.TempDir(), "y")); err == nil {
		t.Fatal("symlink helper member accepted")
	}
}

func TestSHA256AndValidateScriptFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("abc"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum, err := SHA256File(path)
	if err != nil {
		t.Fatal(err)
	}
	if sum != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha = %s", sum)
	}
	if err := VerifyDigest(path, sum); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDigest(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("digest mismatch accepted")
	}
	if err := ValidateScriptFile(path); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	_ = os.Symlink(path, link)
	if err := ValidateScriptFile(link); err == nil {
		t.Fatal("symlink script accepted")
	}
}
