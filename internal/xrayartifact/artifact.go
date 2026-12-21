// Package xrayartifact resolves a trusted Xray executable for a first install.
//
// The menu must not ask an operator for an internal executable path, but the
// installer core (deploy.Install) still needs a real, architecture-correct Xray
// binary. This package supplies exactly that and nothing else: it pins the
// version through the repository-controlled version feed, downloads the official
// release asset and its published digest, verifies size, SHA-256 and ELF machine,
// and caches the verified bytes. It never installs a service and never writes
// outside its cache directory.
package xrayartifact

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// OfficialRepo is the upstream release repository for the Xray runtime.
const OfficialRepo = "XTLS/Xray-core"

// DefaultVersionsURLs mirror the installer script: the CDN is tried first and
// the raw origin is the fallback.
var DefaultVersionsURLs = []string{
	"https://cdn.jsdelivr.net/gh/hello-yunshu/Xray_bash_onekey_api@main/xray_shell_versions.json",
	"https://raw.githubusercontent.com/hello-yunshu/Xray_bash_onekey_api/main/xray_shell_versions.json",
}

const (
	DefaultReleaseBase = "https://github.com/" + OfficialRepo + "/releases/download"

	maxVersionsSize = 1 << 20
	maxDigestSize   = 64 << 10
	maxArchiveSize  = 128 << 20
)

var (
	// ErrSource marks an unavailable or malformed version feed.
	ErrSource = errors.New("xray version source unavailable")
	// ErrDownload marks a failed release asset download.
	ErrDownload = errors.New("xray release asset download failed")
	// ErrDigest marks a size or SHA-256 mismatch.
	ErrDigest = errors.New("xray release asset does not match its published digest")
	// ErrArch marks an asset for a different CPU architecture.
	ErrArch = errors.New("xray release asset targets a different architecture")
	// ErrCache marks unusable cached bytes.
	ErrCache = errors.New("cached xray binary is unusable")
)

var dottedVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// Options controls resolution. Zero values select the production endpoints and
// the current GOARCH.
type Options struct {
	// Root is the managed installation root; it only locates the default cache.
	Root string
	// ManagedBinary is the already-installed runtime, if any, under Root.
	ManagedBinary string
	// Version pins a version instead of reading the repository version feed.
	// It stays an explicit operator/CI override, never a menu question.
	Version      string
	VersionsURLs []string
	ReleaseBase  string
	Arch         string
	Client       *http.Client
	CacheDir     string
}

// Artifact is a verified Xray executable on local disk.
type Artifact struct {
	Path    string
	SHA256  string
	Version string
	// Source is "managed", "cache" or "release" so evidence can state where
	// the bytes came from instead of implying a fresh download.
	Source string
}

func (o Options) arch() string {
	if o.Arch != "" {
		return o.Arch
	}
	return runtime.GOARCH
}

func (o Options) client() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return host.NewDownloadClient(300 * time.Second)
}

func (o Options) releaseBase() string {
	if o.ReleaseBase != "" {
		return strings.TrimSuffix(o.ReleaseBase, "/")
	}
	return DefaultReleaseBase
}

func (o Options) cacheDir() string {
	if o.CacheDir != "" {
		return o.CacheDir
	}
	root := o.Root
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, "var/cache/idleleo/xray")
}

func (o Options) versionsURLs() []string {
	if len(o.VersionsURLs) > 0 {
		return o.VersionsURLs
	}
	return DefaultVersionsURLs
}

// AssetName maps a Go architecture to the upstream asset name.
func AssetName(arch string) (string, error) {
	switch arch {
	case "amd64":
		return "Xray-linux-64.zip", nil
	case "arm64":
		return "Xray-linux-arm64-v8a.zip", nil
	case "arm":
		return "Xray-linux-arm32-v7a.zip", nil
	default:
		return "", fmt.Errorf("%w: no upstream asset for %q", ErrArch, arch)
	}
}

// Resolve returns a verified Xray executable, preferring an already-installed
// runtime, then a verified cache entry, then a fresh verified download.
func Resolve(ctx context.Context, o Options) (Artifact, error) {
	if art, ok := managedArtifact(o); ok {
		return art, nil
	}
	version, err := o.resolveVersion(ctx)
	if err != nil {
		return Artifact{}, err
	}
	if art, ok := cachedArtifact(o, version); ok {
		return art, nil
	}
	return o.download(ctx, version)
}

// managedArtifact uses the runtime already present under the managed root. Its
// bytes are re-hashed so later evidence can name the exact binary.
func managedArtifact(o Options) (Artifact, bool) {
	path := o.ManagedBinary
	if path == "" {
		root := o.Root
		if root == "" {
			root = "/"
		}
		path = filepath.Join(root, "usr/local/bin/xray")
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0111 == 0 {
		return Artifact{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Artifact{}, false
	}
	if _, err := elfMachine(data); err != nil {
		return Artifact{}, false
	}
	sum := sha256.Sum256(data)
	return Artifact{Path: path, SHA256: hex.EncodeToString(sum[:]), Source: "managed"}, true
}

func (o Options) resolveVersion(ctx context.Context) (string, error) {
	if v := strings.TrimSpace(o.Version); v != "" {
		v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
		if !dottedVersion.MatchString(v) {
			return "", fmt.Errorf("%w: version %q is not dotted", ErrSource, v)
		}
		return v, nil
	}
	var lastErr error
	for _, endpoint := range o.versionsURLs() {
		data, err := o.get(ctx, endpoint, maxVersionsSize)
		if err != nil {
			lastErr = err
			continue
		}
		var feed struct {
			XrayOnlineVersion string `json:"xray_online_version"`
		}
		if err := json.Unmarshal(data, &feed); err != nil {
			lastErr = fmt.Errorf("%w: %s: %v", ErrSource, endpoint, err)
			continue
		}
		version := strings.TrimSpace(feed.XrayOnlineVersion)
		if !dottedVersion.MatchString(version) {
			lastErr = fmt.Errorf("%w: %s: xray_online_version %q is not dotted", ErrSource, endpoint, version)
			continue
		}
		return version, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%w: no version endpoint configured", ErrSource)
	}
	return "", lastErr
}

func cachedArtifact(o Options, version string) (Artifact, bool) {
	dir := o.cacheDir()
	path := filepath.Join(dir, fmt.Sprintf("xray-%s-%s", version, o.arch()))
	sidecar := path + ".sha256"
	data, err := os.ReadFile(path)
	if err != nil {
		return Artifact{}, false
	}
	want, err := os.ReadFile(sidecar)
	if err != nil {
		return Artifact{}, false
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != strings.TrimSpace(string(want)) {
		return Artifact{}, false
	}
	if machine, err := elfMachine(data); err != nil || machine != o.arch() {
		return Artifact{}, false
	}
	return Artifact{Path: path, SHA256: got, Version: version, Source: "cache"}, true
}

func (o Options) download(ctx context.Context, version string) (Artifact, error) {
	asset, err := AssetName(o.arch())
	if err != nil {
		return Artifact{}, err
	}
	base := fmt.Sprintf("%s/v%s", o.releaseBase(), version)
	archive, err := o.get(ctx, base+"/"+asset, maxArchiveSize)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrDownload, err)
	}
	digestBody, err := o.get(ctx, base+"/"+asset+".dgst", maxDigestSize)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: published digest unavailable: %v", ErrDownload, err)
	}
	want, err := publishedSHA256(digestBody)
	if err != nil {
		return Artifact{}, err
	}
	sum := sha256.Sum256(archive)
	got := hex.EncodeToString(sum[:])
	if got != want {
		return Artifact{}, fmt.Errorf("%w: sha256 %s != published %s", ErrDigest, got, want)
	}
	binary, err := extractXray(archive)
	if err != nil {
		return Artifact{}, err
	}
	machine, err := elfMachine(binary)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrArch, err)
	}
	if machine != o.arch() {
		return Artifact{}, fmt.Errorf("%w: asset is %s, host needs %s", ErrArch, machine, o.arch())
	}
	// The published digest covers the archive; the artifact identity evidence
	// records is the extracted executable, so hash that separately.
	binarySum := sha256.Sum256(binary)
	binarySHA := hex.EncodeToString(binarySum[:])
	// Upstream XTLS/Xray-core publishes only a digest file (no signature).
	// Operators/CI that need an independent trust anchor can pin the expected
	// extracted-binary digest; a mismatch is fail-closed.
	if pin := strings.ToLower(strings.TrimSpace(os.Getenv("IDLELEO_XRAY_PIN_SHA256"))); pin != "" {
		if len(pin) != 64 {
			return Artifact{}, fmt.Errorf("%w: IDLELEO_XRAY_PIN_SHA256 is malformed", ErrDigest)
		}
		if binarySHA != pin {
			return Artifact{}, fmt.Errorf("%w: extracted binary sha256 %s != pinned %s", ErrDigest, binarySHA, pin)
		}
	}

	dir := o.cacheDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrCache, err)
	}
	path := filepath.Join(dir, fmt.Sprintf("xray-%s-%s", version, o.arch()))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, binary, 0o700); err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrCache, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return Artifact{}, fmt.Errorf("%w: %v", ErrCache, err)
	}
	if err := os.WriteFile(path+".sha256", []byte(binarySHA+"\n"), 0o600); err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrCache, err)
	}
	return Artifact{Path: path, SHA256: binarySHA, Version: version, Source: "release"}, nil
}

// publishedSHA256 reads the SHA2-256 line of an upstream .dgst file.
func publishedSHA256(body []byte) (string, error) {
	for _, line := range strings.Split(string(body), "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "SHA2-256") {
			continue
		}
		value = strings.ToLower(strings.TrimSpace(value))
		if len(value) != 64 {
			return "", fmt.Errorf("%w: malformed SHA2-256 digest", ErrDigest)
		}
		if _, err := hex.DecodeString(value); err != nil {
			return "", fmt.Errorf("%w: malformed SHA2-256 digest", ErrDigest)
		}
		return value, nil
	}
	return "", fmt.Errorf("%w: digest file has no SHA2-256 entry", ErrDigest)
}

func extractXray(archive []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("%w: not a zip archive: %v", ErrDownload, err)
	}
	for _, f := range zr.File {
		if f.Name != "xray" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDownload, err)
		}
		defer rc.Close()
		data, err := io.ReadAll(io.LimitReader(rc, maxArchiveSize))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDownload, err)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("%w: archive member is empty", ErrDownload)
		}
		return data, nil
	}
	return nil, fmt.Errorf("%w: archive has no xray member", ErrDownload)
}

func (o Options) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	if err := requireSecureArtifactURL(url); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("GET %s: body exceeds %d bytes", url, limit)
	}
	return data, nil
}

// elfMachine reports the ELF machine name so a wrong-architecture artifact is
// rejected before it reaches the installer.
func elfMachine(data []byte) (string, error) {
	if len(data) < 20 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return "", errors.New("not an ELF executable")
	}
	machine := uint16(data[18]) | uint16(data[19])<<8
	switch machine {
	case 0x3e:
		return "amd64", nil
	case 0xb7:
		return "arm64", nil
	case 0x28:
		return "arm", nil
	default:
		return "", fmt.Errorf("unsupported ELF machine %#x", machine)
	}
}

// requireSecureArtifactURL allows https anywhere and plain http only for
// loopback test servers; credentials in URLs are refused.
func requireSecureArtifactURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: malformed URL %q", ErrSource, raw)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in URL are refused", ErrSource)
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if u.Scheme == "http" && (host == "127.0.0.1" || host == "::1" || host == "localhost") {
		return nil
	}
	return fmt.Errorf("%w: refusing insecure URL scheme %q", ErrSource, u.Scheme)
}
