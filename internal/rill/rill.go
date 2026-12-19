// Package rill holds the root-relative paths and bundle/trust helpers used by
// the `idleleo rill` management commands. It mirrors the Rill trust chain the
// Bash host used (canonical pin or immutable Release SHA256SUMS, independent
// native helper digest, helper-driven extraction) without invoking the legacy
// shell manager.
package rill

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	RelHome        = "etc/rill-xray-agent"
	RelConfig      = "etc/rill-xray-agent/config.json"
	RelScripts     = "etc/rill-xray-agent/scripts"
	RelUninstall   = "etc/rill-xray-agent/scripts/rill_xray_agent_uninstall.sh"
	RelState       = "var/lib/rill-xray-agent-runtime"
	RelObservation = "var/lib/rill-xray-agent-xray/status/xray-observation.json"
	RelBinary      = "opt/rill-xray-agent/bin/rill-xray-agent"
	RelManage      = "opt/rill-xray-agent/bin/rill-xray-agent-manage"
	RelObserver    = "opt/rill-xray-agent/bin/rill-xray-agent-observer"

	// NativeHelperMinVersion is the first host release whose Rill payload is
	// native-only and requires the per-architecture bootstrap helper.
	NativeHelperMinVersion = "3.3.7"

	maxTarMemberBytes = 256 << 20
)

// Paths resolves every Rill path under one manager root.
type Paths struct {
	Root            string
	Home            string
	Config          string
	State           string
	Observation     string
	Binary          string
	Manage          string
	Observer        string
	Scripts         string
	UninstallScript string
}

// NewPaths joins the Rill filesystem layout under root.
func NewPaths(root string) Paths {
	if root == "" {
		root = "/"
	}
	join := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }
	p := Paths{
		Root:            root,
		Home:            join(RelHome),
		Config:          join(RelConfig),
		State:           join(RelState),
		Observation:     join(RelObservation),
		Binary:          join(RelBinary),
		Manage:          join(RelManage),
		Observer:        join(RelObserver),
		Scripts:         join(RelScripts),
		UninstallScript: join(RelUninstall),
	}
	if override := os.Getenv("RILL_XRAY_AGENT_MANAGE"); override != "" {
		p.Manage = override
	}
	return p
}

// Installed reports whether any Rill installation artifact exists.
func (p Paths) Installed() bool {
	for _, path := range []string{p.Config, p.Binary} {
		if _, err := os.Lstat(path); err == nil {
			return true
		}
	}
	return false
}

// Pin is the reviewed canonical pin for the native Rill bundle.
type Pin struct {
	SchemaVersion int                  `json:"schemaVersion"`
	BundleSha256  string               `json:"bundleSha256"`
	NativeHelpers map[string]PinHelper `json:"nativeHelpers"`
}

// PinHelper describes one architecture's native bootstrap helper.
type PinHelper struct {
	Asset  string `json:"asset"`
	SHA256 string `json:"sha256"`
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidSHA256 reports whether value is a lowercase 64-hex digest.
func ValidSHA256(value string) bool { return sha256Pattern.MatchString(value) }

// LoadPin reads and validates a canonical pin file.
func LoadPin(path string) (Pin, error) {
	var pin Pin
	info, err := os.Lstat(path)
	if err != nil {
		return pin, fmt.Errorf("read Rill pin %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return pin, fmt.Errorf("Rill pin %s must be a regular non-symlink file", path)
	}
	if info.Size() > 1<<20 {
		return pin, fmt.Errorf("Rill pin %s is unexpectedly large", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return pin, err
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		return pin, fmt.Errorf("decode Rill pin %s: %w", path, err)
	}
	if !ValidSHA256(pin.BundleSha256) {
		return pin, fmt.Errorf("Rill pin %s has no valid bundleSha256", path)
	}
	for triple, helper := range pin.NativeHelpers {
		if !ValidSHA256(helper.SHA256) {
			return pin, fmt.Errorf("Rill pin %s has an invalid helper digest for %s", path, triple)
		}
	}
	return pin, nil
}

// Triple maps the Go architecture to the Rill native triple and helper asset.
func Triple(goarch string) (triple, asset string, ok bool) {
	switch goarch {
	case "", "amd64":
		return "x86_64-linux-musl", "rill-xray-agent-install-x86_64-linux-musl", true
	case "arm64":
		return "aarch64-linux-musl", "rill-xray-agent-install-aarch64-linux-musl", true
	case "arm":
		return "arm-linux-musleabihf", "rill-xray-agent-install-arm-linux-musleabihf", true
	default:
		return "", "", false
	}
}

// HostTriple maps the running binary's architecture.
func HostTriple() (string, string, bool) { return Triple(runtime.GOARCH) }

// HelperMember is the helper location inside the bundle archive.
func HelperMember(triple string) string {
	return "assets/zig/" + triple + "/bin/rill-xray-agent-install"
}

// SHA256File hashes a regular non-symlink file.
func SHA256File(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s must be a regular non-symlink file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyDigest checks that path is a regular file whose digest matches want.
func VerifyDigest(path, want string) error {
	if !ValidSHA256(want) {
		return fmt.Errorf("expected SHA-256 digest is not valid")
	}
	got, err := SHA256File(path)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("SHA-256 mismatch for %s: got %s want %s", path, got, want)
	}
	return nil
}

// ExtractHelper extracts the pinned native helper member from a verified
// bundle archive. The archive itself is never unpacked by os/exec tar here.
func ExtractHelper(bundlePath, triple, dest string) error {
	want := HelperMember(triple)
	f, err := os.Open(bundlePath)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("bundle %s is not a regular file", bundlePath)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open bundle archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read bundle archive: %w", err)
		}
		name := filepath.ToSlash(filepath.Clean(hdr.Name))
		if name != want {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return fmt.Errorf("bundle member %s is not a regular file", want)
		}
		if hdr.Size < 0 || hdr.Size > maxTarMemberBytes {
			return fmt.Errorf("bundle member %s has an unsupported size", want)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.CopyN(out, tr, hdr.Size); err != nil {
			_ = out.Close()
			_ = os.Remove(dest)
			return fmt.Errorf("extract bundle member %s: %w", want, err)
		}
		if err := out.Sync(); err != nil {
			_ = out.Close()
			_ = os.Remove(dest)
			return err
		}
		if err := out.Close(); err != nil {
			_ = os.Remove(dest)
			return err
		}
		if err := os.Chmod(dest, 0o700); err != nil {
			_ = os.Remove(dest)
			return err
		}
		return nil
	}
	return fmt.Errorf("verified Rill bundle does not contain %s", want)
}

// ParseSHA256SUMS returns the single digest for asset. Malformed lines,
// duplicates and missing entries are rejected, matching the Bash strict parser.
func ParseSHA256SUMS(raw []byte, asset string) (string, error) {
	linePattern := regexp.MustCompile(`^([0-9a-f]{64})[ \t]+\*?(.+)$`)
	found := ""
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		m := linePattern.FindStringSubmatch(line)
		if m == nil {
			return "", fmt.Errorf("malformed SHA256SUMS line")
		}
		if m[2] == asset {
			count++
			found = m[1]
		}
	}
	if count != 1 {
		return "", fmt.Errorf("SHA256SUMS must list %s exactly once (found %d)", asset, count)
	}
	return found, nil
}

var canonicalVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// ValidateReleaseVersion checks a canonical three-part release version and
// enforces the native-helper floor.
func ValidateReleaseVersion(version string) error {
	if !canonicalVersionPattern.MatchString(version) {
		return fmt.Errorf("release version %q is not canonical (X.Y.Z)", version)
	}
	if versionLess(version, NativeHelperMinVersion) {
		return fmt.Errorf("release version %s predates the native Rill helper floor %s", version, NativeHelperMinVersion)
	}
	return nil
}

func versionLess(a, b string) bool {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		if len(as[i]) != len(bs[i]) {
			return len(as[i]) < len(bs[i])
		}
		if as[i] != bs[i] {
			return as[i] < bs[i]
		}
	}
	return false
}

// ValidateScriptFile rejects symlinks and non-regular files before executing
// a manager or installer script.
func ValidateScriptFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular non-symlink file", path)
	}
	return nil
}
