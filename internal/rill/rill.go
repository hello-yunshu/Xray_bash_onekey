// Package rill implements the Go-side Rill Xray Agent installer, trust-root
// verification and two-phase uninstall protocol. It mirrors the Bash host
// integration without copying private agent content into the manager.
package rill

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	PinRel      = "repository_files/rill_integration/RILL_CANONICAL_PIN.json"
	BundleRel   = "assets/rill-xray-agent-xray-bundle.tar.gz"
	ConfigRel   = "etc/rill-xray-agent/config.json"
	ManagerRel  = "etc/rill-xray-agent/scripts/rill_xray_agent_manager.sh"
	BinaryRel   = "opt/rill-xray-agent/bin/rill-xray-agent"
	IntentRel   = "var/lib/rill-xray-agent-runtime/uninstall.intent.json"
	ManifestRel = "etc/rill-xray-agent/implementation.json"
)

// NativeHelper mirrors one pin entry.
type NativeHelper struct {
	Asset  string `json:"asset"`
	SHA256 string `json:"sha256"`
}

// Pin is the canonical RILL_CANONICAL_PIN.json contract.
type Pin struct {
	BundleSHA256    string                  `json:"bundleSha256"`
	CanonicalCommit string                  `json:"canonicalCommit"`
	CanonicalDigest string                  `json:"canonicalDigest"`
	NativeHelpers   map[string]NativeHelper `json:"nativeHelpers"`
	SchemaVersion   int                     `json:"schemaVersion"`
}

// Report is the install/uninstall JSON contract.
type Report struct {
	SchemaVersion  int      `json:"schemaVersion"`
	Status         string   `json:"status"`
	Root           string   `json:"root,omitempty"`
	BundleSHA256   string   `json:"bundleSha256,omitempty"`
	HelperSHA256   string   `json:"helperSha256,omitempty"`
	Canonical      string   `json:"canonicalCommit,omitempty"`
	Upgrade        bool     `json:"upgrade,omitempty"`
	Phases         []string `json:"phases,omitempty"`
	PreviousMode   string   `json:"previousMode,omitempty"`
	Removed        []string `json:"removed,omitempty"`
	IntentPath     string   `json:"intentPath,omitempty"`
	AlreadyPresent bool     `json:"alreadyPresent,omitempty"`
}

// Intent is the durable uninstall ledger mirrored from Bash.
type Intent struct {
	SchemaVersion int      `json:"schemaVersion"`
	Phases        []string `json:"phases"`
	PreviousMode  string   `json:"previousMode,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	UpdatedAt     string   `json:"updatedAt"`
}

// LoadPin parses and validates a canonical pin.
func LoadPin(path string) (Pin, error) {
	var pin Pin
	b, err := os.ReadFile(path)
	if err != nil {
		return pin, fmt.Errorf("read canonical pin: %w", err)
	}
	if err := json.Unmarshal(b, &pin); err != nil {
		return pin, fmt.Errorf("canonical pin is not valid JSON: %w", err)
	}
	if pin.SchemaVersion != 2 {
		return pin, fmt.Errorf("unsupported canonical pin schema %d", pin.SchemaVersion)
	}
	if !sha256Hex(pin.BundleSHA256) {
		return pin, errors.New("canonical pin bundleSha256 is malformed")
	}
	if pin.CanonicalCommit == "" || !sha256Hex(pin.CanonicalDigest) {
		return pin, errors.New("canonical pin is missing commit/digest")
	}
	for triple, helper := range pin.NativeHelpers {
		if helper.Asset == "" || !sha256Hex(helper.SHA256) {
			return pin, fmt.Errorf("canonical pin helper %s is malformed", triple)
		}
	}
	return pin, nil
}

func sha256Hex(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// FindKitRoot walks upward from start looking for the canonical pin.
func FindKitRoot(start string) string {
	dir, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for {
		if st, err := os.Stat(filepath.Join(dir, PinRel)); err == nil && st.Mode().IsRegular() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func tripleForArch(arch string) (string, error) {
	switch arch {
	case "amd64":
		return "x86_64-linux-musl", nil
	case "arm64":
		return "aarch64-linux-musl", nil
	case "arm":
		return "arm-linux-musleabihf", nil
	default:
		return "", fmt.Errorf("architecture %s is outside the native payload contract", arch)
	}
}

// InstallOptions controls a pinned Rill install/upgrade.
type InstallOptions struct {
	Root         string
	Bundle       string
	BundleSHA256 string
	PinPath      string
	ReleaseBase  string
	Version      string
	Upgrade      bool
	ContainerAck bool
	HTTPClient   *http.Client
	KitRoot      string
	Timeout      time.Duration
}

// Install verifies the canonical pin, bundle digest and native helper digest,
// extracts the bundle into a private temp tree and runs the bundled installer
// with a sanitized environment. Environment variables can never override the
// pinned bundle/helper (W15).
func Install(ctx context.Context, opts InstallOptions) (Report, error) {
	rep := Report{SchemaVersion: 1, Status: "installed"}
	if opts.Root == "" {
		opts.Root = "/"
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return rep, err
	}
	rep.Root = root
	if root == "/" && os.Geteuid() != 0 && !opts.ContainerAck {
		return rep, errors.New("Rill install on the real root requires root")
	}
	if opts.Timeout == 0 {
		opts.Timeout = 20 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	kit := opts.KitRoot
	if kit == "" {
		kit = FindKitRoot(mustCwd())
	}
	pinPath := opts.PinPath
	if pinPath == "" && kit != "" {
		pinPath = filepath.Join(kit, PinRel)
	}
	if pinPath == "" {
		return rep, errors.New("canonical Rill pin is required; pass --pin (no trust root available)")
	}
	pin, err := LoadPin(pinPath)
	if err != nil {
		return rep, err
	}
	rep.Canonical = pin.CanonicalCommit
	if opts.BundleSHA256 != "" && !strings.EqualFold(opts.BundleSHA256, pin.BundleSHA256) {
		return rep, fmt.Errorf("--bundle-sha256 %s conflicts with canonical pin %s", opts.BundleSHA256, pin.BundleSHA256)
	}
	triple, err := tripleForArch(runtime.GOARCH)
	if err != nil {
		return rep, err
	}
	helperPin, ok := pin.NativeHelpers[triple]
	if !ok {
		return rep, fmt.Errorf("canonical pin has no helper for %s", triple)
	}

	bundle := opts.Bundle
	if bundle == "" {
		for _, candidate := range []string{
			filepath.Join(kit, BundleRel),
			filepath.Join(filepath.Dir(pinPath), "..", "..", BundleRel),
		} {
			if kit == "" && candidate == filepath.Join("", BundleRel) {
				continue
			}
			if st, statErr := os.Stat(candidate); statErr == nil && st.Mode().IsRegular() {
				bundle = candidate
				break
			}
		}
	}
	tmpDir, err := os.MkdirTemp("", "idleleo-rill-*")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(tmpDir)
	if bundle == "" {
		if opts.ReleaseBase == "" {
			return rep, errors.New("local Rill bundle missing; pass --bundle or configure --release-base (no implicit online fallback)")
		}
		url := strings.TrimRight(opts.ReleaseBase, "/")
		if opts.Version != "" {
			url += "/" + strings.Trim(opts.Version, "/")
		}
		url += "/rill-xray-agent-xray-bundle.tar.gz"
		downloaded := filepath.Join(tmpDir, "bundle.tar.gz")
		if err := downloadFile(ctx, opts.HTTPClient, url, downloaded, 1<<30); err != nil {
			return rep, fmt.Errorf("download Rill bundle: %w", err)
		}
		bundle = downloaded
	}
	actualBundle, _, err := fileSHA256(bundle)
	if err != nil {
		return rep, fmt.Errorf("hash Rill bundle: %w", err)
	}
	if !strings.EqualFold(actualBundle, pin.BundleSHA256) {
		return rep, fmt.Errorf("Rill bundle sha256 %s does not match canonical pin %s", actualBundle, pin.BundleSHA256)
	}
	rep.BundleSHA256 = actualBundle

	extractDir := filepath.Join(tmpDir, "bundle")
	if err := extractTarGz(bundle, extractDir); err != nil {
		return rep, fmt.Errorf("extract Rill bundle: %w", err)
	}
	helperRel := filepath.Join("assets", "zig", triple, "bin", "rill-xray-agent-install")
	helper := filepath.Join(extractDir, helperRel)
	actualHelper, _, err := fileSHA256(helper)
	if err != nil {
		return rep, fmt.Errorf("native helper missing from bundle: %w", err)
	}
	if !strings.EqualFold(actualHelper, helperPin.SHA256) {
		return rep, fmt.Errorf("native helper sha256 %s does not match canonical pin %s", actualHelper, helperPin.SHA256)
	}
	rep.HelperSHA256 = actualHelper
	if err := os.Chmod(helper, 0o755); err != nil {
		return rep, err
	}

	installed := Installed(root)
	upgrade := opts.Upgrade
	if installed && !upgrade {
		return rep, errors.New("Rill is already installed; use --upgrade to replace it")
	}
	if upgrade && !installed {
		return rep, errors.New("--upgrade requires an existing Rill installation")
	}
	rep.Upgrade = upgrade

	script := filepath.Join(extractDir, "scripts", "rill_xray_agent_install.sh")
	if st, err := os.Stat(script); err != nil || st.Mode().IsRegular() == false {
		return rep, errors.New("Rill bundle is missing scripts/rill_xray_agent_install.sh")
	}
	args := []string{script}
	if upgrade {
		args = append(args, "--upgrade")
	}
	cmd := exec.CommandContext(ctx, "bash", args...)
	cmd.Dir = extractDir
	env := sanitizedEnv()
	if root != "/" {
		env = append(env, "DESTDIR="+root)
	}
	env = append(env, "RILL_XRAY_AGENT_INSTALL_HELPER="+helper)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return rep, fmt.Errorf("Rill installer failed: %w: %s", err, lastLines(string(out), 12))
	}
	if !Installed(root) {
		return rep, errors.New("Rill installer reported success but no installation is present")
	}
	return rep, nil
}

func mustCwd() string {
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}

// sanitizedEnv removes all Rill/Idleleo override variables so an operator
// environment cannot swap the verified bundle/helper (W15).
func sanitizedEnv() []string {
	out := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "RILL_") || strings.HasPrefix(upper, "IDLELEO_RILL_") || upper == "DESTDIR" {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func downloadFile(ctx context.Context, client *http.Client, url, dest string, limit int64) error {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, limit+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > limit {
		return errors.New("download exceeds size limit")
	}
	return nil
}

func extractTarGz(archive, dest string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return err
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		clean := filepath.Clean(filepath.FromSlash(hdr.Name))
		if clean == "." || filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
			return fmt.Errorf("bundle entry escapes extraction root: %q", hdr.Name)
		}
		target := filepath.Join(dest, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			total += hdr.Size
			if total > 1<<30 {
				return errors.New("Rill bundle expands beyond 1 GiB")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0o755
			if mode == 0 {
				mode = 0o600
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("bundle entry has unsupported type %d: %q", hdr.Typeflag, hdr.Name)
		}
	}
}

// Installed reports whether the Rill payload binary is executable.
func Installed(root string) bool {
	st, err := os.Stat(filepath.Join(root, BinaryRel))
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

func rooted(root, rel string) string {
	return filepath.Join(root, filepath.FromSlash(rel))
}

func writeAtomic(path string, body []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rill-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// PrepareUninstall is phase 1: freeze the agent in observe-only and persist a
// durable prepared intent. It never deletes anything and fails closed (W11).
func PrepareUninstall(root string) (Report, bool, error) {
	rep := Report{SchemaVersion: 1, Status: "prepared", Root: root}
	cfgPath := rooted(root, ConfigRel)
	raw, err := os.ReadFile(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		rep.Status = "absent"
		return rep, false, nil
	}
	if err != nil {
		return rep, false, fmt.Errorf("read Rill config: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return rep, false, fmt.Errorf("Rill config is not valid JSON: %w", err)
	}
	prev, _ := doc["mode"].(string)
	rep.PreviousMode = prev
	doc["mode"] = "observe-only"
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return rep, false, err
	}
	body = append(body, '\n')
	if err := writeAtomic(cfgPath, body, 0o640); err != nil {
		return rep, false, fmt.Errorf("freeze Rill in observe-only: %w", err)
	}
	intentCompany := Intent{
		SchemaVersion: 1, Phases: []string{"prepared"}, PreviousMode: prev,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	intentBody, _ := json.MarshalIndent(intentCompany, "", "  ")
	intentPath := rooted(root, IntentRel)
	if err := writeAtomic(intentPath, append(intentBody, '\n'), 0o640); err != nil {
		// Restore the prior config so a failed prepare leaves no half state.
		_ = writeAtomic(cfgPath, raw, 0o640)
		return rep, false, fmt.Errorf("persist Rill uninstall intent: %w", err)
	}
	rep.Phases = intentCompany.Phases
	rep.IntentPath = intentPath
	return rep, true, nil
}

// AbortUninstall records an aborted phase best-effort while preserving data.
func AbortUninstall(root, reason string) {
	intent, _ := LoadIntent(root)
	intent.SchemaVersion = 1
	intent.Phases = append(intent.Phases, "aborted")
	intent.Reason = reason
	intent.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	body, _ := json.MarshalIndent(intent, "", "  ")
	_ = writeAtomic(rooted(root, IntentRel), append(body, '\n'), 0o640)
}

// LoadIntent reads the durable uninstall intent.
func LoadIntent(root string) (Intent, error) {
	var intent Intent
	b, err := os.ReadFile(rooted(root, IntentRel))
	if err != nil {
		return intent, err
	}
	if err := json.Unmarshal(b, &intent); err != nil {
		return intent, err
	}
	return intent, nil
}

// CommitUninstall is phase 2: persist the committed marker BEFORE any purge,
// remove the Rill runtime and verify it is gone. Diagnostics/config stay unless
// purge is requested.
func CommitUninstall(root string, purge bool) (Report, error) {
	rep := Report{SchemaVersion: 1, Status: "committed", Root: root}
	intent, err := LoadIntent(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return rep, fmt.Errorf("read uninstall intent: %w", err)
	}
	intent.SchemaVersion = 1
	intent.Phases = append(intent.Phases, "committed")
	intent.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	body, _ := json.MarshalIndent(intent, "", "  ")
	intentPath := rooted(root, IntentRel)
	if err := writeAtomic(intentPath, append(body, '\n'), 0o640); err != nil {
		return rep, fmt.Errorf("persist committed intent: %w", err)
	}
	rep.Phases = intent.Phases
	rep.IntentPath = intentPath
	targets := []string{
		"opt/rill-xray-agent",
		"var/spool/rill-xray-agent-apply",
		"run/rill-xray-agent",
	}
	if purge {
		targets = append(targets,
			"etc/rill-xray-agent",
			"var/lib/rill-xray-agent-runtime",
			"var/lib/rill-xray-agent-root",
			"var/lib/rill-xray-agent-xray",
			"var/lib/rill-xray-agent-rillml",
		)
	}
	for _, rel := range targets {
		full := rooted(root, rel)
		if _, err := os.Lstat(full); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.RemoveAll(full); err != nil {
			if errors.Is(err, os.ErrPermission) && root != "/" {
				// Continue with remaining paths so the error is still reported.
			}
			return rep, fmt.Errorf("remove %s: %w", rel, err)
		}
		rep.Removed = append(rep.Removed, rel)
	}
	if purge {
		removeRillUnits(root, &rep)
	}
	if Installed(root) {
		return rep, errors.New("Rill binary is still present after uninstall")
	}
	return rep, nil
}

func removeRillUnits(root string, rep *Report) {
	unitDir := rooted(root, "etc/systemd/system")
	entries, err := os.ReadDir(unitDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "rill-xray-agent") {
			continue
		}
		full := filepath.Join(unitDir, name)
		if err := os.RemoveAll(full); err == nil {
			rep.Removed = append(rep.Removed, filepath.ToSlash(filepath.Join("etc/systemd/system", name)))
		}
	}
}

// SetMode delegates to the installed manager (authoritative four-party
// transaction); a missing manager fails closed rather than editing config.
func SetMode(ctx context.Context, root, mode string) (string, error) {
	script := rooted(root, ManagerRel)
	if _, err := os.Stat(script); err != nil {
		return "", fmt.Errorf("Rill manager is not installed: %w", err)
	}
	cmd := exec.CommandContext(ctx, "bash", script, "mode", mode)
	cmd.Env = managerEnv(root)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Manager runs a read-only or delegated manager verb.
func Manager(ctx context.Context, root, verb string, extra ...string) (string, error) {
	script := rooted(root, ManagerRel)
	if _, err := os.Stat(script); err != nil {
		return "", fmt.Errorf("Rill manager is not installed: %w", err)
	}
	args := append([]string{script, verb}, extra...)
	cmd := exec.CommandContext(ctx, "bash", args...)
	cmd.Env = managerEnv(root)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func managerEnv(root string) []string {
	env := os.Environ()
	if root != "/" {
		env = append(env, "DESTDIR="+root)
	}
	return env
}

// RillML invokes the installed native agent CLI's root-only rillml subcommand.
func RillML(ctx context.Context, root, action string) ([]byte, error) {
	cli := rooted(root, BinaryRel)
	if _, err := os.Stat(cli); err != nil {
		return nil, fmt.Errorf("Rill agent binary is not installed: %w", err)
	}
	args := []string{"--json", "--rillml-root", rooted(root, "var/lib/rill-xray-agent-rillml"), "rillml"}
	switch action {
	case "status":
		args = append(args, "status")
	case "install", "upgrade", "reinstall":
		args = append(args, action, "--probe", "lightweight")
	case "rollback":
		args = append(args, "rollback")
	default:
		return nil, fmt.Errorf("unsupported RillML action %q", action)
	}
	cmd := exec.CommandContext(ctx, cli, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("RillML %s failed: %w", action, err)
	}
	return out, nil
}
