package rill

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func shaFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeBundle(t *testing.T, dir string, installer string) string {
	t.Helper()
	bundle := filepath.Join(dir, "bundle.tar.gz")
	f, err := os.Create(bundle)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	triple, err := tripleForArch(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"assets/zig/" + triple + "/bin/rill-xray-agent-install": "#!/bin/sh\nexit 0\n",
		"scripts/rill_xray_agent_install.sh":                    installer,
	}
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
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
	return bundle
}

func makePin(t *testing.T, bundle string, helperSHAOverride string) (string, string) {
	t.Helper()
	triple, err := tripleForArch(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	// Helper content is deterministic and known in makeBundle.
	helperSHA := sha256.Sum256([]byte("#!/bin/sh\nexit 0\n"))
	helperHex := hex.EncodeToString(helperSHA[:])
	if helperSHAOverride != "" {
		helperHex = helperSHAOverride
	}
	b, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundleSum := sha256.Sum256(b)
	digest := sha256.Sum256([]byte("canonical"))
	pin := map[string]any{
		"schemaVersion":   2,
		"bundleSha256":    hex.EncodeToString(bundleSum[:]),
		"canonicalCommit": "testcommit",
		"canonicalDigest": hex.EncodeToString(digest[:]),
		"nativeHelpers": map[string]any{
			triple: map[string]any{"asset": "rill-xray-agent-install-" + triple, "sha256": helperHex},
		},
	}
	pinPath := filepath.Join(filepath.Dir(bundle), "PIN.json")
	body, _ := json.Marshal(pin)
	if err := os.WriteFile(pinPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return pinPath, hex.EncodeToString(bundleSum[:])
}

const fakeInstaller = `#!/bin/sh
set -eu
D="${DESTDIR:-}"
mkdir -p "$D/opt/rill-xray-agent/bin" "$D/etc/rill-xray-agent"
printf '#!/bin/sh\nexit 0\n' > "$D/opt/rill-xray-agent/bin/rill-xray-agent"
chmod 755 "$D/opt/rill-xray-agent/bin/rill-xray-agent"
printf '{"mode":"normal","version":"test"}\n' > "$D/etc/rill-xray-agent/config.json"
`

func TestInstallVerifiesPinAndSanitizesEnv(t *testing.T) {
	dir := t.TempDir()
	bundle := makeBundle(t, dir, fakeInstaller)
	pinPath, bundleSHA := makePin(t, bundle, "")
	root := t.TempDir()

	t.Setenv("RILL_XRAY_AGENT_BUNDLE", "/evil/bundle")
	t.Setenv("IDLELEO_RILL_HELPER", "/evil/helper")
	t.Setenv("DESTDIR", "/evil/dest")
	rep, err := Install(context.Background(), InstallOptions{
		Root: root, Bundle: bundle, BundleSHA256: bundleSHA, PinPath: pinPath, Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if rep.BundleSHA256 != bundleSHA || rep.HelperSHA256 == "" {
		t.Fatalf("report incomplete: %+v", rep)
	}
	if !Installed(root) {
		t.Fatal("installed binary missing after install")
	}
	if _, err := os.Stat("/evil/dest"); err == nil {
		t.Fatal("sanitized environment leaked DESTDIR override")
	}
	// Already installed requires --upgrade.
	if _, err := Install(context.Background(), InstallOptions{Root: root, Bundle: bundle, PinPath: pinPath}); err == nil {
		t.Fatal("second install without --upgrade must fail")
	}
	if _, err := Install(context.Background(), InstallOptions{Root: root, Bundle: bundle, PinPath: pinPath, Upgrade: true}); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
}

func TestInstallRejectsTamperedBundleAndHelperAndConflictingSHA(t *testing.T) {
	dir := t.TempDir()
	bundle := makeBundle(t, dir, fakeInstaller)
	pinPath, bundleSHA := makePin(t, bundle, "")
	root := t.TempDir()
	if _, err := Install(context.Background(), InstallOptions{Root: root, Bundle: bundle, BundleSHA256: strings.Repeat("a", 64), PinPath: pinPath}); err == nil {
		t.Fatal("conflicting --bundle-sha256 must be rejected")
	}
	// Tamper bundle bytes after pin creation.
	f, err := os.OpenFile(bundle, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("x"))
	_ = f.Close()
	if _, err := Install(context.Background(), InstallOptions{Root: root, Bundle: bundle, PinPath: pinPath}); err == nil || !strings.Contains(err.Error(), "does not match canonical pin") {
		t.Fatalf("tampered bundle error=%v", err)
	}
	// Helper mismatch: rebuild valid bundle but pin wrong helper hash.
	bundle2 := makeBundle(t, t.TempDir(), fakeInstaller)
	pinBad, _ := makePin(t, bundle2, strings.Repeat("b", 64))
	if _, err := Install(context.Background(), InstallOptions{Root: root, Bundle: bundle2, PinPath: pinBad}); err == nil || !strings.Contains(err.Error(), "helper sha256") {
		t.Fatalf("helper mismatch error=%v", err)
	}
	_ = bundleSHA
}

func TestUninstallTwoPhaseAndPurge(t *testing.T) {
	dir := t.TempDir()
	bundle := makeBundle(t, dir, fakeInstaller)
	pinPath, _ := makePin(t, bundle, "")
	root := t.TempDir()
	if _, err := Install(context.Background(), InstallOptions{Root: root, Bundle: bundle, PinPath: pinPath}); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, ConfigRel)
	before, _ := os.ReadFile(cfgPath)
	var cfg map[string]any
	_ = json.Unmarshal(before, &cfg)
	if cfg["mode"] != "normal" {
		t.Fatalf("fixture config mode=%v", cfg["mode"])
	}
	prep, ok, err := PrepareUninstall(root)
	if err != nil || !ok || prep.PreviousMode != "normal" {
		t.Fatalf("prepare: ok=%t err=%v rep=%+v", ok, err, prep)
	}
	after, _ := os.ReadFile(cfgPath)
	cfg = map[string]any{}
	_ = json.Unmarshal(after, &cfg)
	if cfg["mode"] != "observe-only" {
		t.Fatalf("prepare did not freeze to observe-only: %v", cfg["mode"])
	}
	intent, err := LoadIntent(root)
	if err != nil || len(intent.Phases) != 1 || intent.Phases[0] != "prepared" {
		t.Fatalf("intent=%+v err=%v", intent, err)
	}
	rep, err := CommitUninstall(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if Installed(root) {
		t.Fatal("binary survived uninstall")
	}
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("non-purge uninstall removed config: %v", err)
	}
	if len(rep.Phases) != 2 || rep.Phases[1] != "committed" {
		t.Fatalf("phases=%v", rep.Phases)
	}
	// Purge removes configuration too.
	if _, err := CommitUninstall(root, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/rill-xray-agent")); !os.IsNotExist(err) {
		t.Fatalf("purge kept config: %v", err)
	}
	// Absent install is a clean no-op.
	if _, present, err := PrepareUninstall(root); err != nil || present {
		t.Fatalf("absent prepare: present=%t err=%v", present, err)
	}
}

func TestPrepareUninstallFailsClosedOnCorruptConfig(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, ConfigRel)
	if err := os.MkdirAll(filepath.Dir(cfg), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("{not-json"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PrepareUninstall(root); err == nil {
		t.Fatal("corrupt config must abort uninstall before mutation")
	}
	if _, err := os.Stat(filepath.Join(root, IntentRel)); !os.IsNotExist(err) {
		t.Fatalf("failed prepare wrote intent: %v", err)
	}
}

func TestRillMLDelegatesToInstalledBinary(t *testing.T) {
	root := t.TempDir()
	cli := filepath.Join(root, BinaryRel)
	if err := os.MkdirAll(filepath.Dir(cli), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho '{\"ok\":true,\"argv\":\"'\"$*\"'\"}'\n"
	if err := os.WriteFile(cli, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := RillML(context.Background(), root, "status")
	if err != nil {
		t.Fatalf("rillml status: %v", err)
	}
	if !strings.Contains(string(out), "rillml status") {
		t.Fatalf("unexpected output: %s", out)
	}
	if _, err := RillML(context.Background(), root, "bogus"); err == nil {
		t.Fatal("unknown RillML action must fail")
	}
}
