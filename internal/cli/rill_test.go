package cli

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
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/rill"
)

func rillSandboxRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func runRillCLI(t *testing.T, root string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	full := append([]string{"--root", root, "--lang", "en", "rill"}, args...)
	code := Run(context.Background(), full, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	return code, out.String(), errOut.String()
}

func seedRillStaticTree(t *testing.T, root, manageScript string) string {
	t.Helper()
	required := []string{
		"etc/rill-xray-agent/scripts/rill_xray_agent_manager.sh",
		"opt/rill-xray-agent/bin/rill-xray-agent",
		"opt/rill-xray-agent/bin/rill-xray-agent-runtime",
		"opt/rill-xray-agent/bin/rill-xray-agent-agent",
		"opt/rill-xray-agent/bin/rill-xray-agent-auto-evaluate",
		"opt/rill-xray-agent/bin/rill-xray-agent-manage",
		"etc/systemd/system/rill-xray-agent-runtime.service",
		"etc/systemd/system/rill-xray-agent-agent.service",
		"etc/systemd/system/rill-xray-agent-apply.path",
		"etc/systemd/system/rill-xray-agent-apply.service",
		"etc/systemd/system/rill-xray-agent-auto-evaluate.path",
		"etc/systemd/system/rill-xray-agent-auto-evaluate.service",
		"opt/rill-xray-agent/share/release-capabilities.json",
	}
	for _, rel := range required {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		body := "stub\n"
		mode := os.FileMode(0o644)
		switch rel {
		case "etc/rill-xray-agent/scripts/rill_xray_agent_manager.sh":
			body = "#!/bin/sh\nexit 0\n"
		case "opt/rill-xray-agent/bin/rill-xray-agent-manage":
			body, mode = manageScript, 0o755
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "var", "spool", "rill-xray-agent-apply"), 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "opt", "rill-xray-agent", "bin", "rill-xray-agent-manage")
}

func TestRillManagerArgsMapsVerifyToLiveVerify(t *testing.T) {
	got := rillManagerArgs("verify", nil)
	if len(got) != 1 || got[0] != "verify-live" {
		t.Fatalf("rillManagerArgs(verify) = %v, want [verify-live]", got)
	}
}

func TestRillManagerSubcommandsForwardToNativeManager(t *testing.T) {
	root := rillSandboxRoot(t)
	logPath := filepath.Join(root, "manager.log")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
printf '{"ok":true,"args":"%%s"}\n' "$*"
`, logPath)
	_ = seedRillStaticTree(t, root, script)

	readOnly := [][]string{
		{"verify"},
		{"diagnose"},
		{"timeline"},
		{"auto", "status"},
	}
	for _, args := range readOnly {
		code, out, errOut := runRillCLI(t, root, append(args, "--json")...)
		if code != 0 {
			t.Fatalf("%v code=%d out=%s err=%s", args, code, out, errOut)
		}
		if !strings.Contains(out, `"ok":true`) && !strings.Contains(out, `"ok": true`) {
			t.Fatalf("%v did not forward manager JSON: %s", args, out)
		}
	}

	mutations := [][]string{
		{"mode", "observe-only"},
		{"mode", "normal"},
		{"mode", "safe-disabled"},
		{"route-stage", "observe"},
		{"route-stage", "assist"},
		{"route-stage", "auto"},
		{"auto", "confirm"},
		{"auto", "revoke"},
		{"fuse-ack"},
	}
	for _, args := range mutations {
		code, out, errOut := runRillCLI(t, root, args...)
		if code != 0 {
			t.Fatalf("%v code=%d out=%s err=%s", args, code, out, errOut)
		}
		if !strings.Contains(out, `"ok":true`) && !strings.Contains(out, "args=") {
			// Non-JSON manager output is forwarded verbatim.
			t.Fatalf("%v output = %q", args, out)
		}
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	wantLines := []string{
		"verify-live",
		"runtime-forward diagnose",
		"runtime-forward timeline",
		"auto-status",
		"apply-mode observe-only",
		"apply-mode normal",
		"apply-mode safe-disabled",
		"route-stage observe",
		"route-stage assist",
		"route-stage auto",
		"auto-confirm",
		"auto-revoke",
		"fuse-ack",
	}
	gotLines := strings.Split(strings.TrimSpace(string(logged)), "\n")
	if len(gotLines) != len(wantLines) {
		t.Fatalf("manager calls = %v, want %v", gotLines, wantLines)
	}
	for i := range wantLines {
		if gotLines[i] != wantLines[i] {
			t.Fatalf("manager call %d = %q, want %q", i, gotLines[i], wantLines[i])
		}
	}

	// Invalid positional values and unknown flags are usage errors and must not
	// invoke the manager.
	for _, args := range [][]string{
		{"mode", "bogus"},
		{"route-stage", "bogus"},
		{"auto", "bogus"},
		{"mode", "normal", "--bogus"},
		{"verify", "--bogus"},
	} {
		before, _ := os.ReadFile(logPath)
		code, _, errOut := runRillCLI(t, root, args...)
		if code != 2 {
			t.Fatalf("%v code=%d err=%s, want 2", args, code, errOut)
		}
		after, _ := os.ReadFile(logPath)
		if !bytes.Equal(before, after) {
			t.Fatalf("%v invoked the manager despite the usage error", args)
		}
	}
}

func TestRillMutationRequiresSandboxMarkerAndManagerPresence(t *testing.T) {
	root := t.TempDir() // no sandbox marker
	manageDir := filepath.Join(root, "opt", "rill-xray-agent", "bin")
	if err := os.MkdirAll(manageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(manageDir, "rill-xray-agent-manage"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runRillCLI(t, root, "mode", "normal"); code == 0 {
		t.Fatalf("mode without sandbox marker succeeded: %s", errOut)
	}

	// Read-only commands still work without a marker or with no manager? A
	// missing manager is an explicit exit 6, never a silent success.
	empty := rillSandboxRoot(t)
	if code, _, errOut := runRillCLI(t, empty, "verify"); code != 6 {
		t.Fatalf("missing manager code=%d err=%s, want 6", code, errOut)
	}
	if code, _, _ := runRillCLI(t, empty); code != 2 {
		t.Fatalf("rill without subcommand code=%d, want 2", code)
	}
}

func buildFakeRillBundle(t *testing.T, root string) (bundle, bundleSHA, helperSHA string) {
	t.Helper()
	triple, _, ok := rill.HostTriple()
	if !ok {
		t.Skip("unsupported test architecture")
	}
	installer := fmt.Sprintf(`#!/bin/sh
printf 'installer %%s\n' "$*" >> %q
if [ -n "${DESTDIR:-}" ] && [ -f "$DESTDIR/fail-install" ]; then
  echo "simulated installer failure" >&2
  exit 9
fi
mkdir -p "$DESTDIR/opt/rill-xray-agent/bin"
printf '#!/bin/sh\n' > "$DESTDIR/opt/rill-xray-agent/bin/rill-xray-agent"
chmod 755 "$DESTDIR/opt/rill-xray-agent/bin/rill-xray-agent"
`, filepath.Join(root, "install.log"))
	helper := fmt.Sprintf(`#!/bin/sh
printf 'helper %%s\n' "$*" >> %q
if [ "$1" != "bundle" ]; then exit 64; fi
shift
tree=""
while [ $# -gt 0 ]; do
  case "$1" in
    --extract) shift; tree="$1" ;;
    --file|--sha256) shift ;;
  esac
  shift
done
[ -n "$tree" ] || exit 64
mkdir -p "$tree/scripts"
cat > "$tree/scripts/rill_xray_agent_install.sh" <<'EOS'
%s
EOS
chmod 755 "$tree/scripts/rill_xray_agent_install.sh"
`, filepath.Join(root, "helper.log"), installer)
	// Embed the installer script safely with a quoted heredoc; the installer
	// references absolute paths only and contains no EOS delimiter.
	bundle = filepath.Join(root, "bundle.tar.gz")
	f, err := os.Create(bundle)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	member := rill.HelperMember(triple)
	body := []byte(helper)
	if err := tw.WriteHeader(&tar.Header{Name: member, Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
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
	bundleRaw, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bs := sha256.Sum256(bundleRaw)
	hs := sha256.Sum256(body)
	return bundle, hex.EncodeToString(bs[:]), hex.EncodeToString(hs[:])
}

func writeRillPin(t *testing.T, root, bundleSHA, helperSHA string) string {
	t.Helper()
	triple, asset, _ := rill.HostTriple()
	raw, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"bundleSha256":  bundleSHA,
		"nativeHelpers": map[string]any{
			triple: map[string]string{"asset": asset, "sha256": helperSHA},
		},
	})
	path := filepath.Join(root, "pin.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRillInstallWithPinExtractsAndInstallsThenUpgrades(t *testing.T) {
	root := rillSandboxRoot(t)
	bundle, bundleSHA, helperSHA := buildFakeRillBundle(t, root)
	pin := writeRillPin(t, root, bundleSHA, helperSHA)

	if code, _, _ := runRillCLI(t, root, "install", "--bundle", bundle, "--pin", pin); code != 1 {
		t.Fatalf("install without --yes code=%d, want 1", code)
	}
	code, out, errOut := runRillCLI(t, root, "install", "--bundle", bundle, "--pin", pin, "--yes", "--json")
	if code != 0 {
		t.Fatalf("install code=%d out=%s err=%s", code, out, errOut)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("report is not JSON: %v\n%s", err, out)
	}
	if report["state"] != "installed" || report["upgrade"] != false || report["bundleSha256"] != bundleSHA || report["helperSha256"] != helperSHA {
		t.Fatalf("report = %v", report)
	}
	installLog, err := os.ReadFile(filepath.Join(root, "install.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(installLog)) != "installer" {
		t.Fatalf("first install args = %q, want no --upgrade", string(installLog))
	}
	helperLog, err := os.ReadFile(filepath.Join(root, "helper.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(helperLog), "bundle --file "+bundle+" --sha256 "+bundleSHA+" --extract ") {
		t.Fatalf("helper invocation = %q", string(helperLog))
	}

	// A second run sees the installed binary and switches to the transactional
	// upgrade path.
	code, out, errOut = runRillCLI(t, root, "install", "--bundle", bundle, "--pin", pin, "--yes", "--json")
	if code != 0 {
		t.Fatalf("upgrade code=%d out=%s err=%s", code, out, errOut)
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report["upgrade"] != true {
		t.Fatalf("second install did not select upgrade: %v", report)
	}
	installLog, _ = os.ReadFile(filepath.Join(root, "install.log"))
	if !strings.Contains(string(installLog), "installer --upgrade") {
		t.Fatalf("upgrade args = %q", string(installLog))
	}

	// Trust failures stop before the helper or installer runs.
	badPin := writeRillPin(t, root, strings.Repeat("0", 64), helperSHA)
	before, _ := os.ReadFile(filepath.Join(root, "helper.log"))
	code, _, errOut = runRillCLI(t, root, "install", "--bundle", bundle, "--pin", badPin, "--yes")
	if code != 8 || !strings.Contains(errOut, "trust check failed") {
		t.Fatalf("bad pin code=%d err=%s, want 8", code, errOut)
	}
	after, _ := os.ReadFile(filepath.Join(root, "helper.log"))
	if !bytes.Equal(before, after) {
		t.Fatal("helper ran despite a bad bundle digest")
	}
	// Harness flag: the installer failure propagates as exit 8 and leaves no
	// success report.
	pin = writeRillPin(t, root, bundleSHA, helperSHA)
	if err := os.WriteFile(filepath.Join(root, "fail-install"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runRillCLI(t, root, "install", "--bundle", bundle, "--pin", pin, "--yes")
	if code != 8 || !strings.Contains(errOut, "simulated installer failure") {
		t.Fatalf("failing installer code=%d err=%s", code, errOut)
	}
}

func TestRillInstallReleaseChannelDownloadsVerifiesAndRejectsTamper(t *testing.T) {
	root := rillSandboxRoot(t)
	bundle, bundleSHA, helperSHA := buildFakeRillBundle(t, root)
	bundleRaw, _ := os.ReadFile(bundle)
	triple, asset, _ := rill.HostTriple()
	var helperRaw []byte
	// Extract the helper body from the bundle to serve it as a release asset.
	{
		dir := t.TempDir()
		helperPath := filepath.Join(dir, "helper")
		if err := rill.ExtractHelper(bundle, triple, helperPath); err != nil {
			t.Fatal(err)
		}
		helperRaw, _ = os.ReadFile(helperPath)
	}
	sums := fmt.Sprintf("%s  rill-xray-agent-xray-bundle.tar.gz\n%s  %s\n", bundleSHA, helperSHA, asset)
	tamper := false
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(t.TempDir(), "release-test-pub.pem")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDLELEO_RELEASE_PUBKEY_FILE", pubPath)
	signSums := func(body string) string {
		return "ed25519:" + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(body)))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := sums
		if tamper {
			body = strings.Repeat("0", 64) + "  rill-xray-agent-xray-bundle.tar.gz\n" + helperSHA + "  " + asset + "\n"
		}
		switch r.URL.Path {
		case "/SHA256SUMS":
			_, _ = w.Write([]byte(body))
		case "/SHA256SUMS.sig":
			_, _ = w.Write([]byte(signSums(body)))
		case "/rill-xray-agent-xray-bundle.tar.gz":
			_, _ = w.Write(bundleRaw)
		case "/" + asset:
			_, _ = w.Write(helperRaw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	code, out, errOut := runRillCLI(t, root, "install", "--release-version", "3.3.7", "--release-base-url", srv.URL, "--yes", "--json")
	if code != 0 {
		t.Fatalf("release install code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, `"release":"3.3.7"`) && !strings.Contains(out, `"release": "3.3.7"`) {
		t.Fatalf("report missing release version: %s", out)
	}
	// Legacy versions are refused by the native-helper floor.
	if code, _, _ := runRillCLI(t, root, "install", "--release-version", "3.3.6", "--release-base-url", srv.URL, "--yes"); code != 8 {
		t.Fatalf("legacy release version code=%d, want 8", code)
	}
	tamper = true
	if code, _, errOut := runRillCLI(t, root, "install", "--release-version", "3.3.7", "--release-base-url", srv.URL, "--yes"); code != 8 || !strings.Contains(errOut, "mismatch") {
		t.Fatalf("tampered release code=%d err=%s, want 8 mismatch", code, errOut)
	}
}

func TestRillUninstallAbsentNoopConfirmAndPurge(t *testing.T) {
	root := rillSandboxRoot(t)
	// Absent: no-op success even without --yes.
	code, out, errOut := runRillCLI(t, root, "uninstall", "--json")
	if code != 0 || !strings.Contains(out, `"installed": false`) && !strings.Contains(out, `"installed":false`) {
		t.Fatalf("absent uninstall code=%d out=%s err=%s", code, out, errOut)
	}
	// Installed: create config and fake uninstall script.
	if err := os.MkdirAll(filepath.Join(root, "etc", "rill-xray-agent", "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "rill-xray-agent", "config.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`#!/bin/sh
printf 'uninstall %%s DESTDIR=%%s\n' "$*" "${DESTDIR:-}" >> %q
if [ -f "$DESTDIR/fail-uninstall" ]; then exit 7; fi
`, filepath.Join(root, "uninstall.log"))
	scriptPath := filepath.Join(root, "etc", "rill-xray-agent", "scripts", "rill_xray_agent_uninstall.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runRillCLI(t, root, "uninstall"); code != 1 {
		t.Fatalf("uninstall without --yes code=%d, want 1", code)
	}
	code, out, errOut = runRillCLI(t, root, "uninstall", "--yes", "--json")
	if code != 0 {
		t.Fatalf("uninstall code=%d out=%s err=%s", code, out, errOut)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report["installed"] != true || report["purged"] != false {
		t.Fatalf("uninstall report = %v", report)
	}
	code, _, errOut = runRillCLI(t, root, "uninstall", "--yes", "--purge")
	if code != 0 {
		t.Fatalf("purge uninstall code=%d err=%s", code, errOut)
	}
	logged, _ := os.ReadFile(filepath.Join(root, "uninstall.log"))
	if !strings.Contains(string(logged), "uninstall  DESTDIR="+root) || !strings.Contains(string(logged), "uninstall --purge DESTDIR="+root) {
		t.Fatalf("uninstall invocations = %q", string(logged))
	}
	if err := os.WriteFile(filepath.Join(root, "fail-uninstall"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runRillCLI(t, root, "uninstall", "--yes"); code != 8 {
		t.Fatalf("failing uninstall code=%d err=%s, want 8", code, errOut)
	}
	// Installed without the purge script fails closed.
	_ = os.Remove(scriptPath)
	if code, _, _ := runRillCLI(t, root, "uninstall", "--yes"); code != 6 {
		t.Fatalf("missing uninstall script code=%d, want 6", code)
	}
}

func TestRillStaticVerifyRequiresCompleteTree(t *testing.T) {
	root := rillSandboxRoot(t)
	manageDir := filepath.Join(root, "opt", "rill-xray-agent", "bin")
	if err := os.MkdirAll(manageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(manageDir, "rill-xray-agent-manage"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runRillCLI(t, root, "verify-static")
	if code != 8 {
		t.Fatalf("incomplete static tree code=%d err=%s, want 8", code, errOut)
	}
	if !strings.Contains(errOut, "missing required Rill file") {
		t.Fatalf("missing static tree error = %q", errOut)
	}

	_ = seedRillStaticTree(t, root, "#!/bin/sh\nexit 0\n")
	code, out, errOut := runRillCLI(t, root, "verify-static")
	if code != 0 {
		t.Fatalf("complete static tree code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "mode=static") || !strings.Contains(out, "status=ok") {
		t.Fatalf("static verify output = %q", out)
	}
}
