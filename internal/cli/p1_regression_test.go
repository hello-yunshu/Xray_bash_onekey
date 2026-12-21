package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/acme"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestLegacyFlagAliasesTranslate(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"-1", "--domain", "example.com"}, []string{"xray", "install", "--mode", "tls", "--domain", "example.com"}},
		{[]string{"-2"}, []string{"xray", "install", "--mode", "reality"}},
		{[]string{"-3"}, []string{"xray", "install", "--mode", "none"}},
		{[]string{"--install-relay", "--target", "t"}, []string{"xray", "relay", "--target", "t"}},
		{[]string{"--root", "/tmp/r", "-cu"}, []string{"--root", "/tmp/r", "xray", "cert", "renew"}},
		{[]string{"-cau", "--domain", "example.com"}, []string{"xray", "cert", "auto-update", "--domain", "example.com"}},
		{[]string{"--stats-watch", "5"}, []string{"stats", "--watch", "--interval", "5"}},
		{[]string{"--stats-reset"}, []string{"stats", "reset"}},
		{[]string{"-x"}, []string{"update", "xray"}},
		{[]string{"-n"}, []string{"update", "nginx"}},
		{[]string{"--rill-agent-install"}, []string{"rill", "install"}},
		{[]string{"-u", "--yes"}, []string{"update", "apply", "--script", "--yes"}},
		{[]string{"-uu"}, []string{"xray", "config", "edit", "--uuid5"}},
		{[]string{"-xa"}, []string{"xray", "logs", "show", "--kind", "access", "--follow"}},
		{[]string{"--error-log"}, []string{"xray", "logs", "show", "--kind", "error", "--follow"}},
		{[]string{"-c"}, []string{"xray", "logs", "clean"}},
		{[]string{"-f"}, []string{"fail2ban", "install"}},
		{[]string{"--fail2ban-list"}, []string{"fail2ban", "banned"}},
		{[]string{"--fail2ban-unban", "sshd", "203.0.113.9"}, []string{"fail2ban", "unban", "--jail", "sshd", "--ip", "203.0.113.9"}},
		{[]string{"--fail2ban-trust-add", "sshd", "203.0.113.0/24"}, []string{"fail2ban", "trust", "add", "--jail", "sshd", "--ip", "203.0.113.0/24"}},
		{[]string{"--fail2ban-trust-del", "sshd", "203.0.113.0/24"}, []string{"fail2ban", "trust", "del", "--jail", "sshd", "--ip", "203.0.113.0/24"}},
		{[]string{"--rill-agent-diagnose"}, []string{"rill", "diagnose"}},
		{[]string{"--rill-agent-timeline"}, []string{"rill", "timeline"}},
		{[]string{"--rill-agent-verify"}, []string{"rill", "verify"}},
		{[]string{"--rill-agent-safe-disable"}, []string{"rill", "mode", "safe-disabled"}},
		{[]string{"--restore"}, []string{"backup", "restore"}},
		{[]string{"--purge"}, []string{"xray", "uninstall", "--purge"}},
		{[]string{"--uninstall"}, []string{"xray", "uninstall"}},
	}
	for _, tc := range cases {
		if got := translateLegacyArgs(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("translate %v = %v, want %v", tc.in, got, tc.want)
		}
	}
	if got := translateLegacyArgs([]string{"xray", "generate"}); !reflect.DeepEqual(got, []string{"xray", "generate"}) {
		t.Fatalf("non-legacy args changed: %v", got)
	}
	if got := translateLegacyArgs([]string{"xray", "uninstall", "--purge", "--container"}); !reflect.DeepEqual(got, []string{"xray", "uninstall", "--purge", "--container"}) {
		t.Fatalf("subcommand flag was translated as a legacy alias: %v", got)
	}
}

func TestConfigEditUUID5DerivesAndValidates(t *testing.T) {
	req, err := editRequestFromFlags([]string{"--uuid5", "demo-map"}, "en")
	if err != nil {
		t.Fatal(err)
	}
	if req.UUID5 != "demo-map" {
		t.Fatalf("UUID5=%q", req.UUID5)
	}
	if req.UUID != xraycfg.UUIDv5Default("demo-map") {
		t.Fatalf("derived UUID=%q", req.UUID)
	}
	req, err = editRequestFromFlags([]string{"--uuid5", ""}, "en")
	if err != nil {
		t.Fatal(err)
	}
	if req.UUID5 == "" || req.UUID != xraycfg.UUIDv5Default(req.UUID5) || len([]rune(req.UUID5)) > 30 {
		t.Fatalf("auto mapping: %+v", req)
	}
	if _, err := editRequestFromFlags([]string{"--uuid5", strings.Repeat("a", 31)}, "en"); err == nil {
		t.Fatal("mapping longer than 30 accepted")
	}
	if _, err := editRequestFromFlags([]string{"--uuid5", "demo", "--uuid", "11111111-2222-3333-4444-555555555555"}, "en"); err == nil {
		t.Fatal("conflicting --uuid/--uuid5 accepted")
	}
}

func TestMenuConfigEditOffersUUID5Mapping(t *testing.T) {
	data := menuDailyData{
		Transport: menuDataValue[string]{State: menuDataKnown, Value: "xhttp"},
		TLS:       menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
	}
	var field *menuConfigEditField
	for _, f := range menuConfigEditFields(data) {
		if f.Key == "uuid5" {
			copied := f
			field = &copied
		}
	}
	if field == nil || field.Flag != "--uuid5" || field.LabelKey != "menu.edit.field.uuid5" {
		t.Fatalf("UUIDv5 field missing: %#v", field)
	}
	if got := menuConfigEditValidate(*field, "en")(strings.Repeat("a", 30)); got != "" {
		t.Fatalf("valid mapping rejected: %s", got)
	}
	if got := menuConfigEditValidate(*field, "en")(strings.Repeat("a", 31)); got == "" {
		t.Fatal("overlong mapping accepted")
	}
	args := menuConfigEditArgs(config{root: "/"}, *field, "demo-map", true)
	if !containsArg(args, "--uuid5") || !containsArg(args, "demo-map") {
		t.Fatalf("args=%v", args)
	}
}

func TestLegacyACMEShFallbackAdoptsManagedOwnershipAndProtectsCustomPair(t *testing.T) {
	root := t.TempDir()
	// The fallback must bootstrap acme.sh itself when it is missing; serve a
	// local bootstrap script that installs the fake acme.sh under $HOME.
	fakeACME := `#!/bin/bash
args=("$@")
for ((i=0;i<${#args[@]};i++)); do
  case "${args[i]}" in
    --key-file) printf 'KEY-CONTENT\n' > "${args[i+1]}" ;;
    --fullchain-file) printf 'CERT-CONTENT\n' > "${args[i+1]}" ;;
  esac
done
exit 0
`
	bootstrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "#!/bin/bash\nmkdir -p \"$HOME/.acme.sh\"\ncat > \"$HOME/.acme.sh/acme.sh\" <<'ACME_EOF'\n%s\nACME_EOF\nchmod 755 \"$HOME/.acme.sh/acme.sh\"\n", fakeACME)
	}))
	defer bootstrap.Close()
	t.Setenv("IDLELEO_ACME_SH_BOOTSTRAP_URL", bootstrap.URL)
	certDir := filepath.Join(root, "etc/idleleo/cert")
	if err := os.MkdirAll(certDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(certDir, "example.crt")
	key := filepath.Join(certDir, "example.key")
	webroot := filepath.Join(root, "var/www")
	if err := os.MkdirAll(webroot, 0o755); err != nil {
		t.Fatal(err)
	}
	args := func(extra ...string) []string {
		base := []string{"--root", root, "xray", "cert", "issue", "--domain", "example.com",
			"--webroot", webroot, "--cert-out", cert, "--key-out", key, "--legacy-acme-sh", "--json"}
		return append(base, extra...)
	}
	code, _, errOut := run(t, args()...)
	if code != 0 {
		t.Fatalf("legacy issue rc=%d err=%q", code, errOut)
	}
	if body, err := os.ReadFile(cert); err != nil || !strings.Contains(string(body), "CERT-CONTENT") {
		t.Fatalf("cert not installed: %q err=%v", body, err)
	}
	if !acme.HasManagedOwnership(cert) {
		t.Fatal("legacy acme.sh issuance did not record managed ownership")
	}
	// A custom pair carrying .user-managed must be refused without --takeover.
	if err := acme.MarkUserManaged(cert); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run(t, args()...)
	if code == 0 || !strings.Contains(errOut, "user-managed") {
		t.Fatalf("user-managed pair was not protected: rc=%d err=%q", code, errOut)
	}
	if body, _ := os.ReadFile(cert); !strings.Contains(string(body), "CERT-CONTENT") {
		t.Fatalf("user-managed cert overwritten: %q", body)
	}
	code, _, errOut = run(t, args("--takeover")...)
	if code != 0 {
		t.Fatalf("takeover rc=%d err=%q", code, errOut)
	}
	if acme.IsUserManaged(cert) {
		t.Fatal("takeover did not clear user-managed marker after adopting")
	}
	// An existing unmarked pair is also refused unless adopted explicitly.
	certDir2 := filepath.Join(root, "etc/idleleo/cert2")
	if err := os.MkdirAll(certDir2, 0o750); err != nil {
		t.Fatal(err)
	}
	cert2 := filepath.Join(certDir2, "other.crt")
	key2 := filepath.Join(certDir2, "other.key")
	if err := os.WriteFile(cert2, []byte("CUSTOM\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	other := []string{"--root", root, "xray", "cert", "issue", "--domain", "other.example.com",
		"--webroot", webroot, "--cert-out", cert2, "--key-out", key2, "--legacy-acme-sh", "--json"}
	code, _, errOut = run(t, other...)
	if code == 0 || !strings.Contains(errOut, "ownership") {
		t.Fatalf("unmarked pair was not protected: rc=%d err=%q", code, errOut)
	}
}

func TestCertAutoUpdateInstallsThirtyDayScheduleAndCleansLegacyCron(t *testing.T) {
	root := t.TempDir()
	cron := filepath.Join(root, "var/spool/cron/crontabs/root")
	if err := os.MkdirAll(filepath.Dir(cron), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cron, []byte("0 3 * * * /etc/idleleo/scripts/ssl_update.sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "xray", "cert", "auto-update",
		"--domain", "example.com", "--webroot", filepath.Join(root, "www"),
		"--cert-out", filepath.Join(root, "cert/xray.crt"), "--key-out", filepath.Join(root, "cert/xray.key"), "--json")
	if code != 0 {
		t.Fatalf("cert auto-update rc=%d out=%q err=%q", code, out, errOut)
	}
	var doc struct {
		Configured  bool   `json:"configured"`
		Installed   bool   `json:"installed"`
		Domain      string `json:"domain"`
		RenewBefore string `json:"renewBefore"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("decode report %q: %v", out, err)
	}
	if !doc.Configured || !doc.Installed || doc.Domain != "example.com" || doc.RenewBefore != "720h0m0s" {
		t.Fatalf("auto-update report=%+v (want 30-day window installed)", doc)
	}
	if body, _ := os.ReadFile(cron); strings.Contains(string(body), "ssl_update.sh") {
		t.Fatalf("legacy ssl_update cron survived auto-update: %s", body)
	}
	// A second run reuses the installed schedule instead of reinstalling.
	code, out, errOut = run(t, "--root", root, "xray", "cert", "auto-update", "--json")
	if code != 0 {
		t.Fatalf("cert auto-update second rc=%d out=%q err=%q", code, out, errOut)
	}
	var second struct {
		Configured  bool   `json:"configured"`
		Installed   bool   `json:"installed"`
		Domain      string `json:"domain"`
		RenewBefore string `json:"renewBefore"`
	}
	if err := json.Unmarshal([]byte(out), &second); err != nil {
		t.Fatal(err)
	}
	if !second.Configured || second.Installed || second.Domain != "example.com" || second.RenewBefore != "720h0m0s" {
		t.Fatalf("second auto-update report=%+v", second)
	}
}

func TestStatsEnableDisableAndRepairCLI(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	code, out, errOut := run(t, "--root", root, "stats", "enable", "--sandbox", root, "--validator", "/bin/true", "--service", "/bin/true", "--json")
	if code != 0 {
		t.Fatalf("stats enable rc=%d out=%q err=%q", code, out, errOut)
	}
	var doc map[string]any
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	body, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	api, _ := doc["api"].(map[string]any)
	if doc["stats"] == nil || api == nil || api["listen"] != "127.0.0.1:10085" {
		t.Fatalf("stats enable did not write fragments: %s", body)
	}
	// Drop api.listen to simulate a legacy config; repair-listen must fix it.
	delete(api, "listen")
	doc["api"] = api
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(cfgPath, raw, 0o640); err != nil {
		t.Fatal(err)
	}
	// Repair uses the metadata baseline; refresh the recorded runtime hash to
	// represent a legacy config written before the baseline was captured.
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	metaBody, _ := os.ReadFile(metaPath)
	var meta map[string]any
	_ = json.Unmarshal(metaBody, &meta)
	sum := sha256.Sum256(raw)
	meta["runtimeSha256"] = hex.EncodeToString(sum[:])
	metaOut, _ := json.Marshal(meta)
	if err := os.WriteFile(metaPath, metaOut, 0o640); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(t, "--root", root, "stats", "repair-listen", "--sandbox", root, "--validator", "/bin/true", "--service", "/bin/true", "--json")
	if code != 0 {
		t.Fatalf("stats repair-listen rc=%d out=%q err=%q", code, out, errOut)
	}
	body, _ = os.ReadFile(cfgPath)
	doc = map[string]any{}
	_ = json.Unmarshal(body, &doc)
	api, _ = doc["api"].(map[string]any)
	if api["listen"] != "127.0.0.1:10085" {
		t.Fatalf("repair did not restore api.listen: %s", body)
	}
	// Disable removes api/stats/policy.
	code, out, errOut = run(t, "--root", root, "stats", "disable", "--sandbox", root, "--validator", "/bin/true", "--service", "/bin/true", "--json")
	if code != 0 {
		t.Fatalf("stats disable rc=%d out=%q err=%q", code, out, errOut)
	}
	body, _ = os.ReadFile(cfgPath)
	doc = map[string]any{}
	_ = json.Unmarshal(body, &doc)
	if _, ok := doc["stats"]; ok {
		t.Fatalf("stats survived disable: %s", body)
	}
	if _, ok := doc["api"]; ok {
		t.Fatalf("api survived disable: %s", body)
	}
}
