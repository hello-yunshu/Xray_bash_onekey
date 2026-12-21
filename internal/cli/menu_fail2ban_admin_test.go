package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// seedFail2banAdminSandbox prepares an isolated sandbox root and a fake
// fail2ban-client on PATH. The fake accepts config tests unless the returned
// reject marker file exists, which exercises the validation failure path.
func seedFail2banAdminSandbox(t *testing.T) (root, jailDir, rejectMarker string) {
	t.Helper()
	root = t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o644); err != nil {
		t.Fatal(err)
	}
	jailDir = filepath.Join(root, "etc/fail2ban/jail.d")
	if err := os.MkdirAll(jailDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	rejectMarker = filepath.Join(bin, "reject")
	script := filepath.Join(bin, "fail2ban-client")
	// host.Run uses a fixed environment, so the failure switch is a marker
	// file next to the fake binary rather than an inherited environment flag.
	body := "#!/bin/sh\n" +
		"if [ \"$1\" = \"-c\" ] && [ -f \"" + rejectMarker + "\" ]; then\n" +
		"  echo 'ERROR invalid config' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return root, jailDir, rejectMarker
}

// newFail2banAdminHarness answers `fail2ban status` with a fixed installed
// report and delegates every module/rule mutation to the real CLI dispatch so
// the menu entry is proven to write (or preserve) real files under the root.
func newFail2banAdminHarness(t *testing.T, root, input string) *menuNetworkHarness {
	t.Helper()
	h := newMenuNetworkHarness(t, root, input)
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		if cmd == "fail2ban" && len(args) == 1 && args[0] == "status" {
			_ = writeJSONNoExit(opts.Out, map[string]any{"installed": true, "jails": []any{}})
			return 0
		}
		return dispatch(ctx, opts, cfg, cmd, args)
	}
	return h
}

func TestMenuFail2banModuleEntryWritesToggleAndRollsBackOnValidationFailure(t *testing.T) {
	root, jailDir, rejectMarker := seedFail2banAdminSandbox(t)
	modFile := filepath.Join(jailDir, "sshd.local")
	const enabled = "[sshd]\nenabled = true\n"
	if err := os.WriteFile(modFile, []byte(enabled), 0o644); err != nil {
		t.Fatal(err)
	}

	h := newFail2banAdminHarness(t, root, "m\nsshd\n0\n")
	if handled := h.run(t, "fail2ban-status", "fail2ban status"); !handled {
		t.Fatal("fail2ban status route was not handled")
	}
	body, err := os.ReadFile(modFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "enabled = false") {
		t.Fatalf("M entry did not disable enabled module: %q; out=%s err=%s calls=%+v", string(body), h.out.String(), h.err.String(), h.calls)
	}
	if !strings.Contains(menuComparableText(h.out.String()), menuComparableText(i18n.T("en", "menu.network.fail2ban.modules.action"))) {
		t.Fatalf("M action label missing from menu output: %q", h.out.String())
	}

	// A rejected fail2ban configuration must leave the original file intact.
	if err := os.WriteFile(modFile, []byte(enabled), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rejectMarker, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	h = newFail2banAdminHarness(t, root, "m\nsshd\n0\n")
	if handled := h.run(t, "fail2ban-status", "fail2ban status"); !handled {
		t.Fatal("fail2ban status route was not handled")
	}
	body, err = os.ReadFile(modFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != enabled {
		t.Fatalf("rejected module toggle changed the jail file: %q", string(body))
	}
	if !strings.Contains(h.err.String(), "fail2ban-client -t rejected") {
		t.Fatalf("validator failure was not surfaced: err=%q", h.err.String())
	}
}

func TestMenuFail2banModuleEntryEnablesDisabledModule(t *testing.T) {
	root, jailDir, _ := seedFail2banAdminSandbox(t)
	modFile := filepath.Join(jailDir, "nginx-badbots.local")
	if err := os.WriteFile(modFile, []byte("[nginx-badbots]\nenabled = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newFail2banAdminHarness(t, root, "m\nnginx-badbots\n0\n")
	if handled := h.run(t, "fail2ban-status", "fail2ban status"); !handled {
		t.Fatal("fail2ban status route was not handled")
	}
	body, err := os.ReadFile(modFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "enabled = true") {
		t.Fatalf("M entry did not enable disabled module: %q", string(body))
	}
}

func TestMenuFail2banRuleEntryWritesAndPreservesOnFailure(t *testing.T) {
	root, jailDir, rejectMarker := seedFail2banAdminSandbox(t)
	h := newFail2banAdminHarness(t, root, "c\ncustomjail\ncustomfilter\n/var/log/custom.log\n0\n")
	if handled := h.run(t, "fail2ban-status", "fail2ban status"); !handled {
		t.Fatal("fail2ban status route was not handled")
	}
	ruleFile := filepath.Join(jailDir, "customjail.local")
	body, err := os.ReadFile(ruleFile)
	if err != nil {
		t.Fatalf("C entry did not write the custom rule: %v", err)
	}
	for _, want := range []string{"[customjail]", "filter   = customfilter", "logpath  = /var/log/custom.log"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("custom rule missing %q: %s", want, body)
		}
	}
	manifestPath := filepath.Join(root, "etc/idleleo/v1/fail2ban.json")
	manifestBody, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("custom rule manifest was not written: %v", err)
	}
	var manifest struct {
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(manifestBody, &manifest); err != nil {
		t.Fatalf("manifest json: %v", err)
	}
	found := false
	for _, file := range manifest.Files {
		if file == "etc/fail2ban/jail.d/customjail.local" {
			found = true
		}
	}
	if !found {
		t.Fatalf("manifest missing custom rule entry: %s", manifestBody)
	}

	// A rejected configuration must not create the rule file at all.
	if err := os.WriteFile(rejectMarker, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	h = newFail2banAdminHarness(t, root, "c\nrejectedjail\nf\n/var/log/rejected.log\n0\n")
	if handled := h.run(t, "fail2ban-status", "fail2ban status"); !handled {
		t.Fatal("fail2ban status route was not handled")
	}
	if _, statErr := os.Stat(filepath.Join(jailDir, "rejectedjail.local")); !os.IsNotExist(statErr) {
		t.Fatalf("rejected rule file was created: %v", statErr)
	}
	if !strings.Contains(h.err.String(), "fail2ban-client -t rejected") {
		t.Fatalf("validator failure was not surfaced: err=%q", h.err.String())
	}

	// The menu never forces an overwrite: an existing rule must stay untouched.
	if err := os.Remove(rejectMarker); err != nil {
		t.Fatal(err)
	}
	const original = "[customjail]\nenabled = true\nfilter = keep-me\n"
	if err := os.WriteFile(ruleFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	h = newFail2banAdminHarness(t, root, "c\ncustomjail\notherfilter\n/var/log/other.log\n0\n")
	if handled := h.run(t, "fail2ban-status", "fail2ban status"); !handled {
		t.Fatal("fail2ban status route was not handled")
	}
	body, err = os.ReadFile(ruleFile)
	if err != nil || string(body) != original {
		t.Fatalf("existing rule was overwritten without --force: body=%q err=%v", string(body), err)
	}
}

func TestMenuFail2banModuleLookupInvalidReportsFailClosed(t *testing.T) {
	if _, found := menuFail2banModuleEnabled(map[string]any{"raw": "not-json"}, "sshd"); found {
		t.Fatal("invalid modules payload must not resolve a module")
	}
	if _, found := menuFail2banModuleEnabled(map[string]any{}, "sshd"); found {
		t.Fatal("missing modules payload must not resolve a module")
	}
	raw := `[{"name":"sshd","enabled":true}]`
	if enabled, found := menuFail2banModuleEnabled(map[string]any{"raw": raw}, "sshd"); !found || !enabled {
		t.Fatalf("enabled=%v found=%v, want true/true", enabled, found)
	}
	if _, found := menuFail2banModuleEnabled(map[string]any{"raw": raw}, "other"); found {
		t.Fatal("unknown module must not be resolved")
	}
}
