package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestMenuLanguagesAndStableNavigation(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var out, errOut bytes.Buffer
		input := "7\n1\n0\n0\n"
		code := Run(context.Background(), []string{"--root", t.TempDir(), "--lang", language}, Options{
			In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 {
			t.Fatalf("%s menu exit=%d stderr=%q", language, code, errOut.String())
		}
		if !strings.Contains(out.String(), "1  ") || !strings.Contains(out.String(), nativeLanguageName(language)) {
			t.Errorf("%s menu did not render localized navigation and language names: %q", language, out.String())
		}
		if errOut.Len() != 0 {
			t.Errorf("%s menu stderr=%q", language, errOut.String())
		}
	}
}

func TestMenuNavigationTerminatesPromptWithoutTerminalEcho(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", t.TempDir(), "--lang", "en"}, Options{
		In: strings.NewReader("4\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Choose an action › \nMenu › Certificates") {
		t.Fatalf("page heading was not separated from the input prompt: %q", out.String())
	}
}

func TestMenuSubmenuChoicesAreLocalizedAcrossSixLanguages(t *testing.T) {
	for _, tc := range []struct {
		category string
		entry    string
		sequence string
		wantKey  string
	}{
		{category: "network", entry: "balance", sequence: "3\n5\n1\n0\n0\n", wantKey: "menu.upstream.reality"},
		{category: "diagnostics", entry: "logs", sequence: "5\n5\n1\n0\n0\n", wantKey: "menu.logs.access"},
		{category: "maintenance", entry: "backupRestore", sequence: "6\n3\n0\n0\n0\n", wantKey: "menu.restore.archivePrompt"},
	} {
		for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{"--root", t.TempDir(), "--lang", language}, Options{
				In: strings.NewReader(tc.sequence), Out: &out, Err: &errOut, TTY: true,
			})
			if code != 0 {
				t.Fatalf("%s %s menu exit=%d stderr=%q", language, tc.entry, code, errOut.String())
			}
			want := i18n.T(language, tc.wantKey)
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s %s submenu omitted localized label %q", language, tc.entry, want)
			}
			if language != "en" && strings.Contains(out.String(), "Choose a ") {
				t.Errorf("%s %s submenu leaked English prompt: %q", language, tc.entry, out.String())
			}
		}
	}
}

func TestUninstalledMenuRecommendsAndRunsReadOnlyLegacyAudit(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var out, errOut bytes.Buffer
		root := t.TempDir()
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("6\n6\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 {
			t.Fatalf("%s migration audit menu exit=%d stderr=%q", language, code, errOut.String())
		}
		normalized := strings.Join(strings.Fields(out.String()), " ")
		recommendation := strings.Join(strings.Fields(i18n.T(language, "menu.recommend.uninstalled")), " ")
		if !strings.Contains(normalized, recommendation) {
			t.Errorf("%s uninstalled home omitted its next-step recommendation: %q", language, out.String())
		}
		auditAction := strings.Join(strings.Fields(i18n.T(language, "menu.action.migrationAudit")), " ")
		if !strings.Contains(normalized, auditAction) || !strings.Contains(normalized, "verdict:") {
			t.Errorf("%s did not reach the real read-only legacy audit: %q", language, out.String())
		}
		if errOut.Len() != 0 {
			t.Errorf("%s migration audit stderr=%q", language, errOut.String())
		}
	}
}

func TestMenuUninstallDefaultsToCancelAcrossLanguages(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuUninstallFixture(t)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("6\n7\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s uninstall cancellation exit=%d stderr=%q", language, code, errOut.String())
		}
		normalized := strings.Join(strings.Fields(out.String()), " ")
		if !strings.Contains(normalized, strings.Join(strings.Fields(i18n.T(language, "menu.confirm.uninstall")), " ")) ||
			!strings.Contains(normalized, strings.Join(strings.Fields(i18n.T(language, "menu.confirm.defaultNo")), " ")) {
			t.Errorf("%s uninstall confirmation was not localized/default-No: %q", language, out.String())
		}
		for _, rel := range []string{host.SandboxMarker, "usr/local/bin/xray", "etc/idleleo/v1/metadata.json", "etc/idleleo/conf/xray/config.json"} {
			if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
				t.Errorf("%s cancelled uninstall changed %s: %v", language, rel, err)
			}
		}
	}
}

func TestMenuUninstallUsesSharedCoreAndKeepsConfiguration(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuUninstallFixture(t)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("6\n7\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s confirmed uninstall exit=%d stderr=%q output=%q", language, code, errOut.String(), out.String())
		}
		normalized := strings.Join(strings.Fields(out.String()), " ")
		removedPrefix := strings.SplitN(i18n.T(language, "xray.uninstall.removed"), "%s", 2)[0]
		preserved := fmt.Sprintf(i18n.T(language, "xray.uninstall.configPreserved"), true)
		if !strings.Contains(normalized, strings.Join(strings.Fields(removedPrefix), " ")) ||
			!strings.Contains(normalized, strings.Join(strings.Fields(preserved), " ")) {
			t.Errorf("%s localized uninstall result summary missing: %q", language, out.String())
		}
		for _, rel := range []string{"usr/local/bin/xray", "etc/idleleo/v1/metadata.json", "usr/local/nginx", "etc/idleleo/v1/nginx.json"} {
			if _, err := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(err) {
				t.Errorf("%s managed path %s remains after uninstall (err=%v)", language, rel, err)
			}
		}
		for _, rel := range []string{"etc/idleleo/conf/xray/config.json", "etc/idleleo/conf/nginx/site.conf"} {
			if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
				t.Errorf("%s configuration %s was not preserved: %v", language, rel, err)
			}
		}
	}
}

func TestMenuCertificateCleanupDefaultsToCancelAcrossLanguages(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuCertCleanupFixture(t)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("4\n3\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s certificate cleanup cancellation exit=%d stderr=%q output=%q", language, code, errOut.String(), out.String())
		}
		text := menuComparableText(out.String())
		for _, key := range []string{"menu.certCleanup.impact", "menu.certCleanup.plan", "menu.confirm.certCleanup", "menu.confirm.defaultNo"} {
			message := i18n.T(language, key)
			if key == "menu.certCleanup.plan" {
				message = fmt.Sprintf(message, 2, 1)
			}
			if !strings.Contains(text, menuComparableText(message)) {
				t.Errorf("%s cleanup flow omitted localized %s: %q", language, key, out.String())
			}
		}
		for _, rel := range []string{"etc/idleleo/cert/xray.crt", "etc/idleleo/cert/xray.key", "etc/idleleo/cert/third-party.pem"} {
			if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
				t.Errorf("%s cancelled cleanup changed %s: %v", language, rel, err)
			}
		}
		if _, err := os.Stat(filepath.Join(root, "var/lib/idleleo/certclear")); !os.IsNotExist(err) {
			t.Errorf("%s cancelled cleanup wrote transaction state: %v", language, err)
		}
	}
}

func TestMenuCertificateCleanupUsesSharedCoreAndPreservesUnknownFiles(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuCertCleanupFixture(t)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("4\n3\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s confirmed certificate cleanup exit=%d stderr=%q output=%q", language, code, errOut.String(), out.String())
		}
		text := menuComparableText(out.String())
		if !strings.Contains(text, menuComparableText(fmt.Sprintf(i18n.T(language, "menu.certCleanup.done"), 2, 1))) {
			t.Errorf("%s cleanup result not localized or incorrect: %q", language, out.String())
		}
		for _, rel := range []string{"etc/idleleo/cert/xray.crt", "etc/idleleo/cert/xray.key"} {
			if _, err := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(err) {
				t.Errorf("%s managed unused cert %s remains (err=%v)", language, rel, err)
			}
		}
		if _, err := os.Stat(filepath.Join(root, "etc/idleleo/cert/third-party.pem")); err != nil {
			t.Errorf("%s unknown third-party file was removed: %v", language, err)
		}
		if strings.Contains(out.String(), "cert clear:") || strings.Contains(out.String(), `"dryRun"`) {
			t.Errorf("%s leaked CLI output through localized menu: %q", language, out.String())
		}
	}
}

func menuComparableText(value string) string {
	clean := stripTerminalControls(value)
	return strings.Join(strings.Fields(clean), "")
}

func menuCertCleanupFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel string, body []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write(host.SandboxMarker, []byte(host.SandboxMarkerValue), 0o600)
	cert := []byte("managed test certificate")
	key := []byte("managed test private key")
	write("etc/idleleo/cert/xray.crt", cert, 0o600)
	write("etc/idleleo/cert/xray.key", key, 0o600)
	write("etc/idleleo/cert/third-party.pem", []byte("unowned certificate"), 0o600)
	hash := func(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
	marker := "managed-by=idleleo\nformat=2\n" +
		"file=xray.crt\ttype=regular\tsha256=" + hash(cert) + "\n" +
		"file=xray.key\ttype=regular\tsha256=" + hash(key) + "\n"
	write("etc/idleleo/cert/.managed-by-idleleo", []byte(marker), 0o600)
	return root
}

func menuUninstallFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel string, data []byte, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(host.SandboxMarker, []byte(host.SandboxMarkerValue), 0o600)
	config := []byte(`{"inbounds":[{"tag":"main","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	write("etc/idleleo/conf/xray/config.json", config, 0o600)
	metadata, err := json.Marshal(store.Metadata{
		SchemaVersion: 1, ActiveEngine: "xray", Role: "node", TLS: "None", Transport: "ws",
		RuntimeConfigPath: "etc/idleleo/conf/xray/config.json", RuntimeSHA256: store.HashBytes(config),
		OwnedResources: []string{"usr/local/bin/xray", "etc/idleleo/conf/xray/config.json"}, UpdatedAt: "2026-11-29T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	write("etc/idleleo/v1/metadata.json", metadata, 0o600)
	write("usr/local/bin/xray", []byte("test xray binary"), 0o755)
	write("usr/local/bin/idleleo", []byte("test manager binary"), 0o755)
	write("usr/local/nginx/sbin/nginx", []byte("test nginx binary"), 0o755)
	write("etc/idleleo/v1/nginx.json", []byte(`{"managed":true}`), 0o600)
	write("etc/idleleo/conf/nginx/site.conf", []byte("# retained fragment\n"), 0o600)
	return root
}

func TestMenuInvalidInputAndEOFAreBounded(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", t.TempDir(), "--lang", "en"}, Options{
		In: strings.NewReader(strings.Repeat("x", 17*1024) + "\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 2 || !strings.Contains(errOut.String(), "too long") {
		t.Fatalf("long input: code=%d stderr=%q", code, errOut.String())
	}
	var eofOut, eofErr bytes.Buffer
	code = Run(context.Background(), []string{"--root", t.TempDir(), "--lang", "en"}, Options{
		In: strings.NewReader(""), Out: &eofOut, Err: &eofErr, TTY: true,
	})
	if code != 0 || eofErr.Len() != 0 || !strings.Contains(eofOut.String(), "Nodes and sharing") {
		t.Fatalf("EOF: code=%d out=%q err=%q", code, eofOut.String(), eofErr.String())
	}
}

func TestMenuReportsNonzeroCommandExitCode(t *testing.T) {
	var out, errOut bytes.Buffer
	dispatchMenuCommand(context.Background(), Options{Out: &out, Err: &errOut}, config{root: t.TempDir(), lang: "en"}, "invalid-command", nil)
	if !strings.Contains(errOut.String(), "exit code 2") {
		t.Fatalf("menu omitted non-zero command result: %q", errOut.String())
	}
}

func TestGenericFailureHasLocalizedSummaryAndPreservesDiagnostic(t *testing.T) {
	diagnostic := "lstat /sandbox/etc: no such file or directory"
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var errOut bytes.Buffer
		code := fail(Options{Err: &errOut}, config{lang: language}, fmt.Errorf("%s", diagnostic))
		if code != 1 {
			t.Errorf("%s generic failure code=%d, want 1", language, code)
		}
		if !strings.Contains(errOut.String(), i18n.T(language, "operation_failed", diagnostic)) {
			t.Errorf("%s missing localized summary or original diagnostic: %q", language, errOut.String())
		}
	}
}

func TestStatsMissingConfigUsesLocalizedSummaryAndStableExitCode(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := t.TempDir()
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language, "stats", "--json"}, Options{
			Out: &out, Err: &errOut,
		})
		if code != 3 {
			t.Errorf("%s stats missing-config code=%d, want 3 (stderr=%q)", language, code, errOut.String())
		}
		want := i18n.T(language, "stats.configUnavailable", filepath.Join(root, "etc/idleleo/conf/xray/config.json"))
		if errOut.String() != want {
			t.Errorf("%s stats error=%q, want localized summary %q", language, errOut.String(), want)
		}
		if out.Len() != 0 {
			t.Errorf("%s error text leaked to JSON stdout: %q", language, out.String())
		}
	}
}

func TestMenuBackupRestorePreviewsAndDefaultNoLeavesFilesUntouched(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	archive := filepath.Join(t.TempDir(), "state.tar.gz")
	if code, _, errOut := run(t, "--root", root, "backup", "create", "--out", archive, "--container"); code != 0 {
		t.Fatalf("backup create rc=%d stderr=%s", code, errOut)
	}
	config := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	original, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(append([]byte(nil), original...), '\n')
	if err := os.WriteFile(config, changed, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	input := fmt.Sprintf("6\n3\n%s\n0\n0\n0\n", archive)
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu restore cancel rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	after, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, changed) {
		t.Fatal("default-No restore changed the live config")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/idleleo/backup")); !os.IsNotExist(err) {
		t.Fatalf("cancelled restore created a pre-restore backup: %v", err)
	}
	if !strings.Contains(out.String(), "dry-run:") || !strings.Contains(out.String(), "Default is cancel") || !strings.Contains(out.String(), "Cancelled") {
		t.Fatalf("restore preview/cancel feedback missing: %q", out.String())
	}
}

func TestMenuPortChangeIsLocalizedAndDefaultNo(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(language, func(t *testing.T) {
			root := fixture(t)
			markSandbox(t, root)
			configPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
			before, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			input := "1\n4\n\n2443\n/usr/bin/true\n0\n0\n"
			code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
				In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
			})
			if code != 0 {
				t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
			}
			if !strings.Contains(out.String(), "2443") {
				t.Fatalf("impact prompt omitted requested port: %q", out.String())
			}
			if !strings.Contains(out.String(), i18n.T(language, "menu.confirm.defaultNo")) {
				t.Fatalf("missing default-No guard: %q", out.String())
			}
			after, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("default-No changed the config")
			}
			if errOut.Len() != 0 {
				t.Fatalf("unexpected stderr: %q", errOut.String())
			}
		})
	}
}

func TestMenuPortChangeCallsSharedTransactionAfterConfirmation(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	var out, errOut bytes.Buffer
	input := "1\n4\n\n2443\n/usr/bin/true\n1\n0\n"
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	configPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	view, err := store.LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if view.Inbounds[0].Port != "2443" {
		t.Fatalf("port=%q, want 2443", view.Inbounds[0].Port)
	}
	if !strings.Contains(out.String(), "COMMITTED:") {
		t.Fatalf("shared transaction result missing: %q", out.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", errOut.String())
	}
}

func TestMenuPortChangeRejectsInvalidPortWithoutMutation(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	configPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	input := "1\n4\n\n70000\n0\n0\n"
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("invalid port did not show localized input error: %q", errOut.String())
	}
	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("invalid port changed the runtime config")
	}
}

func TestMenuBackupRestoreConfirmationUsesSharedRestoreCore(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	archive := filepath.Join(t.TempDir(), "state.tar.gz")
	if code, _, errOut := run(t, "--root", root, "backup", "create", "--out", archive, "--container"); code != 0 {
		t.Fatalf("backup create rc=%d stderr=%s", code, errOut)
	}
	config := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	original, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(append([]byte(nil), original...), '\n')
	if err := os.WriteFile(config, changed, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	input := fmt.Sprintf("6\n3\n%s\n1\n0\n0\n", archive)
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu restore rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	after, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, original) {
		t.Fatal("confirmed restore did not restore the archived config")
	}
	entries, err := os.ReadDir(filepath.Join(root, "etc/idleleo/backup"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("confirmed restore did not retain a pre-restore backup: entries=%d err=%v", len(entries), err)
	}
	if !strings.Contains(out.String(), "restored=") || !strings.Contains(out.String(), "preBackup=") {
		t.Fatalf("restore outcome/pre-backup feedback missing: %q", out.String())
	}
}

func TestFarsiDefaultNoUsesAcceptedASCIIConfirmationDigit(t *testing.T) {
	text := i18n.T("fa", "menu.confirm.defaultNo")
	if !strings.Contains(text, "1") || strings.Contains(text, "۱") {
		t.Fatalf("Farsi confirmation must show the ASCII digit accepted by the menu parser: %q", text)
	}
}

func TestMenuPlainModesDoNotEmitANSI(t *testing.T) {
	for _, env := range []map[string]string{{"TERM": "dumb"}, {"TERM": "xterm", "NO_COLOR": ""}} {
		t.Setenv("COLUMNS", "40")
		if term, ok := env["TERM"]; ok {
			t.Setenv("TERM", term)
		}
		if _, ok := env["NO_COLOR"]; ok {
			t.Setenv("NO_COLOR", "")
		}
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", t.TempDir(), "--lang", "ko"}, Options{
			In: strings.NewReader("0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || strings.Contains(out.String(), string(rune(27))+"[") {
			t.Fatalf("plain mode: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	}
}

func TestTTYHelpWrapsByDisplayColumnsAndPreservesNonTTYOutput(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var ttyOut bytes.Buffer
		printHelp(Options{Out: &ttyOut, TTY: true}, language)
		for lineNo, line := range strings.Split(strings.TrimSuffix(ttyOut.String(), "\n"), "\n") {
			if width := displayColumns(line); width > 40 {
				t.Errorf("%s help line %d is %d columns: %q", language, lineNo+1, width, line)
			}
		}
		if !strings.Contains(strings.Join(strings.Fields(ttyOut.String()), " "), "change set-inbound-port") {
			t.Errorf("%s wrapped help split or omitted the change command: %q", language, ttyOut.String())
		}

		var pipeOut bytes.Buffer
		printHelp(Options{Out: &pipeOut, TTY: false}, language)
		if want := i18n.T(language, "help", Version); pipeOut.String() != want {
			t.Errorf("%s non-TTY help changed: got %q, want %q", language, pipeOut.String(), want)
		}
	}
}

func TestMenuShowsMetadataBackedRoleAndTransportWithoutMutatingRoot(t *testing.T) {
	root := fixture(t)
	before := snapshot(t, root)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q", code, errOut.String())
	}
	for _, want := range []string{"Role: node", "Transport: tcp"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("menu omitted metadata backed value %q: %s", want, out.String())
		}
	}
	if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
		t.Fatal("read-only home menu changed sandbox files")
	}
}

func TestDisplayColumnsCountsWideAndCombiningRunes(t *testing.T) {
	if got := displayColumns("한국어 e\u0301 فارسی"); got != 14 {
		t.Fatalf("display columns=%d", got)
	}
}

func TestLocalizedMenuAndRiskCopyFitSupportedWidths(t *testing.T) {
	for _, columns := range []int{40, 80, 120} {
		t.Setenv("COLUMNS", fmt.Sprint(columns))
		for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			cfg := config{root: t.TempDir(), lang: language}
			for _, render := range []func(Options, config){
				renderHome,
				func(opts Options, cfg config) { renderCategory(opts, cfg, "2") },
			} {
				var out bytes.Buffer
				render(Options{Out: &out}, cfg)
				for _, line := range strings.Split(out.String(), "\n") {
					if got := displayColumns(line); got > columns {
						t.Errorf("%s/%d-column menu line uses %d columns: %q", language, columns, got, line)
					}
				}
			}
			for _, key := range []string{"menu.confirm.removeUser", "menu.confirm.addUser", "menu.confirm.backup", "menu.confirm.defaultNo"} {
				var out bytes.Buffer
				writeWrapped(&out, i18n.T(language, key), columns)
				for _, line := range strings.Split(out.String(), "\n") {
					if got := displayColumns(line); got > columns {
						t.Errorf("%s/%d-column risk copy %s uses %d columns: %q", language, columns, key, got, line)
					}
				}
			}
		}
	}
}
