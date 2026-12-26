package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/doctor"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
)

func TestDoctorJSONReportsUnhealthyRoot(t *testing.T) {
	root := t.TempDir()
	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"--root", root, "doctor", "--json"}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if rc != 1 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut.String())
	}
	var report struct {
		Healthy bool `json:"healthy"`
		Summary struct {
			Fail int `json:"fail"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("doctor did not emit JSON: %v: %s", err, out.String())
	}
	if report.Healthy || report.Summary.Fail == 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestDoctorJSONKeepsEnglishMessagesAndLimitations(t *testing.T) {
	root := t.TempDir()
	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"--root", root, "--lang", "zh", "doctor", "--json"}, Options{Out: &out, Err: &errOut})
	if rc != 1 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut.String())
	}
	var report doctor.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("doctor did not emit the original JSON report: %v", err)
	}
	if len(report.Checks) == 0 || len(report.Limitations) == 0 {
		t.Fatalf("missing checks or limitations: %+v", report)
	}
	if report.Checks[0].Message != "managed layout is missing" {
		t.Errorf("JSON message was translated or changed: %q", report.Checks[0].Message)
	}
	if report.Limitations[0] == "" || !strings.Contains(report.Limitations[0], "no public CA trust store") {
		t.Errorf("JSON limitation changed: %q", report.Limitations[0])
	}
	if !strings.Contains(out.String(), `"message": "managed layout is missing"`) {
		t.Errorf("raw JSON English message not preserved: %s", out.String())
	}
}

func TestDoctorClientProbeUsageIsLocalizedAndPreservesFlags(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			var out, errOut bytes.Buffer
			rc := Run(context.Background(), []string{"--root", t.TempDir(), "--lang", lang, "doctor", "--client-probe"}, Options{Out: &out, Err: &errOut})
			if rc != 2 || out.Len() != 0 {
				t.Fatalf("rc=%d stdout=%q stderr=%q", rc, out.String(), errOut.String())
			}
			message := errOut.String()
			for _, want := range []string{"--client-probe", "--probe-url", "http://origin/path"} {
				if !strings.Contains(message, want) {
					t.Fatalf("%s message lost %s: %q", lang, want, message)
				}
			}
			if !strings.Contains(message, i18n.T(lang, "cli.doctor.clientProbeNeedsURL")) {
				t.Fatalf("%s message is not catalog output: %q", lang, message)
			}
		})
	}
}

func TestDoctorDisplayMappingsResolveInAllLanguages(t *testing.T) {
	for identity, key := range doctorCheckMessageKeys {
		if got := i18n.T("en", key); got != identity.message {
			t.Errorf("English catalog %s = %q, want stable message %q", key, got, identity.message)
		}
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if got := i18n.T(lang, key); got == "" || got == key {
				t.Errorf("%s doctor key %s is missing", lang, key)
			}
		}
	}
	for source, key := range doctorCauseKeys {
		if got := i18n.T("en", key); got != source {
			t.Errorf("English catalog %s = %q, want stable cause %q", key, got, source)
		}
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if got := i18n.T(lang, key); got == "" || got == key {
				t.Errorf("%s doctor cause key %s is missing", lang, key)
			}
		}
	}
	for source, key := range doctorSuggestionKeys {
		if got := i18n.T("en", key); got != source {
			t.Errorf("English catalog %s = %q, want %q", key, got, source)
		}
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if got := i18n.T(lang, key); got == "" || got == key {
				t.Errorf("%s suggestion key %s is missing", lang, key)
			}
		}
	}
	for source, key := range doctorLimitationKeys {
		if got := i18n.T("en", key); got != source {
			t.Errorf("English catalog %s = %q, want %q", key, got, source)
		}
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if got := i18n.T(lang, key); got == "" || got == key {
				t.Errorf("%s limitation key %s is missing", lang, key)
			}
		}
	}
}

func TestDoctorHumanReportLocalizesPresentationAndPreservesEvidence(t *testing.T) {
	report := doctor.Report{
		Checks: []doctor.Check{
			{ID: "layout", Status: doctor.StatusFail, Message: "managed layout is missing", Detail: "etc/idleleo/conf", Suggestion: "run idleleo repair --dry-run to preview the reversible fix"},
			{ID: "client-probe", Status: doctor.StatusFail, Message: "a real client could not complete the request", Detail: "marker mismatch"},
			{ID: "disk", Status: doctor.StatusOK, Message: "enough free disk space", Detail: "4096 MiB"},
		},
		Summary:       doctor.Summary{OK: 1, Fail: 1},
		EvidenceLevel: doctor.EvidenceFileAndService,
		Limitations: []string{
			"a TCP connect or TLS handshake through a Reality inbound is not a user session; only --client-probe proves one",
			"future dynamic limitation",
		},
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			var out bytes.Buffer
			writeDoctorHumanReport(&out, lang, report)
			text := out.String()
			for _, want := range []string{
				i18n.T(lang, "cli.doctor.check.layoutMissing"),
				i18n.T(lang, "cli.doctor.check.clientprobe.requestFailed"),
				"etc/idleleo/conf",
				"marker mismatch",
				i18n.T(lang, "cli.doctor.check.diskEnough"),
				"4096 MiB",
				i18n.T(lang, "cli.doctor.suggestion.repairDryRun"),
				"idleleo repair --dry-run",
				i18n.T(lang, "cli.doctor.limitation.realityProbe"),
				"--client-probe",
				"future dynamic limitation",
				"summary: pass=1 warn=0 fail=1 unknown=0 skipped=0",
				"evidence-level: FILE_AND_SERVICE",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("%s human report missing %q:\n%s", lang, want, text)
				}
			}
			if lang != "en" && strings.Contains(text, "managed layout is missing") {
				t.Errorf("%s mapped check remained English:\n%s", lang, text)
			}
			if !strings.Contains(text, i18n.T(lang, "cli.doctor.limitationsTitle")) {
				t.Errorf("%s limitations heading missing:\n%s", lang, text)
			}
		})
	}
}

func TestSpecFromPrivateKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "reality.key")
	if err := os.WriteFile(keyFile, []byte("  test-private-key-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := specFromFlags([]string{"--mode", "reality", "--private-key-file", keyFile})
	if err != nil {
		t.Fatalf("private-key-file rejected: %v", err)
	}
	if spec.PrivateKey != "test-private-key-from-file" {
		t.Fatalf("private key=%q", spec.PrivateKey)
	}
	if _, err := specFromFlags([]string{"--private-key", "inline", "--private-key-file", keyFile}); err == nil ||
		!strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutual exclusion, got %v", err)
	}
	empty := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := specFromFlags([]string{"--private-key-file", empty}); err == nil ||
		!strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty-file error, got %v", err)
	}
}

const cfg = `{
  "log": {"loglevel": "warning"},
  "inbounds": [{"tag": "vless-in", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
    "streamSettings": {"network": "tcp", "security": "reality"}}],
  "dns": {"servers": ["1.1.1.1"]},
  "routing": {"rules": []},
  "outbounds": [{"protocol": "freedom"}]
}`

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), args, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	return code, out.String(), errOut.String()
}

func fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/idleleo/conf/xray"), 0755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(cfg))
	meta := map[string]any{
		"schemaVersion": 1, "activeEngine": "xray", "role": "node",
		"tls": "Reality", "transport": "tcp",
		"runtimeConfigPath": "etc/idleleo/conf/xray/config.json",
		"runtimeSha256":     hex.EncodeToString(sum[:]),
	}
	b, _ := json.Marshal(meta)
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	if err := os.MkdirAll(filepath.Dir(metaPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, b, 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		s := sha256.Sum256(b)
		out[p] = hex.EncodeToString(s[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVersionHelpAndNoTTY(t *testing.T) {
	if code, out, _ := run(t, "version"); code != 0 || !strings.Contains(out, CurrentVersion()) {
		t.Fatalf("version: %d %q", code, out)
	}
	if code, out, _ := run(t, "--help"); code != 0 || !strings.Contains(out, "status") {
		t.Fatalf("help: %d", code)
	}
	code, _, errOut := run(t, "--lang", "en")
	if code != 2 || !strings.Contains(errOut, "no TTY") {
		t.Fatalf("no tty: %d %q", code, errOut)
	}
	code, out, errOut := run(t, "--lang", "fr", "--help")
	if code != 0 || !strings.Contains(out, "Utilisation") {
		t.Fatalf("fr localized help: %d %q", code, out)
	}
	if errOut != "" {
		t.Fatalf("complete French catalog should not warn, got %q", errOut)
	}
	if code, _, errOut := run(t, "--lang", "zh", "--help"); code != 0 || errOut != "" {
		t.Fatalf("complete language must not warn: %d %q", code, errOut)
	}
}

func TestPersistentLanguagePreferenceAndOverride(t *testing.T) {
	root := fixture(t)
	if err := os.MkdirAll(filepath.Join(root, "etc/idleleo"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".idleleo-phase01-sandbox"), []byte("I_ACCEPT_DISPOSABLE_SANDBOX\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/idleleo/language.conf"), []byte("LANG=en_US.UTF-8\nLC_MESSAGES=en_US.UTF-8\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := run(t, "--root", root, "language", "show"); code != 0 || out != "en\n" || errOut != "" {
		t.Fatalf("stored language: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, _ := run(t, "--root", root, "--lang", "fr", "--help"); code != 0 || !strings.Contains(out, "Utilisation") {
		t.Fatalf("explicit language should override the stored default: code=%d out=%q", code, out)
	}
	if code, out, errOut := run(t, "--root", root, "language", "set", "ko"); code != 0 || out != "ko\n" || errOut != "" {
		t.Fatalf("set language: code=%d out=%q err=%q", code, out, errOut)
	}
	data, err := os.ReadFile(filepath.Join(root, "etc/idleleo/language.conf"))
	if err != nil || string(data) != "LANG=ko_KR.UTF-8\nLC_MESSAGES=ko_KR.UTF-8\n" {
		t.Fatalf("persisted preference=%q err=%v", data, err)
	}
	if code, out, errOut := run(t, "--root", root, "--help"); code != 0 || !strings.Contains(out, "사용법") || errOut != "" {
		t.Fatalf("stored Korean preference should govern later invocations: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := run(t, "--root", root, "language", "set", "zh"); code != 0 || out != "zh\n" || errOut != "" {
		t.Fatalf("reset language: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/idleleo/language.conf")); !os.IsNotExist(err) {
		t.Fatalf("default Chinese preference should remove language.conf, stat err=%v", err)
	}
}

func TestLanguagePreferenceRejectsUnsafeOrMismatchedConfig(t *testing.T) {
	root := fixture(t)
	path := filepath.Join(root, "etc/idleleo/language.conf")
	for _, contents := range []string{
		"LANG=en_US.UTF-8\nLC_MESSAGES=fr_FR.UTF-8\n",
		"LANG=$(touch /tmp/should-not-run)\nLC_MESSAGES=en_US.UTF-8\n",
		"LANG=en_US.UTF-8\nLC_MESSAGES=en_US.UTF-8\nUNKNOWN=x\n",
	} {
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := run(t, "--root", root, "language", "show")
		if code != 0 || out != "zh\n" || errOut != "" {
			t.Fatalf("unsafe preference should fall back to zh: %q => %d %q %q", contents, code, out, errOut)
		}
	}
}

func TestHelpListsEveryTopLevelCommand(t *testing.T) {
	code, out, _ := run(t, "--help")
	if code != 0 {
		t.Fatalf("help: %d", code)
	}
	for _, want := range []string{
		"xray generate", "xray share", "xray relay", "xray user", "xray install",
		"xray cert status|issue|renew|clear", "recover", CurrentVersion(),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("help is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Phase 01") {
		t.Fatalf("help still advertises Phase 01:\n%s", out)
	}
}

func TestSubcommandHelpIsNotExecuted(t *testing.T) {
	for _, args := range [][]string{
		{"xray", "generate", "--help"},
		{"xray", "cert", "--help"},
		{"bridge", "prepare", "-h"},
		{"schedule", "install", "--help"},
	} {
		code, out, errOut := run(t, append([]string{"--lang", "en"}, args...)...)
		if code != 0 || !strings.Contains(out, "Usage") {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errOut)
		}
		if errOut != "" {
			t.Fatalf("%v: help must not write an error: %q", args, errOut)
		}
	}
}

func TestContextualHelpIsLocalizedAndDoesNotExecuteTheCommand(t *testing.T) {
	commands := []struct {
		args []string
		key  string
	}{
		{args: []string{"stats", "--help"}, key: "cli.help.stats"},
		{args: []string{"update", "--help"}, key: "cli.help.update"},
		{args: []string{"xray", "logs", "clean", "--help"}, key: "cli.help.xray.logs.clean"},
	}
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, command := range commands {
			args := append([]string{"--lang", language}, command.args...)
			code, out, errOut := run(t, args...)
			want := i18n.T(language, command.key)
			if children := helpChildren(command.args[0]); len(children) > 0 {
				want += i18n.T(language, "cli.help.command", command.args[0]+" <subcommand> [options]", strings.Join(children, " "))
			}
			if code != 0 || out != want || errOut != "" {
				t.Errorf("%s %v: code=%d output=%q stderr=%q", language, command.args, code, out, errOut)
			}
		}
	}
}

func TestStatsUnavailableIsReadOnly(t *testing.T) {
	root := t.TempDir()
	code, _, errOut := run(t, "--root", root, "--lang", "en", "stats", "--json")
	want := i18n.T("en", "stats.configUnavailable", filepath.Join(root, "etc/idleleo/conf/xray/config.json"))
	if code != 3 || errOut != want {
		t.Fatalf("stats: %d %q", code, errOut)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("stats wrote files: %v", entries)
	}
}

func TestUpdateUnconfiguredIsReadOnly(t *testing.T) {
	root := t.TempDir()
	code, _, errOut := run(t, "--root", root, "--lang", "en", "update", "check")
	if code != 3 || !strings.Contains(errOut, "no Go release channel") {
		t.Fatalf("update check: %d %q", code, errOut)
	}
	code, out, _ := run(t, "--root", root, "--lang", "en", "update", "status", "--json")
	if code != 0 || !strings.Contains(out, "configured") {
		t.Fatalf("update status: %d %q", code, out)
	}
}

func TestPrintStatusPrintsAlertsFirst(t *testing.T) {
	var out bytes.Buffer
	printStatus(&out, app.StatusReport{
		SchemaVersion: 1,
		Alerts: []schedule.Alert{{
			Job: "cert-renew", Result: "failed", Detail: "renewal failed",
			At: "2026-11-12T00:00:00Z",
		}},
	})
	first := strings.SplitN(out.String(), "\n", 2)[0]
	if !strings.HasPrefix(first, "alert: job=cert-renew result=failed") {
		t.Fatalf("first line=%q", first)
	}
}

func TestStatusCommandShowsScheduledAlert(t *testing.T) {
	root := fixture(t)
	alertDir := filepath.Join(root, "etc/idleleo/alerts")
	if err := os.MkdirAll(alertDir, 0o755); err != nil {
		t.Fatal(err)
	}
	alert := `{"schemaVersion":1,"job":"cert-renew","result":"failed","detail":"renewal failed","at":"2026-11-12T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(alertDir, "cert-renew.json"), []byte(alert), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "status")
	if code != 0 {
		t.Fatalf("status: %d %s", code, errOut)
	}
	if !strings.HasPrefix(out, "alert: job=cert-renew") {
		t.Fatalf("status output=%q", out)
	}
}

// TestStatusSeparatesNoAlertsFromUnreadableStore covers the three states the
// status command has to distinguish. A broken alert store used to render as an
// empty alert list, which is indistinguishable from "no alerts".
func TestStatusSeparatesNoAlertsFromUnreadableStore(t *testing.T) {
	healthy := fixture(t)
	code, out, errOut := run(t, "--root", healthy, "status")
	if code != 0 {
		t.Fatalf("healthy status: %d %s", code, errOut)
	}
	if strings.Contains(out, "alerts: unreadable") {
		t.Fatalf("healthy output claims an unreadable store: %q", out)
	}
	code, out, errOut = run(t, "--root", healthy, "--json", "status")
	if code != 0 {
		t.Fatalf("healthy json status: %d %s", code, errOut)
	}
	if strings.Contains(out, "alertsUnreadable") {
		t.Fatalf("healthy json grew a new field: %q", out)
	}

	broken := fixture(t)
	// A regular file where the alerts directory belongs is unreadable even as
	// root, and keeps the failure reproducible in the test container.
	if err := os.WriteFile(filepath.Join(broken, "etc/idleleo/alerts"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(t, "--root", broken, "status")
	if code != 1 {
		t.Fatalf("unreadable store must exit 1: code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "alerts: unreadable:") {
		t.Fatalf("output=%q", out)
	}
	code, out, errOut = run(t, "--root", broken, "--json", "status")
	if code != 1 {
		t.Fatalf("unreadable store json must exit 1: code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, `"alertsUnreadable": true`) {
		t.Fatalf("json=%q", out)
	}
}

// TestScheduleStatusExitReflectsUnreadableAlerts keeps the schedule status
// command script-visible for the same reason.
func TestScheduleStatusExitReflectsUnreadableAlerts(t *testing.T) {
	root := fixture(t)
	if err := os.WriteFile(filepath.Join(root, "etc/idleleo/alerts"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "schedule", "status")
	if code != 1 {
		t.Fatalf("schedule status: code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "alerts=unreadable ") {
		t.Fatalf("output=%q", out)
	}
}

func TestScheduleAlertCommandWritesAlert(t *testing.T) {
	root := fixture(t)
	code, out, errOut := run(t, "--root", root, "schedule", "alert", "--job", "cert-renew", "--detail", "boom")
	if code != 0 {
		t.Fatalf("schedule alert: %d %s", code, errOut)
	}
	if !strings.Contains(out, "alert=cert-renew") {
		t.Fatalf("output=%q", out)
	}
	b, err := os.ReadFile(filepath.Join(root, "etc/idleleo/alerts/cert-renew.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "boom") || !strings.Contains(string(b), `"result": "failed"`) {
		t.Fatalf("alert=%s", b)
	}
}

// TestScheduleAlertCommandFailsWhenAlertIsLost: the OnFailure unit must not
// report success when the alert never reached disk.
func TestScheduleAlertCommandFailsWhenAlertIsLost(t *testing.T) {
	root := fixture(t)
	if err := os.WriteFile(filepath.Join(root, "etc/idleleo/alerts"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run(t, "--root", root, "schedule", "alert", "--job", "cert-renew", "--detail", "boom")
	if code != 1 {
		t.Fatalf("lost alert must exit 1: code=%d err=%s", code, errOut)
	}
	if !strings.Contains(errOut, "persist alert cert-renew") {
		t.Fatalf("stderr=%q", errOut)
	}
}

// TestScheduleRunExitsNonZeroOnFailedJob guards the systemd OnFailure chain:
// idleleo-alert.service only fires when `idleleo schedule run` exits non-zero,
// so a report that contains a failed job must also set the exit code.
func TestScheduleRunExitsNonZeroOnFailedJob(t *testing.T) {
	root := fixture(t)
	marker := filepath.Join(root, ".idleleo-phase01-sandbox")
	if err := os.WriteFile(marker, []byte("I_ACCEPT_DISPOSABLE_SANDBOX\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "etc/idleleo/schedule/jobs.json")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"schemaVersion":1,"intervalSeconds":3600,"jobs":["geodata-refresh"],"geodataUrl":"http://127.0.0.1:1/geoip.dat"}`
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "schedule", "run")
	if code != 1 {
		t.Fatalf("schedule run with a failed job: code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "result=failed") {
		t.Fatalf("output=%q err=%q", out, errOut)
	}
}

func TestStatusMissingRootCreatesNothing(t *testing.T) {
	root := t.TempDir()
	code, _, _ := run(t, "--root", root, "status")
	if code != 3 {
		t.Fatalf("status missing: %d", code)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("read-only status created files: %v", entries)
	}
}

func TestStatusJSONAndNoWrites(t *testing.T) {
	root := fixture(t)
	before := snapshot(t, root)
	code, out, errOut := run(t, "--root", root, "--json", "status")
	if code != 0 {
		t.Fatalf("status: %d %s", code, errOut)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report["installed"] != true || report["role"] != "node" {
		t.Fatalf("report: %v", report)
	}
	if report["config"].(map[string]any)["matchesMetadata"] != true {
		t.Fatal("metadata sha not matched")
	}
	after := snapshot(t, root)
	if len(before) != len(after) {
		t.Fatal("status changed file set")
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("status changed %s", k)
		}
	}
}

func TestStatusReportsDriftWithoutWriting(t *testing.T) {
	root := fixture(t)
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	meta := map[string]any{
		"schemaVersion": 1, "activeEngine": "xray", "role": "node", "tls": "Reality",
		"runtimeConfigPath": "etc/idleleo/conf/xray/config.json",
		"runtimeSha256":     strings.Repeat("0", 64),
	}
	b, _ := json.Marshal(meta)
	if err := os.WriteFile(metaPath, b, 0644); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)
	code, out, _ := run(t, "--root", root, "--json", "status")
	if code != 0 || !strings.Contains(out, "runtime-config-sha-mismatch") {
		t.Fatalf("drift: %d %q", code, out)
	}
	if after := snapshot(t, root); len(after) != len(before) {
		t.Fatal("drift status wrote files")
	}
}

func TestInspectDoesNotModifyConfig(t *testing.T) {
	root := fixture(t)
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	// Custom dns is an overlay dimension: the generator's own dns section is
	// not operator-owned, so the fixture marks it with a sibling overlay.json.
	overlayPath := filepath.Join(root, "etc/idleleo/conf/xray/overlay.json")
	if err := os.WriteFile(overlayPath, []byte(`{"dns":{"servers":["1.1.1.1"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cfgPath)
	code, out, errOut := run(t, "--root", root, "config", "inspect", "--json")
	if code != 0 {
		t.Fatalf("inspect: %d %s", code, errOut)
	}
	var view map[string]any
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatal(err)
	}
	if view["custom"].(map[string]any)["dns"] != true {
		t.Fatal("dns custom not detected")
	}
	after, _ := os.ReadFile(cfgPath)
	if string(before) != string(after) {
		t.Fatal("inspect modified config")
	}
}

func TestChangeRequiresSandboxMarker(t *testing.T) {
	root := fixture(t)
	code, _, errOut := run(t, "--root", root, "change", "set-inbound-port",
		"--sandbox", root, "--port", "8443", "--validator", "/usr/bin/true")
	if code != 2 || !strings.Contains(errOut, "sandbox") {
		t.Fatalf("sandbox guard: %d %q", code, errOut)
	}
}

func TestChangeSuccessInSandbox(t *testing.T) {
	root := fixture(t)
	if err := os.WriteFile(filepath.Join(root, ".idleleo-phase01-sandbox"), []byte("I_ACCEPT_DISPOSABLE_SANDBOX\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "--json", "change", "set-inbound-port",
		"--sandbox", root, "--port", "8443", "--validator", "/usr/bin/true")
	if code != 0 {
		t.Fatalf("change: %d %s", code, errOut)
	}
	if !strings.Contains(out, "COMMITTED") {
		t.Fatalf("entry: %q", out)
	}
}

func TestUnknownCommand(t *testing.T) {
	if code, _, _ := run(t, "frobnicate"); code != 2 {
		t.Fatalf("unknown command: %d", code)
	}
}

func TestInteractiveMenuExitsOnEOF(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), nil, Options{In: strings.NewReader(""), Out: &out, Err: &errOut, TTY: true})
	if code != 0 || !strings.Contains(out.String(), "开始使用") {
		t.Fatalf("menu: %d %q", code, out.String())
	}
}

func TestJSONWithoutCommandNeverEntersInteractiveMenu(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--json"}, Options{
		In:  strings.NewReader(""),
		Out: &out,
		Err: &errOut,
		TTY: true,
	})
	if code != 2 {
		t.Fatalf("Run() code = %d, want 2", code)
	}
	if out.Len() != 0 {
		t.Fatalf("JSON without a command wrote human output to stdout: %q", out.String())
	}
	if errOut.Len() == 0 {
		t.Fatal("JSON without a command did not explain the rejected invocation on stderr")
	}
}

var _ io.Writer = (*bytes.Buffer)(nil)

// TestSpecFromFlagsExplicitPortFillsPublicPort guards the Round159 defect where
// `--mode tls --port 8443 --keep-config` regenerated the Nginx front on 443:
// the generator only saw an unset public port. An explicit --public-port still
// wins, and omitting --port keeps both values unset.
func TestSpecFromFlagsExplicitPortFillsPublicPort(t *testing.T) {
	spec, err := specFromFlags([]string{"--mode", "tls", "--port", "8443"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Port != 8443 || spec.PublicPort != 8443 {
		t.Fatalf("port/public = %d/%d, want 8443/8443", spec.Port, spec.PublicPort)
	}
	spec, err = specFromFlags([]string{"--mode", "tls", "--port", "8443", "--public-port", "443"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.PublicPort != 443 {
		t.Fatalf("public port = %d, want explicit 443", spec.PublicPort)
	}
	spec, err = specFromFlags([]string{"--mode", "tls"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.PublicPort != 0 {
		t.Fatalf("public port = %d, want unset", spec.PublicPort)
	}
}

// installSandbox prepares a disposable root and an xray stub that accepts
// `version` and `-test`, so the install wiring runs without a real engine.
func installSandbox(t *testing.T) (root, bin string) {
	t.Helper()
	root = t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o600); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, bin
}

// TestInstallWiresFreedomAllowRuleSwitch guards the Install wiring: the CLI must
// pass the documented switch through to deploy.Install, and the default must be
// visible in the machine-readable report instead of being an implicit rewrite.
func TestInstallWiresFreedomAllowRuleSwitch(t *testing.T) {
	run := func(t *testing.T, extra ...string) (map[string]any, []byte) {
		t.Helper()
		root, bin := installSandbox(t)
		args := []string{"--root", root, "--lang", "en", "xray", "install", "--binary", bin,
			"--mode", "none", "--transport", "ws", "--port", "18080", "--allow-non-loopback",
			"--no-service", "--json"}
		args = append(args, extra...)
		var out, errOut bytes.Buffer
		rc := Run(context.Background(), args, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
		if rc != 0 {
			t.Fatalf("install rc=%d stderr=%s", rc, errOut.String())
		}
		var report map[string]any
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("install report is not JSON: %v\n%s", err, out.String())
		}
		body, err := os.ReadFile(filepath.Join(root, "etc/idleleo/conf/xray/config.json"))
		if err != nil {
			t.Fatal(err)
		}
		return report, body
	}

	report, body := run(t)
	if report["freedomAllowRule"] != "added" {
		t.Fatalf("default freedomAllowRule = %v, want added", report["freedomAllowRule"])
	}
	if !strings.Contains(string(body), `"finalRules"`) {
		t.Fatal("the default install did not write the allow rule")
	}

	opted, optedBody := run(t, "--no-freedom-allow-rule")
	if opted["freedomAllowRule"] != "disabled" {
		t.Fatalf("opt-out freedomAllowRule = %v, want disabled", opted["freedomAllowRule"])
	}
	if strings.Contains(string(optedBody), `"finalRules"`) {
		t.Fatal("--no-freedom-allow-rule still wrote the allow rule")
	}
}
