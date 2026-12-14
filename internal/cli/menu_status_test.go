package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
)

func testMenuStatusReport() app.StatusReport {
	return app.StatusReport{
		SchemaVersion: 1,
		Installed:     true,
		Engine:        "xray",
		Role:          "node",
		TLS:           "Reality",
		Transport:     "raw",
		Config:        app.ConfigStatus{MatchesMetadata: false},
		Service:       runtime.ServiceState{Xray: "active", Nginx: "inactive", Enabled: "enabled"},
		Drift:         []string{"runtime-config-sha-mismatch"},
		Warnings:      []string{"custom-dns-present", "custom-routing-present", "third raw warning"},
		Alerts:        []schedule.Alert{{Job: "cert-renew", Result: "failed", At: "2026-12-13T00:00:00Z", Detail: "renewal failed"}},
	}
}

func TestMenuStatusSummaryLocalizesStateAndStableWarnings(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		report := testMenuStatusReport()
		page := menuPage{Summary: menuStatusSummaryRows(lang, report)}
		text := menuPageAllText(page)
		for _, want := range []string{
			i18n.T(lang, "menu.ops.role", "xray", "node", "Reality", "raw"),
			i18n.T(lang, "menu.status.configMismatch"),
			i18n.T(lang, "menu.status.counts", 1, 3, 1),
			i18n.T(lang, "menu.status.warning.customDNS"),
			i18n.T(lang, "menu.status.warning.customRouting"),
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s status summary omitted %q: %q", lang, want, text)
			}
		}
		if strings.Contains(text, "custom-dns-present") || strings.Contains(text, "custom-routing-present") {
			t.Errorf("%s stable warning was not localized: %q", lang, text)
		}
	}
}

func TestMenuStatusDetailsRetainRawUnknownsAndAlertReadFailure(t *testing.T) {
	report := testMenuStatusReport()
	report.AlertsUnreadable = true
	report.AlertsError = "/private/alert-store: permission denied"
	rows := menuStatusDetailRows("en", report, []byte("status diagnostic"))
	text := menuRowsText(rows)
	for _, want := range []string{
		"third raw warning", "cert-renew", "failed", "renewal failed",
		"alert count as zero", "status diagnostic", "permission denied",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("status details omitted %q: %q", want, text)
		}
	}
}

func TestMenuStatusTaskUsesTypedJSONAndReturns(t *testing.T) {
	old := menuStatusDispatch
	t.Cleanup(func() { menuStatusDispatch = old })
	raw, _ := json.Marshal(testMenuStatusReport())
	calls := 0
	menuStatusDispatch = func(_ context.Context, _ Options, _ config, cmd string, args []string) (int, []byte, []byte) {
		calls++
		if cmd != "status" || len(args) != 1 || args[0] != "--json" {
			t.Fatalf("unexpected status dispatch: %s %v", cmd, args)
		}
		return 1, raw, []byte("alert store degraded")
	}
	reader := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	menuStatusTask(context.Background(), bufio.NewScanner(reader), Options{In: reader, Out: &out, Err: &errOut, TTY: true}, config{lang: "en"})
	if calls != 1 {
		t.Fatalf("status calls=%d, want one", calls)
	}
	if !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.status.configMismatch"))) || strings.Contains(out.String(), "schemaVersion") {
		t.Fatalf("typed status page missing or leaked JSON: %q", out.String())
	}
}

func TestMenuStatusTaskLanguageSwitchRebuildsRows(t *testing.T) {
	oldDispatch, oldLang := menuStatusDispatch, menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() { menuStatusDispatch = oldDispatch; menuSessionLang = oldLang })
	raw, _ := json.Marshal(testMenuStatusReport())
	menuStatusDispatch = func(_ context.Context, _ Options, _ config, _ string, _ []string) (int, []byte, []byte) {
		return 0, raw, nil
	}
	reader := strings.NewReader("L\n2\n0\n")
	var out, errOut bytes.Buffer
	menuStatusTask(context.Background(), bufio.NewScanner(reader), Options{In: reader, Out: &out, Err: &errOut, TTY: true}, config{lang: "zh"})
	if strings.Contains(errOut.String(), i18n.T("zh", "menu.invalid")) {
		t.Fatalf("language key was not handled: %q", errOut.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.status.configMismatch"))) {
		t.Fatalf("status rows did not rebuild in English: %q", out.String())
	}
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.result.return.diagnostics"))) {
		t.Fatalf("diagnostics return footer missing: %q", out.String())
	}
	if strings.Contains(text, menuComparableText(i18n.T("en", "menu.result.return"))) {
		t.Fatalf("status page incorrectly promises return to users: %q", out.String())
	}
}

func TestMenuStatusCompactAndNotInstalledStates(t *testing.T) {
	report := testMenuStatusReport()
	page := menuPage{
		Title:      i18n.T("fr", "menu.action.status"),
		Breadcrumb: i18n.T("fr", "menu.ia.diagnostics"),
		Summary:    menuStatusSummaryRows("fr", report),
	}
	info := renderTerminalMenuPage(&bytes.Buffer{}, menuTerminalCaps{Columns: 40, Rows: 24}, page)
	if info.NeedsScroll {
		t.Fatalf("40x24 status summary needs scroll: %+v", info)
	}
	notInstalled := menuPageAllText(menuPage{Summary: menuStatusSummaryRows("en", app.StatusReport{SchemaVersion: 1})})
	if !strings.Contains(notInstalled, i18n.T("en", "menu.ops.notInstalled")) {
		t.Fatalf("not-installed state missing: %q", notInstalled)
	}
}

func TestMenuStatusMainRoute(t *testing.T) {
	old := menuStatusDispatch
	t.Cleanup(func() { menuStatusDispatch = old })
	raw, _ := json.Marshal(testMenuStatusReport())
	calls := 0
	menuStatusDispatch = func(_ context.Context, _ Options, _ config, _ string, _ []string) (int, []byte, []byte) {
		calls++
		return 0, raw, nil
	}
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("5\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || calls != 1 || !strings.Contains(out.String(), "Configuration differs") {
		t.Fatalf("5/1 did not open typed status: rc=%d calls=%d stderr=%q out=%q", code, calls, errOut.String(), out.String())
	}
}
