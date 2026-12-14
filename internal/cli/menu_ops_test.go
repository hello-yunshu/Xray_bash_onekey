package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/ops"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
)

func testOpsReport() ops.Report {
	return ops.Report{
		SchemaVersion: 1,
		Status: app.StatusReport{
			Installed: true, Engine: "xray", Role: "node", TLS: "Reality", Transport: "xhttp",
			Service:          runtime.ServiceState{Xray: "active", Nginx: "inactive", Enabled: "enabled"},
			Drift:            []string{"runtime hash differs"},
			Warnings:         []string{"certificate due", "backup old", "third warning"},
			AlertsUnreadable: true, AlertsError: "alert store broken",
		},
		Ports:        []ops.Port{{Port: 443, Protocol: "vless", Listen: "0.0.0.0", Tag: "main"}},
		Certificate:  ops.Certificate{Present: true, DaysLeft: 42},
		LastChange:   &change.Entry{Target: "inbound/main", State: "COMMITTED", UpdatedAt: "2026-12-12T00:00:00Z"},
		Failures:     []change.Entry{{Target: "inbound/old", State: "ROLLBACK_REQUIRED", UpdatedAt: "2026-12-11T00:00:00Z", Reason: "validator failed"}},
		RestartCount: 2,
	}
}

func TestMenuOpsPagesPreserveStateAndDetails(t *testing.T) {
	raw, err := json.Marshal(testOpsReport())
	if err != nil {
		t.Fatal(err)
	}
	pages := menuOpsPages("en", 0, raw, nil)
	if len(pages) != 4 {
		t.Fatalf("pages=%d, want summary/warnings/ports/changes", len(pages))
	}
	summary := menuPageAllText(pages[0])
	for _, want := range []string{"role: node", "Xray: active", "42 days", "Config drift: 1", "alert count as zero", "2 more warning/drift"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary omitted %q:\n%s", want, summary)
		}
	}
	warnings := menuPageAllText(pages[1])
	if !strings.Contains(warnings, "third warning") || !strings.Contains(warnings, "runtime hash differs") {
		t.Fatalf("warning detail page omitted entries: %q", warnings)
	}
	ports := menuPageAllText(pages[2])
	if !strings.Contains(ports, "443") || !strings.Contains(ports, "main") {
		t.Fatalf("port page missing object: %q", ports)
	}
	changes := menuPageAllText(pages[3])
	if !strings.Contains(changes, "ROLLBACK_REQUIRED") || !strings.Contains(changes, "validator failed") {
		t.Fatalf("change page missing failure: %q", changes)
	}
}

func TestMenuOpsStableStatusTokensUseExistingLocalization(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		report := testOpsReport()
		report.Status.Warnings = []string{"metadata-has-no-runtime-sha", "custom-dns-present"}
		report.Status.Drift = []string{"runtime-config-sha-mismatch", "custom-routing-present"}
		summary := menuPageAllText(menuOpsPages(lang, 0, mustMarshalOpsReport(t, report), nil)[0])
		for _, key := range []string{
			"menu.status.warning.metadataNoSHA",
			"menu.status.warning.customDNS",
		} {
			if !strings.Contains(summary, i18n.T(lang, key)) {
				t.Errorf("%s: summary missing localized %s: %q", lang, key, summary)
			}
		}
		details := menuRowsText(menuOpsWarningRows(lang, report))
		for _, want := range []string{
			i18n.T(lang, "menu.status.configMismatch"),
			i18n.T(lang, "menu.status.warning.customRouting"),
		} {
			if !strings.Contains(details, want) {
				t.Errorf("%s: drift detail missing %q: %q", lang, want, details)
			}
		}
		if lang != "en" && strings.Contains(details, "runtime-config-sha-mismatch") {
			t.Errorf("%s: raw drift token was shown instead of its meaning: %q", lang, details)
		}
	}
}

func mustMarshalOpsReport(t *testing.T, report ops.Report) []byte {
	t.Helper()
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMenuOpsSummaryCountsAndSandboxStateStayReadable(t *testing.T) {
	report := testOpsReport()
	report.Status.Service = runtime.ServiceState{Xray: "sandbox-not-queried", Nginx: "sandbox-not-queried", Enabled: "sandbox-not-queried"}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		rows := menuOpsSummaryRows(lang, report)
		joined := menuRowsText(rows)
		for _, count := range []string{"2", "3", "1", "0"} {
			if !strings.Contains(joined, count) {
				t.Errorf("%s: count %s missing from %q", lang, count, joined)
			}
		}
		if !strings.Contains(joined, i18n.T(lang, "menu.service.sandboxNotQueried")) {
			t.Errorf("%s: localized sandbox service state missing: %q", lang, joined)
		}
		raw := mustMarshalOpsReport(t, report)
		pages := menuOpsPages(lang, 0, raw, nil)
		for _, columns := range []int{40, 80} {
			caps := menuTerminalCaps{Columns: columns, Rows: 23}
			for _, sourcePage := range pages[:2] {
				page := menuOpsPageForTerminal(sourcePage, lang, caps)
				for _, row := range pageRowsForCaps(page, caps, false) {
					if width := displayColumns(row.Text); width > columns {
						t.Errorf("%s %d columns: row width %d: %q", lang, columns, width, row.Text)
					}
				}
			}
		}
	}
}

func TestMenuOpsFailureAndInvalidReport(t *testing.T) {
	failed := menuPageAllText(menuOpsPages("en", 1, nil, []byte("systemctl denied"))[0])
	if !strings.Contains(failed, i18n.T("en", "menu.ops.unavailable")) || !strings.Contains(failed, "systemctl denied") {
		t.Fatalf("failure lacks reason: %q", failed)
	}
	invalid := menuPageAllText(menuOpsPages("en", 0, []byte("{"), nil)[0])
	if !strings.Contains(invalid, i18n.T("en", "menu.ops.invalidReport")) {
		t.Fatalf("invalid JSON not explicit: %q", invalid)
	}
}

func TestMenuOpsMainRouteAndLanguageSwitch(t *testing.T) {
	old := menuOpsDispatch
	t.Cleanup(func() { menuOpsDispatch = old })
	raw, _ := json.Marshal(testOpsReport())
	calls := 0
	menuOpsDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		calls++
		return 0, raw, nil
	}
	reader := strings.NewReader("l\n2\n0\n")
	var out, errOut bytes.Buffer
	menuOpsTask(context.Background(), bufio.NewScanner(reader), Options{In: reader, Out: &out, Err: &errOut, TTY: true}, config{lang: "zh"})
	if calls != 1 || !strings.Contains(out.String(), i18n.T("en", "menu.ops.role", "xray", "node", "Reality", "xhttp")) {
		t.Fatalf("language switch did not rebuild ops report without refetch (calls=%d): %q", calls, out.String())
	}

	root := menuInstalledTestRoot(t)
	out.Reset()
	errOut.Reset()
	calls = 0
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("5\nd\n2\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || calls != 1 || !strings.Contains(out.String(), "role: node") {
		t.Fatalf("5/D/2 did not open typed ops: rc=%d calls=%d stderr=%q out=%q", code, calls, errOut.String(), out.String())
	}
}

func menuPageAllText(page menuPage) string {
	var rows []menuRow
	rows = append(rows, page.Summary...)
	for _, section := range page.Sections {
		rows = append(rows, section.Rows...)
	}
	return menuRowsText(rows)
}
