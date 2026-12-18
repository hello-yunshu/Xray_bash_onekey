package cli

import (
	"bufio"
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func testMenuFail2banReport() map[string]any {
	return map[string]any{
		"installed": true,
		"jails": []any{
			map[string]any{"name": "sshd", "currentlyBanned": float64(2), "totalBanned": float64(9), "bannedIPs": []any{"203.0.113.10", "/private/host/ip"}},
			map[string]any{"name": "nginx-idleleo", "currentlyBanned": float64(1), "totalBanned": float64(4), "bannedIPs": []any{"198.51.100.20"}},
		},
		"raw": "raw status with /private/host and 203.0.113.10",
	}
}

func TestMenuFail2banStatusCountsWithoutBannedIPs(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		text := menuRowsText(menuNetworkFail2banStatusRows(lang, testMenuFail2banReport()))
		want := i18n.T(lang, "menu.network.fail2ban.status.totals", 2, 3, 13)
		if !strings.Contains(text, want) {
			t.Errorf("%s totals missing %q: %q", lang, want, text)
		}
		details := menuRowsText(menuNetworkFail2banDetailRows(lang, testMenuFail2banReport()))
		for _, want := range []string{"sshd", "nginx-idleleo", i18n.T(lang, "menu.network.fail2ban.status.rawAvailable")} {
			if !strings.Contains(details, want) {
				t.Errorf("%s details missing %q: %q", lang, want, details)
			}
		}
		for _, want := range []string{i18n.T(lang, "menu.network.fail2ban.status.note")} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s missing B object-list guidance %q: %q", lang, want, text)
			}
		}
		for _, leaked := range []string{"203.0.113.10", "198.51.100.20", "/private/host", "raw status with"} {
			if strings.Contains(text+details, leaked) {
				t.Fatalf("%s leaked %q outside the explicit B object list: %q", lang, leaked, text+details)
			}
		}
	}
}

func TestMenuFail2banStatusNotInstalledAndInvalidReport(t *testing.T) {
	text := menuRowsText(menuNetworkFail2banStatusRows("en", map[string]any{"installed": false, "jails": []any{}}))
	if !strings.Contains(text, i18n.T("en", "menu.network.fail2ban.status.notInstalled")) {
		t.Fatalf("not-installed state missing: %q", text)
	}
	if strings.Contains(text, i18n.T("en", "menu.network.fail2ban.status.installed")) {
		t.Fatalf("not-installed shown as available success: %q", text)
	}

	h := newMenuNetworkHarness(t, t.TempDir(), "0\n")
	old := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = old })
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		_ = writeJSONNoExit(opts.Out, map[string]any{"jails": []any{}})
		return 0
	}
	selected := menuChoice{key: "menu.action.fail2ban", cmd: "fail2ban status", mode: "fail2ban-status"}
	menuNetworkFail2banStatus(context.Background(), bufio.NewScanner(h.in), h.opts, h.cfg, selected)
	if !strings.Contains(menuComparableText(h.out.String()), menuComparableText(i18n.T("en", "menu.network.fail2ban.status.unavailable"))) {
		t.Fatalf("missing installed field did not fail closed: %q", h.out.String())
	}
}

func TestMenuFail2banRejectsIncompleteOrContradictoryReports(t *testing.T) {
	tests := map[string]map[string]any{
		"missing jails":       {"installed": true},
		"wrong jails type":    {"installed": true, "jails": "sshd"},
		"non-object jail":     {"installed": true, "jails": []any{"sshd"}},
		"missing name":        {"installed": true, "jails": []any{map[string]any{"currentlyBanned": float64(0), "totalBanned": float64(0)}}},
		"unsafe name":         {"installed": true, "jails": []any{map[string]any{"name": "/private/host", "currentlyBanned": float64(0), "totalBanned": float64(0)}}},
		"missing current":     {"installed": true, "jails": []any{map[string]any{"name": "sshd", "totalBanned": float64(1)}}},
		"missing total":       {"installed": true, "jails": []any{map[string]any{"name": "sshd", "currentlyBanned": float64(1)}}},
		"negative current":    {"installed": true, "jails": []any{map[string]any{"name": "sshd", "currentlyBanned": float64(-1), "totalBanned": float64(1)}}},
		"fractional total":    {"installed": true, "jails": []any{map[string]any{"name": "sshd", "currentlyBanned": float64(1), "totalBanned": float64(1.5)}}},
		"string counter":      {"installed": true, "jails": []any{map[string]any{"name": "sshd", "currentlyBanned": "1", "totalBanned": float64(1)}}},
		"not-installed casts": {"installed": false, "jails": []any{map[string]any{"name": "sshd"}}},
	}
	for name, report := range tests {
		t.Run(name, func(t *testing.T) {
			if _, ok := menuNetworkFail2banReportView(report); ok {
				t.Fatalf("invalid report accepted: %#v", report)
			}
			text := menuRowsText(menuNetworkFail2banStatusRows("en", report))
			want := i18n.T("en", "menu.network.fail2ban.status.unavailable")
			if !strings.Contains(text, want) || strings.Contains(text, "Jails: 0") {
				t.Fatalf("invalid report did not fail closed: %q", text)
			}
		})
	}
}

func TestMenuFail2banFailurePageHidesRawDiagnosticAndCanRecheck(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "r\n0\n")
	old := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = old })
	calls := 0
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		calls++
		_, _ = opts.Err.Write([]byte("fail2ban-client status sshd failed: banned IP 203.0.113.10 at /private/host\n"))
		if calls == 1 {
			return 1
		}
		_ = writeJSONNoExit(opts.Out, testMenuFail2banReport())
		return 0
	}
	selected := menuActionByCmd(t, "3", "fail2ban status")
	if !runMenuNetworkTask(context.Background(), bufio.NewScanner(h.in), h.opts, h.cfg, selected, emptyMenuDailyData()) {
		t.Fatal("route not owned")
	}
	raw := stripTerminalControls(h.out.String())
	for _, leaked := range []string{"203.0.113.10", "/private/host", "fail2ban-client status sshd failed"} {
		if strings.Contains(raw, leaked) {
			t.Fatalf("failure page leaked %q: %q", leaked, raw)
		}
	}
	if !strings.Contains(menuComparableText(raw), menuComparableText(i18n.T("en", "menu.network.fail2ban.status.unavailable"))) {
		t.Fatalf("localized unavailable message missing: %q", raw)
	}
	if calls != 2 {
		t.Fatalf("calls=%d, want initial failure plus read-only recheck", calls)
	}
}

func TestMenuFail2banStatusRecheckReadOnly(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "r\n0\n")
	old := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = old })
	calls := 0
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		calls++
		if cmd != "fail2ban" || strings.Join(args, " ") != "status" {
			t.Fatalf("non-status command: %s %v", cmd, args)
		}
		_ = writeJSONNoExit(opts.Out, testMenuFail2banReport())
		return 0
	}
	selected := menuActionByCmd(t, "3", "fail2ban status")
	if selected.mode != "fail2ban-status" {
		t.Fatalf("menu route mode = %q, want fail2ban-status", selected.mode)
	}
	if !runMenuNetworkTask(context.Background(), bufio.NewScanner(h.in), h.opts, h.cfg, selected, emptyMenuDailyData()) {
		t.Fatal("registered Fail2ban status route was not owned by the structured page")
	}
	if calls != 2 || h.err.Len() != 0 {
		t.Fatalf("calls=%d stderr=%q", calls, h.err.String())
	}
}
