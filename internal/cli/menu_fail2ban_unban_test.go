package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func testFail2banBanReport() map[string]any {
	return map[string]any{
		"installed": true,
		"jails": []any{
			map[string]any{
				"name": "sshd", "currentlyBanned": float64(2), "totalBanned": float64(4),
				"bannedIPs": []any{"203.0.113.10", "2001:db8::10"},
			},
		},
	}
}

func TestMenuFail2banUnbanRequiresSelectionAndConfirmation(t *testing.T) {
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	calls := [][]string{}
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		calls = append(calls, append([]string(nil), args...))
		return 0
	}
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "default no", input: "1\n\n"},
		{name: "explicit cancel", input: "1\n0\n"},
		{name: "zero at selection", input: "0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			in := strings.NewReader(tc.input)
			var out bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &out, TTY: true}
			cfg := config{lang: "en"}
			refresh := menuNetworkFail2banUnban(t.Context(), bufio.NewScanner(in), opts, cfg, testFail2banBanReport())
			if refresh {
				t.Fatal("cancelled unban requested a refresh as if a mutation occurred")
			}
			if len(calls) != 0 {
				t.Fatalf("cancelled unban dispatched: %+v", calls)
			}
		})
	}
}

func TestMenuFail2banUnbanSelectedObjectAndVerifiedReport(t *testing.T) {
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	var gotArgs []string
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		if cmd != "fail2ban" || len(args) < 2 || args[0] != "unban" {
			t.Fatalf("unexpected command %s %v", cmd, args)
		}
		gotArgs = append([]string(nil), args...)
		_ = writeJSONNoExit(opts.Out, map[string]any{
			"jail": "sshd", "ip": "203.0.113.10", "wasBanned": true,
			"unbanned": true, "alreadyAbsent": false, "remainingIPs": []string{"2001:db8::10"},
		})
		return 0
	}
	in := strings.NewReader("1\n1\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	if !menuNetworkFail2banUnban(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, testFail2banBanReport()) {
		t.Fatal("successful unban should ask the status loop to refresh")
	}
	values := networkArgsMap(gotArgs)
	if values["--jail"] != "sshd" || values["--ip"] != "203.0.113.10" {
		t.Fatalf("unban args=%v", gotArgs)
	}
	text := menuComparableText(menuLogDisplayText(out.String()))
	for _, want := range []string{
		i18n.T("en", "menu.network.fail2ban.unban.success", "203.0.113.10", "sshd"),
		i18n.T("en", "menu.network.fail2ban.unban.remaining", 1),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("missing result %q in %s", want, out.String())
		}
	}
}

func TestMenuFail2banUnbanRejectsInvalidOrContradictoryReports(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report map[string]any
	}{
		{name: "missing banned IP list", report: map[string]any{"installed": true, "jails": []any{map[string]any{"name": "sshd", "currentlyBanned": float64(0), "totalBanned": float64(0)}}}},
		{name: "invalid IP", report: map[string]any{"installed": true, "jails": []any{map[string]any{"name": "sshd", "currentlyBanned": float64(1), "totalBanned": float64(1), "bannedIPs": []any{"not-an-ip"}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			original := menuNetworkDispatchCommand
			t.Cleanup(func() { menuNetworkDispatchCommand = original })
			menuNetworkDispatchCommand = func(context.Context, Options, config, string, []string) int { called = true; return 0 }
			in := strings.NewReader("0\n")
			var out bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &out, TTY: true}
			menuNetworkFail2banUnban(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, tc.report)
			if called {
				t.Fatal("invalid report reached unban dispatch")
			}
			text := menuComparableText(menuLogDisplayText(out.String()))
			if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.network.fail2ban.status.unavailable"))) {
				t.Fatalf("missing fail-closed message: %s", out.String())
			}
		})
	}

	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		var parsed struct {
			Jail string `json:"jail"`
			IP   string `json:"ip"`
		}
		values := networkArgsMap(args)
		parsed.Jail, parsed.IP = values["--jail"], values["--ip"]
		_ = writeJSONNoExit(opts.Out, map[string]any{
			"jail": parsed.Jail, "ip": parsed.IP, "unbanned": true,
			"alreadyAbsent": false, "remainingIPs": []string{parsed.IP},
		})
		return 0
	}
	in := strings.NewReader("1\n1\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	menuNetworkFail2banUnban(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, testFail2banBanReport())
	text := menuComparableText(menuLogDisplayText(out.String()))
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.network.fail2ban.unban.stillBanned"))) {
		t.Fatalf("target still present must fail closed: %s", out.String())
	}
}

func TestMenuFail2banUnbanPaginatesObjectsWithIndependentKeys(t *testing.T) {
	report := testFail2banBanReport()
	jail := report["jails"].([]any)[0].(map[string]any)
	ips := make([]any, 0, 10)
	for i := 0; i < 10; i++ {
		ips = append(ips, fmt.Sprintf("203.0.113.%d", i+1))
	}
	jail["bannedIPs"] = ips
	jail["currentlyBanned"] = float64(10)
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	var got []string
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		got = append([]string(nil), args...)
		_ = writeJSONNoExit(opts.Out, map[string]any{"jail": "sshd", "ip": got[4], "unbanned": true, "alreadyAbsent": false, "remainingIPs": []any{}})
		return 0
	}
	// A -> second batch item 2 (global IP index 9), confirm, result return.
	in := strings.NewReader("a\n2\n1\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	if !menuNetworkFail2banUnban(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report) {
		t.Fatal("expected refresh after unban")
	}
	if len(got) != 5 || got[4] != "203.0.113.10" {
		t.Fatalf("A-page selection args=%v, want second object on second page 203.0.113.10", got)
	}
	if strings.Contains(out.String(), "Next page (N)") || strings.Contains(out.String(), "N/P changes pages") {
		t.Fatalf("stale N/P guidance remains after A/Z pagination: %s", out.String())
	}
}

func TestMenuFail2banUnbanShortTerminalPagesByRenderedCapacity(t *testing.T) {
	report := testFail2banBanReport()
	jail := report["jails"].([]any)[0].(map[string]any)
	ips := make([]any, 0, 10)
	for i := 0; i < 10; i++ {
		ips = append(ips, fmt.Sprintf("203.0.113.%d", i+1))
	}
	jail["bannedIPs"] = ips
	jail["currentlyBanned"] = float64(10)
	t.Setenv("COLUMNS", "20")
	// Non-PTY environment dimensions have a supported lower bound of 20;
	// narrow object rows wrap, while real short PTY heights are captured alone.
	t.Setenv("LINES", "24")

	t.Run("next starts after every visible object and previous returns", func(t *testing.T) {
		original := menuNetworkDispatchCommand
		t.Cleanup(func() { menuNetworkDispatchCommand = original })
		var gotIP string
		menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
			values := networkArgsMap(args)
			gotIP = values["--ip"]
			_ = writeJSONNoExit(opts.Out, map[string]any{
				"jail": values["--jail"], "ip": gotIP, "unbanned": true,
				"alreadyAbsent": false, "remainingIPs": []any{},
			})
			return 0
		}
		// Capture page 1, advance by its actual capacity, go back, then advance
		// again and select the first object on the second page.
		in := strings.NewReader("a\nz\na\n1\n1\n0\n")
		var out bytes.Buffer
		opts := Options{In: in, Out: &out, Err: &out, TTY: true}
		menuNetworkFail2banUnban(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report)
		if gotIP == "" {
			t.Fatal("no unban dispatched")
		}
		// The exact first-page capacity depends on localized wrapping. Derive
		// it from the first rendered page rather than hard-coding 8 or 1.
		firstPage := strings.Split(menuLogDisplayText(out.String()), "A  ")[0]
		visible := 0
		for i := 1; i <= 8; i++ {
			if strings.Contains(firstPage, fmt.Sprintf("%d  203.0.113.%d", i, i)) {
				visible++
			}
		}
		if visible == 0 || visible >= 8 {
			t.Fatalf("test requires a reduced first page, got %d objects: %s", visible, firstPage)
		}
		want := fmt.Sprintf("203.0.113.%d", visible+1)
		if gotIP != want {
			t.Fatalf("selected %s after A/Z/A, want first object after %d visible rows %s", gotIP, visible, want)
		}
	})
}

func TestMenuFail2banUnbanCanonicalizesIPv6ForRemainingList(t *testing.T) {
	report := testFail2banBanReport()
	jail := report["jails"].([]any)[0].(map[string]any)
	jail["bannedIPs"] = []any{"2001:db8::10"}
	jail["currentlyBanned"] = float64(1)
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		_ = writeJSONNoExit(opts.Out, map[string]any{
			"jail": "sshd", "ip": "2001:db8::10", "unbanned": true, "alreadyAbsent": false,
			"remainingIPs": []any{"2001:0db8:0000:0000:0000:0000:0000:0010"},
		})
		return 0
	}
	in := strings.NewReader("1\n1\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	menuNetworkFail2banUnban(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report)
	text := menuComparableText(menuLogDisplayText(out.String()))
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.network.fail2ban.unban.stillBanned"))) {
		t.Fatalf("equivalent expanded IPv6 must be recognized as still banned: %s", out.String())
	}
}

func TestMenuFail2banUnbanFailureHidesHostPaths(t *testing.T) {
	report := testFail2banBanReport()
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		_, _ = opts.Err.Write([]byte("unban failed at /private/host/fail2ban.sock permission denied\n"))
		return 1
	}
	in := strings.NewReader("1\n1\n0\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	menuNetworkFail2banUnban(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report)
	if strings.Contains(out.String(), "/private/host") {
		t.Fatalf("failure leaked host path: %s", out.String())
	}
}

func TestMenuFail2banUnbanTranslationsKeepIPBeforeJailArgument(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, key := range []string{"menu.network.fail2ban.unban.confirm", "menu.network.fail2ban.unban.success", "menu.network.fail2ban.unban.alreadyAbsent"} {
			text := i18n.T(lang, key, "203.0.113.250", "nginx-badbots")
			ipAt := strings.Index(text, "203.0.113.250")
			jailAt := strings.Index(text, "nginx-badbots")
			if ipAt < 0 || jailAt < 0 || ipAt > jailAt {
				t.Fatalf("%s %s has wrong argument order: %q", lang, key, text)
			}
		}
	}
}

func TestMenuFail2banStatusReportParsesBannedIPs(t *testing.T) {
	raw, _ := json.Marshal(testFail2banBanReport())
	var report map[string]any
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	view, ok := menuNetworkFail2banReportView(report)
	if !ok || len(view.jails) != 1 {
		t.Fatalf("unexpected view: %+v ok=%v", view, ok)
	}
	items, ok := menuNetworkFail2banBannedIPs(report)
	if !ok || len(items) != 2 || items[1].ip != "2001:db8::10" {
		t.Fatalf("unexpected flattened bans: %+v ok=%v", items, ok)
	}
}
