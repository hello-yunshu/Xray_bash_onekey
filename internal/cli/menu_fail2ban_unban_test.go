package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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
