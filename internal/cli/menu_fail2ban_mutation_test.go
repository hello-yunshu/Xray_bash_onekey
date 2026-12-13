package cli

import (
	"context"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuFail2banUninstallIsRegisteredWithLocalizedLabel(t *testing.T) {
	var action menuChoice
	ok := false
	for _, candidate := range menuActions["3"] {
		if menuRouteID(candidate) == "fail2ban-uninstall" {
			action, ok = candidate, true
			break
		}
	}
	if !ok || action.cmd != "fail2ban uninstall" || action.mode != "fail2ban-uninstall" {
		t.Fatalf("uninstall route is not registered: %+v ok=%v", action, ok)
	}
	if action.key != "menu.action.fail2banUninstall" {
		t.Fatalf("uninstall label key=%q", action.key)
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		label := i18n.T(lang, action.key)
		if label == action.key || label == "" {
			t.Fatalf("%s missing uninstall label: %q", lang, label)
		}
	}
}

func TestMenuFail2banInstallShowsValidatedSummaryWithoutPaths(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "1\n0\n")
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		_ = writeJSONNoExit(opts.Out, map[string]any{
			"jails": []any{
				map[string]any{"name": "sshd", "written": true, "logPath": "/private/host/auth.log"},
				map[string]any{"name": "nginx-no-host", "written": false, "reason": "log file does not exist yet: /private/host/sni_error.log"},
			},
			"files":            []string{"/private/host/sshd.local", "/private/host/incremental.local"},
			"warnings":         []string{"left /private/host/third-party.local untouched: it exists but was not created by Idleleo"},
			"serviceRestarted": true,
		})
		return 0
	}
	h.run(t, "confirm-system", "fail2ban install")
	if len(h.calls) != 1 {
		t.Fatalf("calls=%d", len(h.calls))
	}
	text := menuComparableText(h.out.String())
	want := menuComparableText(i18n.T("en", "menu.network.fail2ban.resultInstall", 1, 1, 2, true))
	if !containsComparable(text, want) {
		t.Fatalf("install summary missing %q: %q", want, h.out.String())
	}
	for _, forbidden := range []string{"/private/host", "logPath", "jail=sshd written=true", "left /private"} {
		if containsComparable(text, forbidden) {
			t.Fatalf("raw install detail %q leaked: %q", forbidden, h.out.String())
		}
	}
}

func TestMenuFail2banInstallRejectsInvalidSuccessReport(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "1\n0\n")
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		_ = writeJSONNoExit(opts.Out, map[string]any{"files": []string{}})
		return 0
	}
	h.run(t, "confirm-system", "fail2ban install")
	text := menuComparableText(h.out.String())
	if containsComparable(text, i18n.T("en", "menu.network.result.success")) {
		t.Fatalf("invalid report claimed success: %q", h.out.String())
	}
	if !containsComparable(text, menuComparableText(i18n.T("en", "menu.ops.invalidReport"))) {
		t.Fatalf("invalid report explanation missing: %q", h.out.String())
	}
}

func TestMenuFail2banUninstallSummaryHidesPreservedPaths(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "1\n0\n")
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		_ = writeJSONNoExit(opts.Out, map[string]any{
			"removed":          []string{"/private/host/sshd.local"},
			"preserved":        []string{"/private/host/third-party.local", "/private/host/other.local"},
			"candidates":       []string{},
			"needForce":        false,
			"warnings":         []string{"the fail2ban package is still installed; only the Idleleo jails were removed"},
			"serviceRestarted": false,
		})
		return 0
	}
	h.run(t, "fail2ban-uninstall", "fail2ban uninstall")
	text := menuComparableText(h.out.String())
	want := menuComparableText(i18n.T("en", "menu.network.fail2ban.resultUninstall", 1, 2, false))
	if !containsComparable(text, want) {
		t.Fatalf("uninstall summary missing %q: %q", want, h.out.String())
	}
	if containsComparable(text, "/private/host") {
		t.Fatalf("uninstall paths leaked: %q", h.out.String())
	}
}

func TestMenuFail2banUninstallRejectsMissingPreservedAndRedactsDiagnostic(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "1\n0\n")
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		_ = writeJSONNoExit(opts.Out, map[string]any{"removed": []string{}, "serviceRestarted": false})
		return 0
	}
	h.run(t, "fail2ban-uninstall", "fail2ban uninstall")
	text := menuComparableText(h.out.String())
	if containsComparable(text, menuComparableText(i18n.T("en", "menu.network.fail2ban.resultUninstall", 0, 0, false))) {
		t.Fatalf("incomplete uninstall report showed a complete summary: %q", h.out.String())
	}

	h = newMenuNetworkHarness(t, t.TempDir(), "1\n0\n")
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		_, _ = opts.Err.Write([]byte("unlink /private/host/fail2ban.local: permission denied\n"))
		return 1
	}
	h.run(t, "fail2ban-uninstall", "fail2ban uninstall")
	if containsComparable(h.out.String(), "/private/host") {
		t.Fatalf("failure diagnostic leaked host path: %q", h.out.String())
	}
}

func TestMenuFail2banHidesRawAndExtraStderrPaths(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "1\n0\n")
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		_ = writeJSONNoExit(opts.Out, map[string]any{
			"jails": []any{}, "files": []any{}, "serviceRestarted": false,
			"warning": "unlink /private/host/state: permission denied",
			"raw":     "raw /private/host/secret",
		})
		return 0
	}
	h.run(t, "confirm-system", "fail2ban install")
	if containsComparable(h.out.String(), "/private/host") || containsComparable(h.out.String(), "raw /private") {
		t.Fatalf("raw warning/JSON path leaked: %q", h.out.String())
	}
}

func containsComparable(text, want string) bool {
	return len(want) == 0 || len(text) >= len(want) && (func() bool {
		for i := 0; i+len(want) <= len(text); i++ {
			if text[i:i+len(want)] == want {
				return true
			}
		}
		return false
	})()
}
