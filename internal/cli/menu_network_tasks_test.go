package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

type menuNetworkCall struct {
	cmd  string
	args []string
}

type menuNetworkHarness struct {
	root       string
	cfg        config
	opts       Options
	in         *strings.Reader
	out        bytes.Buffer
	err        bytes.Buffer
	calls      []menuNetworkCall
	coreInputs []string
}

func newMenuNetworkHarness(t *testing.T, root, input string) *menuNetworkHarness {
	t.Helper()
	oldDispatch := menuNetworkDispatchCommand
	oldContainer := menuNetworkInContainer
	oldGuard := menuNetworkGuardStatus
	oldLang := menuSessionLang
	menuSessionLang = ""
	menuNetworkInContainer = func() bool { return false }
	h := &menuNetworkHarness{root: root, cfg: config{root: root, lang: "en"}}
	h.in = strings.NewReader(input)
	h.opts = Options{In: h.in, Out: &h.out, Err: &h.err, TTY: true}
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		if cmd == "xray" && len(args) >= 2 && args[0] == "block" && args[1] == "off" && opts.In != nil {
			raw, _ := io.ReadAll(opts.In)
			h.coreInputs = append(h.coreInputs, string(raw))
		}
		// Exercise the same JSON capture path as production without touching
		// host services. Individual tests can replace this function for errors.
		_ = writeJSONNoExit(opts.Out, map[string]any{})
		return 0
	}
	t.Cleanup(func() {
		menuNetworkDispatchCommand = oldDispatch
		menuNetworkInContainer = oldContainer
		menuNetworkGuardStatus = oldGuard
		menuSessionLang = oldLang
	})
	return h
}

func (h *menuNetworkHarness) run(t *testing.T, mode, cmd string) bool {
	t.Helper()
	scanner := bufio.NewScanner(h.in)
	scanner.Buffer(make([]byte, 1024), 16*1024)
	selected := menuChoice{mode: mode, cmd: cmd}
	return runMenuNetworkTask(context.Background(), scanner, h.opts, h.cfg, selected, menuDailyData{})
}

func (h *menuNetworkHarness) lastArgs(t *testing.T) []string {
	t.Helper()
	if len(h.calls) != 1 {
		t.Fatalf("dispatch calls=%d, want 1: %+v; stderr=%s", len(h.calls), h.calls, h.err.String())
	}
	return h.calls[0].args
}

func networkArgsMap(args []string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			out[args[i]] = args[i+1]
			i++
		}
	}
	return out
}

func seedMenuFirewallState(t *testing.T, root string) {
	t.Helper()
	writeMenuDailyFixture(t, root, "etc/idleleo/managed_ports.json",
		[]byte(`{"tcp":[443,8443],"udp":[443]}`), 0o600)
	writeMenuDailyFixture(t, root, "etc/idleleo/managed_families.json",
		[]byte(`["iptables"]`), 0o600)

	// Status performs read-only presence checks. A successful check makes the
	// fixture independent of whether the host has iptables installed.
	bin := t.TempDir()
	for _, name := range []string{"iptables", "ip6tables"} {
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestMenuNetworkFirewallBlankInputsPreserveCurrentPorts(t *testing.T) {
	root := t.TempDir()
	seedMenuFirewallState(t, root)
	h := newMenuNetworkHarness(t, root, "\n\n1\n1\n")

	if handled := h.run(t, "confirm-net", "net firewall apply"); !handled {
		t.Fatal("confirm-net was not handled")
	}
	args := networkArgsMap(h.lastArgs(t))
	if args["--tcp"] != "443,8443" || args["--udp"] != "443" {
		t.Fatalf("blank inputs did not preserve current ports: %#v", args)
	}
	if args["--family"] != "auto" {
		t.Fatalf("family=%q, want explicit auto", args["--family"])
	}
}

func TestMenuNetworkFirewallCancelAndDefaultNoHaveZeroDispatch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "cancel port prompt", input: "0\n"},
		{name: "EOF after defaults", input: "\n\n1\n"},
		{name: "default confirmation is No", input: "\n\n1\n\n"},
		{name: "explicit zero confirmation", input: "\n\n1\n0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			seedMenuFirewallState(t, root)
			before := snapshot(t, root)
			h := newMenuNetworkHarness(t, root, tc.input)
			h.run(t, "confirm-net", "net firewall apply")
			if len(h.calls) != 0 {
				t.Fatalf("cancellation dispatched: %+v", h.calls)
			}
			if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
				t.Fatal("cancellation changed the firewall sandbox")
			}
		})
	}
}

func TestMenuNetworkFirewallInvalidPortRetriesBeforeDispatch(t *testing.T) {
	root := t.TempDir()
	seedMenuFirewallState(t, root)
	h := newMenuNetworkHarness(t, root, "70000\n8443\n\n1\n1\n")
	h.run(t, "confirm-net", "net firewall apply")
	if len(h.calls) != 1 {
		t.Fatalf("invalid first port prevented valid retry: calls=%d stderr=%s", len(h.calls), h.err.String())
	}
	if !strings.Contains(h.err.String(), "invalid port") {
		t.Fatalf("invalid port was not explained locally: %q", h.err.String())
	}
	if got := networkArgsMap(h.calls[0].args)["--tcp"]; got != "8443" {
		t.Fatalf("tcp=%q, want retried value 8443", got)
	}
}

func TestMenuNetworkGuardDecoyCollectsOnlyBusinessParameters(t *testing.T) {
	root := t.TempDir()
	h := newMenuNetworkHarness(t, root, "3\n\n\n1\n")
	menuNetworkGuardStatus = func(root string) (deploy.SNIGuardStatus, error) {
		return deploy.SNIGuardStatus{DecoyDomain: "decoy.example.test"}, nil
	}
	h.run(t, "guard-policy", "xray guard set")
	args := h.lastArgs(t)
	values := networkArgsMap(args)
	if values["--policy"] != "decoy" || values["--decoy-domain"] != "decoy.example.test" {
		t.Fatalf("decoy args=%#v", values)
	}
	for _, forbidden := range []string{"--validator", "--systemd", "--service"} {
		if strings.Contains(strings.Join(args, " "), forbidden) {
			t.Fatalf("menu asked for an internal path: %v", args)
		}
	}
	for _, optional := range []string{"--decoy-cert", "--decoy-key", "--decoy-ip"} {
		if _, ok := values[optional]; ok {
			t.Fatalf("blank optional %s should let core use its default: %v", optional, args)
		}
	}
}

func TestMenuNetworkFail2banInstallAndUninstallUseConfirmedCoreFlags(t *testing.T) {
	t.Run("install default no", func(t *testing.T) {
		h := newMenuNetworkHarness(t, t.TempDir(), "\n")
		h.run(t, "confirm-system", "fail2ban install")
		if len(h.calls) != 0 {
			t.Fatalf("default No dispatched: %+v", h.calls)
		}
	})
	t.Run("install yes", func(t *testing.T) {
		h := newMenuNetworkHarness(t, t.TempDir(), "1\n")
		h.run(t, "confirm-system", "fail2ban install")
		if h.calls[0].cmd != "fail2ban" || strings.Join(h.calls[0].args, " ") != "install" {
			// JSON output is selected with cfg.json, not an extra argv token.
			t.Fatalf("unexpected install call: %+v", h.calls[0])
		}
	})
	t.Run("uninstall first attempt does not force", func(t *testing.T) {
		h := newMenuNetworkHarness(t, t.TempDir(), "1\n")
		h.run(t, "fail2ban-uninstall", "fail2ban uninstall")
		if got := strings.Join(h.lastArgs(t), " "); got != "uninstall" {
			t.Fatalf("uninstall args=%q", got)
		}
	})
	for _, tc := range []struct {
		name      string
		second    string
		wantCalls int
	}{
		{name: "missing manifest second confirmation default No", second: "\n", wantCalls: 1},
		{name: "missing manifest explicitly confirms force", second: "1\n", wantCalls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMenuNetworkHarness(t, t.TempDir(), "1\n"+tc.second)
			menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
				h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
				if !hasFlag(args, "--force") {
					_ = writeJSONNoExit(opts.Out, map[string]any{
						"needForce":  true,
						"candidates": []string{"/etc/fail2ban/jail.d/sshd.local"},
					})
					return 2
				}
				_ = writeJSONNoExit(opts.Out, map[string]any{"removed": []string{}, "serviceRestarted": false})
				return 0
			}
			h.run(t, "fail2ban-uninstall", "fail2ban uninstall")
			if len(h.calls) != tc.wantCalls {
				t.Fatalf("dispatch calls=%d, want %d: %+v", len(h.calls), tc.wantCalls, h.calls)
			}
			if tc.wantCalls == 2 && !hasFlag(h.calls[1].args, "--force") {
				t.Fatalf("confirmed retry lacked --force: %v", h.calls[1].args)
			}
		})
	}
}

func TestMenuNetworkBalanceAddAndRemove(t *testing.T) {
	t.Run("add", func(t *testing.T) {
		root := seedBalanceCLI(t, "Reality", "primary")
		h := newMenuNetworkHarness(t, root, "1\n10.0.0.3\n8443\n\n1\n")
		h.run(t, "balance-add", "xray balance add")
		if h.calls[0].cmd != "xray" {
			t.Fatalf("cmd=%q", h.calls[0].cmd)
		}
		args := h.calls[0].args
		if len(args) < 2 || args[0] != "balance" || args[1] != "add" {
			t.Fatalf("balance command=%v", args)
		}
		values := networkArgsMap(args[2:])
		if values["--upstream"] != "reality" || values["--host"] != "10.0.0.3" ||
			values["--port"] != "8443" || values["--weight"] != "50" {
			t.Fatalf("add args=%#v", values)
		}
	})
	t.Run("Persian digits normalized before core argv", func(t *testing.T) {
		root := seedBalanceCLI(t, "Reality", "primary")
		h := newMenuNetworkHarness(t, root, "1\n10.0.0.3\n۸۴۴۳\n۵۰\n1\n")
		h.run(t, "balance-add", "xray balance add")
		if len(h.calls) != 1 {
			t.Fatalf("calls=%d, want one confirmed dispatch; stderr=%s", len(h.calls), h.err.String())
		}
		values := networkArgsMap(h.calls[0].args[2:])
		if values["--port"] != "8443" || values["--weight"] != "50" {
			t.Fatalf("localized digits reached core unchanged: %#v", values)
		}
	})
	t.Run("remove selected backend", func(t *testing.T) {
		root := seedBalanceCLI(t, "Reality", "primary")
		// readBalanceBackends sorts by host, so 10.0.0.2 is option 1 and
		// 127.0.0.1 is option 2. Select the non-loopback backend.
		h := newMenuNetworkHarness(t, root, "1\n1\n1\n")
		h.run(t, "balance-remove", "xray balance remove")
		values := networkArgsMap(h.calls[0].args[2:])
		if values["--host"] != "10.0.0.2" || values["--port"] != "8443" {
			t.Fatalf("selected wrong backend: %#v", values)
		}
	})
}

func TestMenuNetworkBalanceWarningsAreLocalizedAndUnknownDiagnosticsPreserved(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, warning := range []string{menuBalanceNoProbeWarning, menuBalanceReloadWarning} {
			got := menuNetworkWarningText(lang, warning)
			if got == warning {
				t.Fatalf("%s: known warning was not mapped: %q", lang, warning)
			}
			if got == "" || strings.Contains(got, "menu.network.balance.warning") {
				t.Fatalf("%s: missing catalog translation: %q", lang, got)
			}
		}
	}
	const unknown = "external nginx diagnostic kept verbatim"
	if got := menuNetworkWarningText("zh", unknown); got != unknown {
		t.Fatalf("unknown diagnostic changed: %q", got)
	}
}

func TestMenuNetworkBalanceResultPageLocalizesWarningsInSixLanguages(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			var out, errOut bytes.Buffer
			in := strings.NewReader("\n")
			opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
			report := map[string]any{
				"upstream": "reality", "backends": []any{map[string]any{}}, "changed": true,
				"warnings": []any{menuBalanceNoProbeWarning, menuBalanceReloadWarning, "external diagnostic"},
			}
			menuNetworkShowResult(context.Background(), bufio.NewScanner(in), opts,
				config{lang: lang}, menuChoice{mode: "balance-add"}, 0, report, "")
			text := stripTerminalControls(out.String())
			compact := func(s string) string { return strings.Join(strings.Fields(s), "") }
			compactText := compact(text)
			for _, raw := range []string{menuBalanceNoProbeWarning, menuBalanceReloadWarning} {
				if strings.Contains(text, raw) {
					t.Fatalf("%s: raw English warning leaked into result: %q", lang, raw)
				}
				localized := menuNetworkWarningText(lang, raw)
				if !strings.Contains(compactText, compact(localized)) {
					t.Fatalf("%s: localized warning missing: %q", lang, localized)
				}
			}
			if !strings.Contains(text, "external diagnostic") {
				t.Fatalf("%s: unknown diagnostic was hidden; output=%q", lang, out.String())
			}
		})
	}
}

func TestMenuNetworkBalanceErrorTextLocalizesStableCoreErrors(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		key  string
		args []any
	}{
		{
			name: "invalid host",
			raw:  `invalid backend host "bad host": expected an IPv4 address, DNS name or IPv6 address`,
			key:  "menu.network.balance.error.invalidHost", args: []any{"bad host"},
		},
		{
			name: "port range",
			raw:  "backend port must be between 1 and 65535",
			key:  "menu.network.balance.error.portRange",
		},
		{
			name: "reserved port",
			raw:  "port 9443 is reserved by the managed install (443/9403/9404/9443/9444)",
			key:  "menu.network.balance.error.portReserved", args: []any{9443},
		},
		{
			name: "weight range",
			raw:  "backend weight must be between 0 and 100",
			key:  "menu.network.balance.error.weightRange",
		},
		{
			name: "duplicate host",
			raw:  "a backend for host 10.0.0.3 already exists in /tmp/root/etc/idleleo/conf/nginx/10.0.0.3.realityServers; remove it first",
			key:  "menu.network.balance.error.duplicateHost", args: []any{"10.0.0.3"},
		},
		{
			name: "managed local",
			raw:  "refusing to remove the managed 127.0.0.1 backend: it is the local Xray front this install owns",
			key:  "menu.network.balance.error.managedLocal",
		},
		{
			name: "last backend",
			raw:  "refusing to remove the last reality backend: the upstream would have no server",
			key:  "menu.network.balance.error.lastBackend", args: []any{"reality"},
		},
		{
			name: "missing backend",
			raw:  "no backend file /tmp/root/etc/idleleo/conf/nginx/10.0.0.3.realityServers; check 'xray balance list --upstream reality'",
			key:  "menu.network.balance.error.missingBackend", args: []any{"reality"},
		},
		{
			name: "reality upstream",
			raw:  `upstream "ws" is not available on a Reality install; reality-nginx is not managed by 'xray balance' — reinstall with --mode reality-balance --role primary`,
			key:  "menu.network.balance.error.realityUpstream", args: []any{"ws"},
		},
		{
			name: "reality primary required",
			raw:  `cannot confirm this is a reality-balance primary (reality-nginx is not managed by 'xray balance'); reinstall with --mode reality-balance --role primary to manage backends`,
			key:  "menu.network.balance.error.realityPrimary",
		},
		{
			name: "tls upstream",
			raw:  `upstream "reality" is not available on a TLS install; use ws, grpc or xhttp`,
			key:  "menu.network.balance.error.tlsUpstream", args: []any{"reality"},
		},
		{
			name: "no managed upstream",
			raw:  `TLS mode "none" has no managed Nginx upstream; 'xray balance' needs a reality-balance primary or a tls install`,
			key:  "menu.network.balance.error.noManagedUpstream", args: []any{"none"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
				want := i18n.T(lang, tc.key, tc.args...)
				if want == tc.key || strings.TrimSpace(want) == "" {
					t.Fatalf("%s: missing catalog text for %s", lang, tc.key)
				}
				prefix := strings.TrimSpace(i18n.T(lang, "operation_failed", ""))
				for _, diagnostic := range []string{tc.raw, prefix + tc.raw} {
					if got := menuNetworkBalanceErrorText(lang, diagnostic); got != want {
						t.Fatalf("%s: error mapping mismatch\nraw=%q\ngot=%q\nwant=%q", lang, diagnostic, got, want)
					}
				}
			}
		})
	}

	t.Run("numeric host remains a string", func(t *testing.T) {
		raw := "a backend for host 123 already exists in /tmp/root/123.realityServers; remove it first"
		for _, lang := range []string{"zh", "en"} {
			got := menuNetworkBalanceErrorText(lang, raw)
			if strings.Contains(got, "%!s") || strings.Contains(got, "%!") {
				t.Fatalf("%s: numeric host was formatted as the wrong type: %q", lang, got)
			}
			if want := i18n.T(lang, "menu.network.balance.error.duplicateHost", "123"); got != want {
				t.Fatalf("%s: got %q want %q", lang, got, want)
			}
		}
	})

	t.Run("quoted host is decoded once", func(t *testing.T) {
		for _, host := range []string{`bad"host`, `bad\host`} {
			raw := fmt.Sprintf(`invalid backend host %q: expected an IPv4 address, DNS name or IPv6 address`, host)
			for _, lang := range []string{"zh", "en"} {
				got := menuNetworkBalanceErrorText(lang, raw)
				want := i18n.T(lang, "menu.network.balance.error.invalidHost", host)
				if got != want || strings.Contains(got, `\\"`) {
					t.Fatalf("%s host=%q: got %q want %q", lang, host, got, want)
				}
			}
		}
	})

	const unknown = `nginx: [emerg] unexpected token in /managed/nginx.conf:42`
	for _, lang := range []string{"zh", "en"} {
		for _, diagnostic := range []string{unknown, "Operation failed: " + unknown} {
			if got := menuNetworkBalanceErrorText(lang, diagnostic); got != diagnostic {
				t.Fatalf("%s: unknown diagnostic changed: got %q want %q", lang, got, diagnostic)
			}
		}
	}
}

func TestMenuNetworkBalanceFailurePageLocalizesCoreReasonInSixLanguages(t *testing.T) {
	const raw = "refusing to remove the last reality backend: the upstream would have no server"
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			var out, errOut bytes.Buffer
			in := strings.NewReader("\n")
			opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
			diagnostic := strings.TrimSpace(i18n.T("en", "operation_failed", "")) + raw
			menuNetworkShowResult(context.Background(), bufio.NewScanner(in), opts,
				config{lang: lang}, menuChoice{mode: "balance-remove"}, 1, nil, diagnostic)
			text := stripTerminalControls(out.String())
			compact := func(s string) string { return strings.Join(strings.Fields(s), "") }
			if !strings.Contains(compact(text), compact(i18n.T(lang, "menu.network.balance.error.lastBackend", "reality"))) {
				t.Fatalf("%s: localized reason missing from result page: %q", lang, text)
			}
			if strings.Contains(text, "menu.network.balance.error") {
				t.Fatalf("%s: unresolved catalog key in result page: %q", lang, text)
			}
		})
	}
}

func TestMenuNetworkTaskErrorLocalizesBalancePreflightReason(t *testing.T) {
	var out, errOut bytes.Buffer
	in := strings.NewReader("\n")
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	raw := `upstream "ws" is not available on a Reality install; reality-nginx is not managed by 'xray balance' — reinstall with --mode reality-balance --role primary`
	menuNetworkTaskError(context.Background(), bufio.NewScanner(in), opts,
		config{lang: "zh"}, menuChoice{mode: "balance-add", cmd: "xray balance add"}, fmt.Errorf("%s", raw), nil)
	text := stripTerminalControls(out.String())
	compact := func(s string) string { return strings.Join(strings.Fields(s), "") }
	want := i18n.T("zh", "menu.network.balance.error.realityUpstream", "ws")
	if !strings.Contains(compact(text), compact(want)) {
		t.Fatalf("preflight path did not localize reason: %q", text)
	}
	if strings.Contains(text, raw) || strings.Contains(text, "%!") {
		t.Fatalf("raw reason or fmt artifact leaked: %q", text)
	}
	if strings.Contains(text, i18n.T("zh", "menu.network.preconditionFailed", "")) {
		t.Fatalf("precondition envelope duplicated the reason heading: %q", text)
	}
}

func TestMenuNetworkOtherTasksDoNotUseBalanceErrorMapping(t *testing.T) {
	const raw = "refusing to remove the last reality backend: the upstream would have no server"
	if got := menuNetworkBalanceErrorText("zh", raw); got == raw {
		t.Fatal("balance control mapping did not recognize its own fixture")
	}
	var out, errOut bytes.Buffer
	in := strings.NewReader("\n")
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	menuNetworkShowResult(context.Background(), bufio.NewScanner(in), opts,
		config{lang: "zh"}, menuChoice{mode: "guard-policy"}, 1, nil, raw)
	text := stripTerminalControls(out.String())
	compact := func(s string) string { return strings.Join(strings.Fields(s), "") }
	if !strings.Contains(compact(text), compact(raw)) {
		t.Fatalf("non-balance task diagnostic was unexpectedly rewritten: %q", text)
	}
}

func TestMenuNetworkBalanceRemoveConfirmationBindsArgumentsByPosition(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		text := i18n.T(lang, "menu.network.balance.removeConfirm", "127.0.0.2:10001", "ws")
		if !strings.Contains(text, "127.0.0.2:10001") || !strings.Contains(text, "ws") {
			t.Fatalf("%s: confirmation lost arguments: %q", lang, text)
		}
		if strings.Contains(text, "上游 127.0.0.2:10001") || strings.Contains(text, "upstream 127.0.0.2:10001") {
			t.Fatalf("%s: host:port was placed in the upstream position: %q", lang, text)
		}
		if strings.Contains(text, "%!") {
			t.Fatalf("%s: fmt artifact in confirmation: %q", lang, text)
		}
	}
}

func TestMenuNetworkSuccessPageDoesNotOfferRetryAsNextStep(t *testing.T) {
	var out, errOut bytes.Buffer
	in := strings.NewReader("0\n")
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	menuNetworkShowResult(context.Background(), bufio.NewScanner(in), opts,
		config{lang: "zh"}, menuChoice{mode: "balance-add", key: "menu.action.balanceAdd"},
		0, map[string]any{"upstream": "ws", "backends": []any{map[string]any{}}, "changed": true}, "")
	text := stripTerminalControls(out.String())
	if !strings.Contains(text, i18n.T("zh", "menu.network.result.next.success")) {
		t.Fatalf("success next step missing: %q", text)
	}
	if strings.Contains(text, "再决定是否重试") || strings.Contains(text, "next.balanceAdd") {
		t.Fatalf("success page reused failure retry guidance: %q", text)
	}
}

func TestMenuNetworkFailurePageSeparatesHeadingReasonAndNextStep(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			var out, errOut bytes.Buffer
			in := strings.NewReader("0\n")
			opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
			menuNetworkShowResult(context.Background(), bufio.NewScanner(in), opts,
				config{lang: lang}, menuChoice{mode: "balance-remove", key: "menu.action.balanceRemove"},
				1, nil, "refusing to remove the last reality backend: the upstream would have no server")
			text := stripTerminalControls(out.String())
			compact := func(s string) string { return strings.Join(strings.Fields(s), "") }
			compactText := compact(text)
			for _, key := range []string{
				"menu.network.result.failed",
				"menu.network.result.exitCode",
				"menu.network.result.reason",
				"menu.network.balance.error.lastBackend",
				"menu.network.result.next.balanceRemove",
				"menu.action.balanceRemove",
				"menu.back",
			} {
				var want string
				switch key {
				case "menu.network.result.exitCode":
					want = i18n.T(lang, key, 1)
				case "menu.network.balance.error.lastBackend":
					want = i18n.T(lang, key, "reality")
				case "menu.network.result.reason":
					want = i18n.T(lang, key, i18n.T(lang, "menu.network.balance.error.lastBackend", "reality"))
				default:
					want = i18n.T(lang, key)
				}
				if !strings.Contains(compactText, compact(want)) {
					t.Fatalf("%s: missing %s text %q in %q", lang, key, want, text)
				}
			}
			if strings.Count(text, i18n.T(lang, "menu.back")) != 1 {
				t.Fatalf("%s: duplicated return row: %q", lang, text)
			}
			if strings.Count(text, i18n.T(lang, "menu.prompt")) != 1 {
				t.Fatalf("%s: duplicated prompt: %q", lang, text)
			}
			if strings.Contains(text, "menu.network.result") || strings.Contains(text, "menu.action.balanceRemove") {
				t.Fatalf("%s: unresolved catalog key: %q", lang, text)
			}
		})
	}
}

func TestMenuNetworkFailurePage40ColumnsKeepsNextStepAndNoOverflow(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "24")
	var out, errOut bytes.Buffer
	in := strings.NewReader("0\n")
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	menuNetworkShowResult(context.Background(), bufio.NewScanner(in), opts,
		config{lang: "zh"}, menuChoice{mode: "balance-add", key: "menu.action.balanceAdd"},
		1, nil, "port 9443 is reserved by the managed install (443/9403/9404/9443/9444)")
	ansi := regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	text := ansi.ReplaceAllString(out.String(), "")
	for _, line := range strings.Split(text, "\n") {
		if width := displayColumns(line); width > 40 {
			t.Fatalf("line overflows 40 columns (width=%d): %q", width, line)
		}
	}
	if !strings.Contains(text, "下一步") || !strings.Contains(text, "退出码") {
		t.Fatalf("40-column result lost next step or exit-code fact: %q", text)
	}
	if strings.Count(text, i18n.T("zh", "menu.back")) != 1 || strings.Count(text, i18n.T("zh", "menu.prompt")) != 1 {
		t.Fatalf("duplicate return/prompt in 40-column result: %q", text)
	}
}

func TestMenuNetworkBlockApplyAndOffMapping(t *testing.T) {
	t.Run("apply", func(t *testing.T) {
		h := newMenuNetworkHarness(t, t.TempDir(), "1\n")
		h.run(t, "xray-block-apply", "xray block apply")
		if got := strings.Join(h.calls[0].args, " "); got != "block apply --yes" {
			t.Fatalf("apply args=%q", got)
		}
	})
	t.Run("remove maps to real off command", func(t *testing.T) {
		h := newMenuNetworkHarness(t, t.TempDir(), "1\n")
		if handled := h.run(t, "xray-block-remove", "xray block off"); !handled {
			t.Fatal("real xray block off route was not handled")
		}
		if got := strings.Join(h.calls[0].args, " "); got != "block off" {
			t.Fatalf("remove should map to block off without --yes, got %q", got)
		}
		if len(h.coreInputs) != 1 || strings.TrimSpace(h.coreInputs[0]) != "y" {
			t.Fatalf("core confirmation input=%q, want one bounded y", h.coreInputs)
		}
	})
	t.Run("status has no confirmation", func(t *testing.T) {
		h := newMenuNetworkHarness(t, t.TempDir(), "")
		h.run(t, "xray-block-status", "xray block status")
		if got := strings.Join(h.lastArgs(t), " "); got != "block status" {
			t.Fatalf("status args=%q", got)
		}
	})
}

func TestMenuNetworkUnknownModeOrCommandReturnsFalse(t *testing.T) {
	for _, selected := range []menuChoice{
		{mode: "not-a-network-mode", cmd: "xray block custom remove"},
		{mode: "xray-block-remove", cmd: "xray block custom remove"},
		{mode: "confirm-net", cmd: "net firewall status"},
	} {
		h := newMenuNetworkHarness(t, t.TempDir(), "")
		if runMenuNetworkTask(context.Background(), bufio.NewScanner(h.in), h.opts, h.cfg, selected, menuDailyData{}) {
			t.Fatalf("unsupported route was handled: %+v", selected)
		}
		if len(h.calls) != 0 {
			t.Fatalf("unhandled route dispatched: %+v", selected)
		}
	}
}

func TestMenuNetworkResultUsesTypedJSON(t *testing.T) {
	root := t.TempDir()
	seedMenuFirewallState(t, root)
	h := newMenuNetworkHarness(t, root, "\n\n1\n1\n")
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		_ = json.NewEncoder(opts.Out).Encode(map[string]any{
			"old":         map[string]any{"tcp": []int{443, 8443}, "udp": []int{443}},
			"new":         map[string]any{"tcp": []int{443, 8443}, "udp": []int{443}},
			"newFamilies": []string{"iptables"},
			"persisted":   true,
		})
		return 0
	}
	h.run(t, "confirm-net", "net firewall apply")
	if !strings.Contains(h.out.String(), i18nTextForTest("en", "menu.network.result.success")) {
		t.Fatalf("typed success result missing: %q", h.out.String())
	}
	if !strings.Contains(h.out.String(), "443,8443") || !strings.Contains(h.out.String(), "iptables") {
		t.Fatalf("old/new port or family facts missing: %q", h.out.String())
	}
}

// i18nTextForTest goes through the same fallback as production while keeping
// this file's assertions independent of catalog generation timing.
func i18nTextForTest(lang, key string) string {
	return i18n.T(lang, key)
}
