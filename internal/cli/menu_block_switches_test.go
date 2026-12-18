package cli

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func testBlockSwitchReport() map[string]any {
	return map[string]any{"configured": true, "applied": true, "drift": false, "ads": true, "privateIp": false, "bittorrent": true}
}

func TestMenuBlockSwitchTogglesUseCoreReportAndNeverApply(t *testing.T) {
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	calls := [][]string{}
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		calls = append(calls, append([]string(nil), args...))
		report := testBlockSwitchReport()
		if len(args) < 3 || args[0] != "block" || args[1] != "ads" || (args[2] != "enable" && args[2] != "disable") {
			t.Fatalf("unexpected switch command: %v", args)
		}
		report["ads"] = args[2] == "enable"
		_ = writeJSONNoExit(opts.Out, report)
		return 0
	}
	in := strings.NewReader("1\n0\n1\n0\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	menuNetworkBlockSwitches(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, testBlockSwitchReport())
	if len(calls) != 2 {
		t.Fatalf("calls=%d want disable+enable: %+v", len(calls), calls)
	}
	for i, want := range []string{"disable", "enable"} {
		if len(calls[i]) < 3 || calls[i][0] != "block" || calls[i][1] != "ads" || calls[i][2] != want {
			t.Fatalf("call %d=%v want block ads %s", i, calls[i], want)
		}
	}
	if strings.Contains(strings.Join(calls[0], " "), "apply") {
		t.Fatal("switch editor must not apply routing changes")
	}
	text := menuComparableText(menuLogDisplayText(out.String()))
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.network.block.switches.applyHint"))) {
		t.Fatalf("saved-only/apply warning missing: %s", out.String())
	}
}

func TestMenuBlockSwitchAllPoliciesMapToExistingCoreCommands(t *testing.T) {
	for _, tc := range []struct {
		index    string
		jsonKey  string
		flag     string
		initial  bool
		expected string
	}{
		{index: "1", jsonKey: "ads", flag: "ads", initial: false, expected: "enable"},
		{index: "2", jsonKey: "privateIp", flag: "private-ip", initial: true, expected: "disable"},
		{index: "3", jsonKey: "bittorrent", flag: "bittorrent", initial: false, expected: "enable"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			original := menuNetworkDispatchCommand
			t.Cleanup(func() { menuNetworkDispatchCommand = original })
			var got []string
			menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
				got = append([]string(nil), args...)
				report := testBlockSwitchReport()
				report[tc.jsonKey] = tc.expected == "enable"
				_ = writeJSONNoExit(opts.Out, report)
				return 0
			}
			in := strings.NewReader(tc.index + "\n0\n0\n")
			var out bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &out, TTY: true}
			report := testBlockSwitchReport()
			report[tc.jsonKey] = tc.initial
			menuNetworkBlockSwitches(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report)
			if len(got) < 3 || got[0] != "block" || got[1] != tc.flag || got[2] != tc.expected {
				t.Fatalf("args=%v, want block %s %s", got, tc.flag, tc.expected)
			}
		})
	}
}

func TestMenuBlockStatusEditApplyRefreshesWithoutApplyingToggle(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "E\n1\n0\n0\nA\n1\n0\n0\n")
	report := testMenuBlockReport()
	old := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = old })
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		h.calls = append(h.calls, menuNetworkCall{cmd: cmd, args: append([]string(nil), args...)})
		if cmd != "xray" || len(args) < 2 {
			t.Fatalf("unexpected dispatch %s %v", cmd, args)
		}
		switch {
		case strings.Join(args, " ") == "block status":
			_ = writeJSONNoExit(opts.Out, report)
		case args[0] == "block" && args[1] == "ads" && len(args) == 3:
			report["ads"] = args[2] == "enable"
			_ = writeJSONNoExit(opts.Out, report)
		case strings.Join(args, " ") == "block apply --yes":
			report["applied"] = true
			report["drift"] = false
			_ = writeJSONNoExit(opts.Out, report)
		default:
			t.Fatalf("unexpected xray args: %v", args)
		}
		return 0
	}
	selected := menuChoice{key: "menu.action.blockStatus", cmd: "xray block status", mode: "xray-block-status"}
	menuNetworkBlockStatus(t.Context(), bufio.NewScanner(h.in), h.opts, h.cfg, selected)
	if len(h.calls) != 5 {
		t.Fatalf("calls=%d want status, toggle, refresh, apply, refresh: %+v", len(h.calls), h.calls)
	}
	for i, want := range [][]string{{"block", "status"}, {"block", "ads", "disable"}, {"block", "status"}, {"block", "apply", "--yes"}, {"block", "status"}} {
		if strings.Join(h.calls[i].args, " ") != strings.Join(want, " ") {
			t.Fatalf("call %d=%v want %v", i, h.calls[i].args, want)
		}
	}
}

func TestMenuBlockSwitchRealDispatchPersistsAndRereadsCoreState(t *testing.T) {
	original := menuNetworkDispatchCommand
	menuNetworkDispatchCommand = dispatch
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	statePath, err := paths.Join("etc/idleleo/conf/xray/traffic_blocker.json", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte(`{"bittorrent":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// BlockStatus resolves the runtime config even though a switch does not
	// rewrite it. A missing config is reported as unreadable, not rejected.
	in := strings.NewReader("3\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	menuNetworkBlockSwitches(t.Context(), bufio.NewScanner(in), opts, config{lang: "en", root: root}, testBlockSwitchReport())
	after, err := deploy.BlockStatus(root)
	if err != nil {
		t.Fatal(err)
	}
	if after.BitTorrent || after.Ads || after.PrivateIP {
		t.Fatalf("real menu dispatch did not persist disabled BitTorrent state: %+v\nOUTPUT:\n%s", after, menuLogDisplayText(out.String()))
	}
}

func TestMenuBlockSwitchRejectsIncompleteReportWithoutDispatch(t *testing.T) {
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	called := false
	menuNetworkDispatchCommand = func(context.Context, Options, config, string, []string) int { called = true; return 0 }
	in := strings.NewReader("0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	report := testBlockSwitchReport()
	delete(report, "privateIp")
	menuNetworkBlockSwitches(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report)
	if called {
		t.Fatal("incomplete policy report reached dispatch")
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.network.block.status.unavailable")) {
		t.Fatalf("missing unavailable message: %s", out.String())
	}
}

func TestMenuBlockSwitchSavedTranslationKeepsLabelBeforeState(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		text := i18n.T(lang, "menu.network.block.switches.saved", "ADS", i18n.T(lang, "menu.enabled"))
		if strings.Index(text, "ADS") > strings.Index(text, i18n.T(lang, "menu.enabled")) {
			t.Fatalf("%s saved translation reverses arguments: %q", lang, text)
		}
	}
}
