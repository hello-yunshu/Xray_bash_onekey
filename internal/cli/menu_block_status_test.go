package cli

import (
	"bufio"
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func testMenuBlockReport() map[string]any {
	return map[string]any{
		"configured": true, "applied": true, "drift": false, "ownedRuleCount": float64(7),
		"ads": true, "privateIp": false, "bittorrent": true,
		"customDomains": map[string]any{"enabled": true, "items": []any{"secret.example", "/private/host/domain"}},
		"customIps":     map[string]any{"enabled": false, "items": []any{"192.0.2.10"}},
		"countries":     []any{"CN", "US", "../../private"}, "domainStrategy": "AsIs", "sniffingEnabled": true,
		"geosite":  map[string]any{"path": "/private/host/geosite.dat", "missing": false, "stale": true},
		"geoip":    map[string]any{"path": "/private/host/geoip.dat", "missing": true},
		"warnings": []any{"raw warning /private/host"}, "configPath": "/private/host/config.json",
		"oldSha256": "secret-sha", "newSha256": "new-secret",
	}
}

func TestMenuBlockStatusRowsAcrossLanguages(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		text := menuRowsText(menuNetworkBlockStatusRows(lang, testMenuBlockReport()))
		for _, want := range []string{
			i18n.T(lang, "menu.network.block.status.applied"),
			i18n.T(lang, "menu.network.block.status.facts", true, true, false, 7),
			i18n.T(lang, "menu.network.block.status.policies", true, false, true),
			i18n.T(lang, "menu.network.block.status.custom", 2, 1, 1),
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s omitted %q: %q", lang, want, text)
			}
		}
		details := menuRowsText(menuNetworkBlockDetailRows(lang, testMenuBlockReport()))
		for _, want := range []string{"CN, US", "AsIs", i18n.T(lang, "menu.network.block.status.geoStale"), i18n.T(lang, "menu.network.block.status.geoMissing")} {
			if !strings.Contains(details, want) {
				t.Errorf("%s details omitted %q: %q", lang, want, details)
			}
		}
		for _, leaked := range []string{"/private/host", "secret.example", "192.0.2.10", "secret-sha", "new-secret", "raw warning", "../../private", "geosite.dat"} {
			if strings.Contains(text+details, leaked) {
				t.Fatalf("%s leaked %q: %q", lang, leaked, text+details)
			}
		}
	}
}

func TestMenuBlockStatusSemanticStates(t *testing.T) {
	report := testMenuBlockReport()
	rows := menuNetworkBlockStatusRows("en", report)
	if rows[0].Tone != menuToneSuccess {
		t.Fatalf("configured/applied/no-drift not success: %+v", rows[0])
	}
	report["drift"] = true
	rows = menuNetworkBlockStatusRows("en", report)
	if rows[0].Tone != menuToneWarning || !strings.Contains(menuRowsText(rows), i18n.T("en", "menu.network.block.status.attention")) {
		t.Fatalf("drift not warning: %+v", rows)
	}
	report = testMenuBlockReport()
	report["configured"] = false
	report["applied"] = false
	rows = menuNetworkBlockStatusRows("en", report)
	if rows[0].Tone == menuToneSuccess || !strings.Contains(menuRowsText(rows), i18n.T("en", "menu.network.block.status.notConfigured")) {
		t.Fatalf("unconfigured state misleading: %+v", rows)
	}
}

func TestMenuBlockStatusRecheckUsesReadOnlyStatus(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "r\n0\n")
	old := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = old })
	calls := 0
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		calls++
		if cmd != "xray" || strings.Join(args, " ") != "block status" {
			t.Fatalf("non-status dispatch: %s %v", cmd, args)
		}
		_ = writeJSONNoExit(opts.Out, testMenuBlockReport())
		return 0
	}
	selected := menuChoice{key: "menu.action.blockStatus", cmd: "xray block status", mode: "xray-block-status"}
	menuNetworkBlockStatus(context.Background(), bufio.NewScanner(h.in), h.opts, h.cfg, selected)
	if calls != 2 {
		t.Fatalf("status calls=%d, want initial+r", calls)
	}
	if h.err.Len() != 0 {
		t.Fatalf("stderr=%q", h.err.String())
	}
}

func TestMenuBlockStatusInvalidReportFailsClosed(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "0\n")
	old := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = old })
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		_ = writeJSONNoExit(opts.Out, map[string]any{"applied": false})
		return 0
	}
	selected := menuChoice{key: "menu.action.blockStatus", cmd: "xray block status", mode: "xray-block-status"}
	menuNetworkBlockStatus(context.Background(), bufio.NewScanner(h.in), h.opts, h.cfg, selected)
	if !strings.Contains(h.out.String(), i18n.T("en", "menu.network.block.status.unavailable")) {
		t.Fatalf("missing configured field did not fail closed: %q", h.out.String())
	}
	if strings.Contains(h.out.String(), i18n.T("en", "menu.network.block.status.notConfigured")) {
		t.Fatalf("invalid report claimed not configured: %q", h.out.String())
	}
}
