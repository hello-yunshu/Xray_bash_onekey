package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/netcfg"
)

func testMenuFirewallStatus() netcfg.StatusReport {
	return netcfg.StatusReport{
		StateFile: "/private/host/etc/idleleo/managed_ports.json",
		Installed: true,
		Ports:     netcfg.Ports{TCP: []int{443, 8443}, UDP: []int{443}},
		Families:  []string{"iptables"},
		Checks: []netcfg.PortStatus{
			{Family: "iptables", Proto: "tcp", Port: 443, Input: "present", Output: "present"},
			{Family: "iptables", Proto: "tcp", Port: 8443, Input: "present", Output: "missing"},
		},
		Warnings: []string{"raw warning with /private/host/state"},
	}
}

func TestMenuFirewallStatusSummaryLocalizedAndBounded(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		report := testMenuFirewallStatus()
		text := menuRowsText(menuNetworkFirewallSummaryRows(lang, report))
		for _, want := range []string{
			i18n.T(lang, "menu.network.firewall.status.managed"),
			i18n.T(lang, "menu.network.firewall.status.ports", "443,8443", "443", "iptables"),
			i18n.T(lang, "menu.network.firewall.status.rules", 2, 3, 1),
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s summary omitted %q: %q", lang, want, text)
			}
		}
		if strings.Contains(text, "/private/host") || strings.Contains(text, report.StateFile) {
			t.Fatalf("%s leaked state path: %q", lang, text)
		}

		details := menuRowsText(menuNetworkFirewallDetailRows(lang, report))
		for _, want := range []string{"IPv4", "tcp/443", "tcp/8443", i18n.T(lang, "menu.network.firewall.status.warningCount", 1)} {
			if !strings.Contains(details, want) {
				t.Errorf("%s details omitted %q: %q", lang, want, details)
			}
		}
		if strings.Contains(details, "/private/host") || strings.Contains(details, "raw warning") {
			t.Fatalf("%s details leaked raw warning/path: %q", lang, details)
		}
	}
}

func TestMenuFirewallStatusZeroChecksIsNotSuccess(t *testing.T) {
	report := testMenuFirewallStatus()
	report.Checks = nil
	rows := menuNetworkFirewallSummaryRows("en", report)
	last := rows[len(rows)-1]
	if last.Tone == menuToneSuccess {
		t.Fatalf("zero live checks used success tone: %+v", last)
	}
}

func TestMenuFirewallStatusNotConfiguredDoesNotClaimNoSystemFirewall(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		text := menuRowsText(menuNetworkFirewallSummaryRows(lang, netcfg.StatusReport{}))
		want := i18n.T(lang, "menu.network.firewall.status.notConfigured")
		if !strings.Contains(text, want) {
			t.Fatalf("%s missing not-configured qualification: %q", lang, text)
		}
		if strings.Contains(text, i18n.T(lang, "menu.network.firewall.status.managed")) {
			t.Fatalf("%s unconfigured report shown as managed: %q", lang, text)
		}
	}
}

func TestMenuFirewallStatusUnknownFamilyAndStateFailClosed(t *testing.T) {
	report := testMenuFirewallStatus()
	report.Checks = []netcfg.PortStatus{{Family: "/private/host/iptables", Proto: "tcp", Port: 443, Input: "diagnostic /private", Output: "present"}}
	text := menuRowsText(menuNetworkFirewallDetailRows("en", report))
	for _, leaked := range []string{"/private/host", "diagnostic /private"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("unknown family/state leaked %q: %q", leaked, text)
		}
	}
	if !strings.Contains(text, i18n.T("en", "menu.unknown")) {
		t.Fatalf("unknown family/state was not labelled unknown: %q", text)
	}
}

func TestMenuFirewallStatusNavigationAndReadFailure(t *testing.T) {
	oldStatus := menuFirewallStatus
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() {
		menuFirewallStatus = oldStatus
		menuSessionLang = oldLang
	})
	root := t.TempDir()
	selected := menuChoice{key: "menu.action.firewall", cmd: "net firewall status", mode: "firewall-status"}
	cfg := config{root: root, lang: "en"}

	calls := 0
	menuFirewallStatus = func(ctx context.Context, gotRoot string) (netcfg.StatusReport, error) {
		calls++
		if gotRoot != root {
			t.Fatalf("root=%q, want %q", gotRoot, root)
		}
		return testMenuFirewallStatus(), nil
	}
	in := strings.NewReader("2\n0\nr\n0\n")
	var out, errOut bytes.Buffer
	menuNetworkFirewallStatus(context.Background(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &errOut, TTY: true}, cfg, selected)
	if calls != 3 {
		t.Fatalf("status calls=%d, want initial + refresh after details + lowercase r recheck", calls)
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", errOut.String())
	}
	if !strings.Contains(out.String(), "tcp/8443") || !strings.Contains(out.String(), "Rule checks: 2 objects") {
		t.Fatalf("details/recheck missing: %q", out.String())
	}

	menuFirewallStatus = func(context.Context, string) (netcfg.StatusReport, error) {
		return netcfg.StatusReport{}, errors.New("/private/host/state denied")
	}
	in = strings.NewReader("0\n")
	out.Reset()
	errOut.Reset()
	menuNetworkFirewallStatus(context.Background(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &errOut, TTY: true}, cfg, selected)
	if !strings.Contains(out.String(), i18n.T("en", "menu.network.firewall.status.unavailable")) {
		t.Fatalf("read failure did not show safe unavailable page: %q", out.String())
	}
	if strings.Contains(out.String(), "/private/host") || errOut.Len() != 0 {
		t.Fatalf("read failure leaked error or wrote stderr: out=%q err=%q", out.String(), errOut.String())
	}
}

func TestMenuFirewallStatusRouteUsesStructuredPage(t *testing.T) {
	choice := menuActionByCmd(t, "3", "net firewall status")
	if choice.mode != "firewall-status" {
		t.Fatalf("mode=%q, want firewall-status", choice.mode)
	}
	if !runMenuNetworkTask(context.Background(), bufio.NewScanner(strings.NewReader("0\n")), Options{In: strings.NewReader("0\n"), Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, TTY: true}, config{lang: "en"}, choice, menuDailyData{}) {
		t.Fatal("firewall status route was not owned by structured adapter")
	}
}
