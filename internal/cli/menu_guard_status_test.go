package cli

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func testGuardStatus() deploy.SNIGuardStatus {
	return deploy.SNIGuardStatus{
		Applicable: true, ManagedFront: true, Enabled: true, Policy: "decoy",
		DecoyDomain: "decoy.example.test", Status: "drift", MetadataSynced: false,
		DenyPort: 9443, Evidence: []string{"/private/host/nginx.conf"},
		Warnings: []string{"metadata policy reject does not match deployed policy decoy at /private/host"},
	}
}

func TestMenuGuardStatusStateSemanticsAndNoRawDetails(t *testing.T) {
	for _, status := range []string{"not-applicable", "active", "configured", "runtime-unverified", "drift", "inconsistent"} {
		report := testGuardStatus()
		report.Status = status
		text := menuRowsText(menuNetworkGuardSummaryRows("en", report))
		if !strings.Contains(text, i18n.T("en", "menu.network.guard.status."+map[string]string{
			"not-applicable": "notApplicable", "active": "active", "configured": "configured",
			"runtime-unverified": "runtimeUnverified", "drift": "drift", "inconsistent": "inconsistent",
		}[status])) {
			t.Fatalf("%s state text missing: %q", status, text)
		}
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		report := testGuardStatus()
		details := menuRowsText(menuNetworkGuardDetailRows(lang, report))
		for _, want := range []string{"decoy.example.test", i18n.T(lang, "menu.network.guard.status.denyPort", 9443), i18n.T(lang, "menu.network.guard.status.evidenceCount", 1)} {
			if !strings.Contains(details, want) {
				t.Errorf("%s details missing %q: %q", lang, want, details)
			}
		}
		for _, leaked := range []string{"/private/host", "metadata policy reject", "warning=", "evidence="} {
			if strings.Contains(details, leaked) {
				t.Fatalf("%s leaked %q: %q", lang, leaked, details)
			}
		}
		if strings.Contains(details, "menu.network.guard.status.") {
			t.Fatalf("%s unresolved catalog key: %q", lang, details)
		}
	}
}

func TestMenuGuardDNSNameRejectsMalformedValues(t *testing.T) {
	for _, valid := range []string{"decoy.example.com", "a-b.example", "x.y"} {
		if !menuNetworkGuardDNSName(valid) {
			t.Errorf("valid DNS name rejected: %q", valid)
		}
	}
	for _, invalid := range []string{"", ".", "..", "example", ".example.com", "example.com.", "-bad.example.com", "bad-.example.com", "bad_label.example.com", "/private/host", "example.com\n", strings.Repeat("a", 64) + ".example.com"} {
		if menuNetworkGuardDNSName(invalid) {
			t.Errorf("invalid DNS name accepted: %q", invalid)
		}
	}
}

func TestMenuGuardStatusUnknownAndErrorFailClosed(t *testing.T) {
	if menuNetworkGuardKnownStatus("") || menuNetworkGuardKnownStatus("enabled") || menuNetworkGuardKnownStatus("ACTIVE") {
		t.Fatal("unknown guard status accepted")
	}
	text := menuRowsText(menuNetworkGuardSummaryRows("en", deploy.SNIGuardStatus{Status: "future-state"}))
	if !strings.Contains(text, i18n.T("en", "menu.network.guard.status.unavailable")) {
		t.Fatalf("unknown state did not fail closed: %q", text)
	}

	h := newMenuNetworkHarness(t, t.TempDir(), "0\n")
	old := menuNetworkGuardStatus
	t.Cleanup(func() { menuNetworkGuardStatus = old })
	menuNetworkGuardStatus = func(root string) (deploy.SNIGuardStatus, error) {
		return deploy.SNIGuardStatus{}, errors.New("unreadable /private/host/main.conf with 203.0.113.10")
	}
	selected := menuActionByCmd(t, "3", "xray guard show")
	runMenuNetworkTask(context.Background(), bufio.NewScanner(h.in), h.opts, h.cfg, selected, emptyMenuDailyData())
	raw := stripTerminalControls(h.out.String())
	if !strings.Contains(menuComparableText(raw), menuComparableText(i18n.T("en", "menu.network.guard.status.unavailable"))) {
		t.Fatalf("error page missing unavailable message: %q", raw)
	}
	for _, leaked := range []string{"/private/host", "203.0.113.10", "unreadable"} {
		if strings.Contains(raw, leaked) {
			t.Fatalf("error page leaked %q: %q", leaked, raw)
		}
	}
}

func TestMenuGuardStatusRegisteredRouteAndRecheck(t *testing.T) {
	h := newMenuNetworkHarness(t, t.TempDir(), "r\n0\n")
	old := menuNetworkGuardStatus
	t.Cleanup(func() { menuNetworkGuardStatus = old })
	calls := 0
	menuNetworkGuardStatus = func(root string) (deploy.SNIGuardStatus, error) {
		calls++
		return deploy.SNIGuardStatus{Applicable: false, Status: "not-applicable", MetadataSynced: false, Evidence: []string{}}, nil
	}
	selected := menuActionByCmd(t, "3", "xray guard show")
	if selected.mode != "guard-status" {
		t.Fatalf("mode=%q, want guard-status", selected.mode)
	}
	if !runMenuNetworkTask(context.Background(), bufio.NewScanner(h.in), h.opts, h.cfg, selected, emptyMenuDailyData()) {
		t.Fatal("registered guard route not owned")
	}
	if calls != 2 || len(h.calls) != 0 || h.err.Len() != 0 {
		t.Fatalf("inspections=%d dispatches=%d stderr=%q", calls, len(h.calls), h.err.String())
	}
}
