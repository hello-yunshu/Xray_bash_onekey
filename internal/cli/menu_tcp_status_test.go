package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/tcpcfg"
)

func testMenuTCPStatus() tcpcfg.Status {
	return tcpcfg.Status{
		Supported: true,
		Current: map[string]string{
			menuTCPCongestionKey: "bbr",
			menuTCPQDiscKey:      "fq",
		},
		AvailableCongestion: []string{"reno", "cubic", "bbr", "/private/host/algorithm"},
		ManagedFile:         tcpcfg.FileStatus{Path: "/private/host/etc/sysctl.d/99-idleleo.conf", Exists: true, Owned: true, SHA256: "secret-hash"},
		StatePath:           "/private/host/var/lib/idleleo/tcp-state.json",
		State:               &tcpcfg.State{Profile: "bbr-fq", Pending: true},
		Conflicts:           []string{"conflict at /private/host"},
		Warnings:            []string{"raw warning /private/host"},
	}
}

func TestMenuTCPStatusSummaryLocalizedWithoutPaths(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		report := testMenuTCPStatus()
		text := menuRowsText(menuTCPStatusSummaryRows(lang, report))
		for _, want := range []string{
			i18n.T(lang, "menu.tcp.status.runtime", "bbr", "fq"),
			i18n.T(lang, "menu.tcp.status.fileOwned"),
			i18n.T(lang, "menu.tcp.status.statePending"),
			i18n.T(lang, "menu.tcp.status.issues", 1, 1),
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s omitted %q: %q", lang, want, text)
			}
		}
		details := menuRowsText(menuTCPStatusDetailRows(lang, report))
		if !strings.Contains(details, "reno, cubic, bbr") || !strings.Contains(details, "bbr-fq") {
			t.Errorf("%s details omitted algorithms/profile: %q", lang, details)
		}
		for _, leaked := range []string{"/private/host", "secret-hash", "raw warning", "99-idleleo.conf", "tcp-state.json"} {
			if strings.Contains(text+details, leaked) {
				t.Fatalf("%s leaked %q: %q", lang, leaked, text+details)
			}
		}
	}
}

func TestMenuTCPStatusStatesAndUnknownValues(t *testing.T) {
	report := testMenuTCPStatus()
	report.State = &tcpcfg.State{Profile: "bbr-fq", Pending: false}
	if text := menuRowsText(menuTCPStatusSummaryRows("en", report)); !strings.Contains(text, i18n.T("en", "menu.tcp.status.stateCompleted")) {
		t.Fatalf("historical state not qualified: %q", text)
	}
	report.State = nil
	report.ManagedFile.Exists = true
	report.ManagedFile.Owned = false
	if text := menuRowsText(menuTCPStatusSummaryRows("en", report)); !strings.Contains(text, i18n.T("en", "menu.tcp.status.fileForeign")) {
		t.Fatalf("foreign file claimed as managed: %q", text)
	}
	report.Current[menuTCPCongestionKey] = "../../private"
	report.Current[menuTCPQDiscKey] = "fq\n/private/host"
	text := menuRowsText(menuTCPStatusSummaryRows("en", report))
	if strings.Contains(text, "/private") || strings.Contains(text, "../../") {
		t.Fatalf("unsafe sysctl value passed through: %q", text)
	}
	if got := menuTCPValue("en", map[string]string{menuTCPCongestionKey: "cubic"}, menuTCPCongestionKey); got != "cubic" {
		t.Fatalf("valid sysctl rejected: %q", got)
	}
	report.Supported = false
	if text := menuRowsText(menuTCPStatusSummaryRows("en", report)); !strings.Contains(text, i18n.T("en", "menu.tcp.status.unsupported")) {
		t.Fatalf("unsupported platform not explicit: %q", text)
	}
}

func TestMenuTCPStatusNavigationAndFailure(t *testing.T) {
	old := menuTCPStatus
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() { menuTCPStatus = old; menuSessionLang = oldLang })
	cfg := config{root: t.TempDir(), lang: "en"}
	selected := menuChoice{key: "menu.action.tcp", cmd: "tcp status", mode: "tcp-status"}
	calls := 0
	menuTCPStatus = func(got config) (tcpcfg.Status, error) {
		calls++
		if got.root != cfg.root {
			t.Fatalf("root changed: %q", got.root)
		}
		return testMenuTCPStatus(), nil
	}
	in := strings.NewReader("2\n0\nr\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	if !runMenuTCPStatusTask(context.Background(), bufio.NewScanner(in), opts, cfg, selected) {
		t.Fatal("route not handled")
	}
	if calls != 3 || errOut.Len() != 0 {
		t.Fatalf("calls=%d stderr=%q", calls, errOut.String())
	}
	if !strings.Contains(out.String(), "bbr-fq") || !strings.Contains(out.String(), "Congestion control") {
		t.Fatalf("details/recheck missing: %q", out.String())
	}

	menuTCPStatus = func(config) (tcpcfg.Status, error) { return tcpcfg.Status{}, errors.New("/private/host denied") }
	in = strings.NewReader("0\n")
	out.Reset()
	errOut.Reset()
	opts.In = in
	if !runMenuTCPStatusTask(context.Background(), bufio.NewScanner(in), opts, cfg, selected) {
		t.Fatal("failure route not handled")
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.tcp.status.unavailable")) || strings.Contains(out.String(), "/private/host") {
		t.Fatalf("unsafe failure page: %q", out.String())
	}
}
