package cli

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
)

func TestMenuRillStatusRowsAcrossLanguagesAndStates(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, tc := range []struct {
			status string
			want   string
		}{
			{status: "absent", want: "menu.rill.status.absent"},
			{status: "installed-unobserved", want: "menu.rill.status.unobserved"},
			{status: "active", want: "menu.rill.status.active"},
			{status: "stale", want: "menu.rill.status.stale"},
			{status: "future", want: "menu.rill.status.unknown"},
		} {
			info := legacybridge.RillInfo{
				Installed: true, Status: tc.status, Enabled: true, Mode: "/private/host/mode",
				Binary: "/private/host/bin/rill", ConfigPath: "/private/host/config.json", ConfigSHA256: "secret-sha",
				ObservationPath: "/private/host/observation.json", ObservationSHA256: "observation-sha",
				ObservationAgeSeconds: 42, Warning: "raw warning at /private/host",
			}
			text := menuRowsText(menuRillStatusRows(lang, info))
			if !strings.Contains(text, i18n.T(lang, tc.want)) {
				t.Errorf("%s/%s omitted state: %q", lang, tc.status, text)
			}
			if !strings.Contains(text, i18n.T(lang, "menu.rill.status.warning")) {
				t.Errorf("%s/%s omitted warning availability: %q", lang, tc.status, text)
			}
			for _, leaked := range []string{"/private/host", "secret-sha", "observation-sha", "raw warning"} {
				if strings.Contains(text, leaked) {
					t.Fatalf("%s/%s leaked %q: %q", lang, tc.status, leaked, text)
				}
			}
		}
	}
}

func TestMenuRillStatusAbsentAndActiveTone(t *testing.T) {
	absent := menuRillStatusRows("en", legacybridge.RillInfo{Status: "absent"})
	if !strings.Contains(menuRowsText(absent), i18n.T("en", "menu.notApplicable")) {
		t.Fatalf("absent install should show N/A enablement: %q", menuRowsText(absent))
	}
	active := menuRillStatusRows("en", legacybridge.RillInfo{Installed: true, Status: "active", Enabled: true, ObservationAgeSeconds: 4})
	if active[0].Tone != menuToneSuccess {
		t.Fatalf("fresh active observation did not use success tone: %+v", active[0])
	}
	unknown := menuRillStatusRows("en", legacybridge.RillInfo{Installed: true, Status: "future"})
	if unknown[0].Tone == menuToneSuccess {
		t.Fatal("unknown Rill state used success tone")
	}
}

func TestMenuRillStatusNavigationAndRoute(t *testing.T) {
	old := menuRillStatus
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() { menuRillStatus = old; menuSessionLang = oldLang })
	calls := 0
	menuRillStatus = func(root string) legacybridge.RillInfo {
		calls++
		if root != "/tmp/test-root" {
			t.Fatalf("root=%q", root)
		}
		return legacybridge.RillInfo{Status: "absent"}
	}
	cfg := config{root: "/tmp/test-root", lang: "en"}
	selected := menuChoice{key: "menu.action.rill", cmd: "rill status", mode: "rill-status"}
	in := strings.NewReader("r\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	if !runMenuRillStatusTask(context.Background(), bufio.NewScanner(in), opts, cfg, selected) {
		t.Fatal("route not handled")
	}
	if calls != 2 || errOut.Len() != 0 {
		t.Fatalf("calls=%d stderr=%q", calls, errOut.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.rill.status.absent")) {
		t.Fatalf("status page missing: %q", out.String())
	}
	choice := menuActionByCmd(t, "5", "rill status")
	if choice.mode != "rill-status" {
		t.Fatalf("rill route mode=%q", choice.mode)
	}
}
