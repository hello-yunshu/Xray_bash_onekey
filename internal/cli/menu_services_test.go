package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/service"
)

func TestMenuServiceExpectedState(t *testing.T) {
	cases := []struct {
		action, active string
		want           bool
	}{
		{"start", "active", true},
		{"restart", "running", true},
		{"stop", "inactive", true},
		{"stop", "active", false},
		{"start", "inactive", false},
		{"restart", "activating", false},
		{"start", "unknown", false},
	}
	for _, tc := range cases {
		if got := menuServiceExpected(tc.action, tc.active); got != tc.want {
			t.Errorf("%s/%s expected=%v got=%v", tc.action, tc.active, tc.want, got)
		}
	}
}

func TestMenuServiceOutcomeNeverOverclaims(t *testing.T) {
	active := service.UnitState{Name: "xray", Unit: "xray.service", Active: "active", Enabled: "enabled"}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		rows := menuServiceOutcomeRows(lang, "restart", "menu.xray", false, nil, true, active, true, nil)
		joined := menuRowsText(rows)
		if !strings.Contains(joined, i18n.T(lang, "menu.service.actionPassed", i18n.T(lang, "menu.xray"))) {
			t.Errorf("%s active restart not shown passed: %s", lang, joined)
		}
		stopped := active
		stopped.Active = "inactive"
		rows = menuServiceOutcomeRows(lang, "restart", "menu.xray", false, nil, true, stopped, true, nil)
		joined = menuRowsText(rows)
		if !strings.Contains(joined, i18n.T(lang, "menu.service.actionUnverified", i18n.T(lang, "menu.xray"))) {
			t.Errorf("%s inactive restart not unverified: %s", lang, joined)
		}
		rows = menuServiceOutcomeRows(lang, "stop", "menu.xray", true, []byte("systemctl failed"), true, active, true, nil)
		joined = menuRowsText(rows)
		if !strings.Contains(joined, i18n.T(lang, "menu.service.actionFailed", i18n.T(lang, "menu.xray"))) {
			t.Errorf("%s failed action not shown failed: %s", lang, joined)
		}
	}
}

func TestMenuServiceCancelDoesNotDispatch(t *testing.T) {
	original := menuServiceDispatch
	t.Cleanup(func() { menuServiceDispatch = original })
	calls := 0
	menuServiceDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		calls++
		return 0, nil, nil
	}
	for _, input := range []string{"0\n", "1\n0\n0\n", "2\n0\n0\n"} {
		in := strings.NewReader(input)
		var out, errOut bytes.Buffer
		menuServiceTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &errOut}, config{lang: "zh"}, "service-restart")
	}
	if calls != 0 {
		t.Fatalf("cancel dispatched %d service commands", calls)
	}
}

func TestMenuServiceRestartDispatchesAndVerifies(t *testing.T) {
	original := menuServiceDispatch
	t.Cleanup(func() { menuServiceDispatch = original })
	var gotArgs []string
	calls := 0
	menuServiceDispatch = func(_ context.Context, _ Options, _ config, cmd string, args []string) (int, []byte, []byte) {
		calls++
		if cmd != "service" {
			t.Fatalf("cmd=%q", cmd)
		}
		if args[0] == "status" {
			raw, _ := json.Marshal(service.StatusReport{Units: []service.UnitState{{Name: "xray", Unit: "xray.service", Active: "active", Enabled: "enabled"}}})
			return 0, raw, nil
		}
		gotArgs = append([]string(nil), args...)
		return 0, []byte(`{"exitCode":0}`), nil
	}
	in := strings.NewReader("1\n1\n0\n")
	var out, errOut bytes.Buffer
	menuServiceTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &errOut}, config{lang: "zh"}, "service-restart")
	if calls != 2 {
		t.Fatalf("dispatch calls=%d, want action+status", calls)
	}
	if len(gotArgs) < 4 || gotArgs[0] != "restart" || gotArgs[1] != "--unit" || gotArgs[2] != "xray" || gotArgs[3] != "--json" {
		t.Fatalf("args=%q", gotArgs)
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("zh", "menu.service.actionPassed", i18n.T("zh", "menu.xray")))) {
		t.Fatalf("success state missing:\n%s", out.String())
	}
}

func TestMenuServiceStatusRendersTypedUnits(t *testing.T) {
	original := menuServiceDispatch
	t.Cleanup(func() { menuServiceDispatch = original })
	menuServiceDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		if len(args) != 2 || args[0] != "status" || args[1] != "--json" {
			t.Fatalf("args=%q", args)
		}
		raw, _ := json.Marshal(service.StatusReport{Units: []service.UnitState{
			{Name: "xray", Unit: "xray.service", Active: "active", Enabled: "enabled"},
			{Name: "nginx", Unit: "nginx.service", Active: "inactive", Enabled: "disabled"},
		}})
		return 0, raw, nil
	}
	in := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	menuServiceStatusPage(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &errOut}, config{lang: "zh"})
	text := menuComparableText(out.String())
	for _, want := range []string{
		i18n.T("zh", "menu.xray"), localizedServiceState("zh", "active"),
		i18n.T("zh", "menu.nginx"), localizedServiceState("zh", "inactive"),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("status missing %q:\n%s", want, out.String())
		}
	}
}

func TestMainMenuServiceStatusIDOpensTypedPage(t *testing.T) {
	original := menuServiceDispatch
	t.Cleanup(func() { menuServiceDispatch = original })
	calls := 0
	menuServiceDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls++
		raw, _ := json.Marshal(service.StatusReport{Units: []service.UnitState{{Name: "xray", Unit: "xray.service", Active: "active", Enabled: "enabled"}}})
		return 0, raw, nil
	}
	root := menuInstalledTestRoot(t)
	input := strings.NewReader("5\ns\n1\n0\n0\n")
	var out, errOut bytes.Buffer
	code := menu(t.Context(), Options{In: input, Out: &out, Err: &errOut}, config{root: root, lang: "zh"})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%s", code, errOut.String())
	}
	if calls == 0 {
		t.Fatal("main menu did not route service-status through typed page")
	}
	if strings.Contains(out.String(), "xray.service active=") {
		t.Fatalf("service status fell back to raw CLI output:\n%s", out.String())
	}
	if !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("zh", "menu.service.statusLine",
		i18n.T("zh", "menu.xray"), localizedServiceState("zh", "active"), localizedServiceState("zh", "enabled")))) {
		t.Fatalf("typed service status missing:\n%s", out.String())
	}
}

func menuRowsText(rows []menuRow) string {
	var b strings.Builder
	for _, row := range rows {
		b.WriteString(row.Text)
		b.WriteByte('\n')
	}
	return b.String()
}
