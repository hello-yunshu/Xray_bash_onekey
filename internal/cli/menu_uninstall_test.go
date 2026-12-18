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

func runMenuUninstallForTest(t *testing.T, input string, report map[string]any, code int) (string, int) {
	t.Helper()
	oldStatus := menuUninstallStatus
	oldDispatch := menuUninstallDispatch
	oldLang := menuSessionLang
	oldContainer := menuUninstallInContainer
	t.Cleanup(func() {
		menuUninstallStatus = oldStatus
		menuUninstallDispatch = oldDispatch
		menuSessionLang = oldLang
		menuUninstallInContainer = oldContainer
	})
	menuSessionLang = ""
	menuUninstallInContainer = func() bool { return false }
	menuUninstallStatus = func(context.Context, config) (bool, error) { return true, nil }
	calls := 0
	menuUninstallDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		calls++
		if report == nil {
			return code, nil, []byte("unlink /private/host/xray: permission denied")
		}
		raw, _ := json.Marshal(report)
		return code, raw, nil
	}
	cfg := config{lang: "en"}
	in := strings.NewReader(input)
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	menuUninstallTask(context.Background(), bufio.NewScanner(in), opts, cfg)
	return out.String(), calls
}

func TestMenuUninstallCancelDoesNotDispatch(t *testing.T) {
	out, calls := runMenuUninstallForTest(t, "0\n", nil, 0)
	if calls != 0 || !strings.Contains(out, i18n.T("en", "menu.cancelled")) {
		t.Fatalf("calls=%d cancel output=%q", calls, out)
	}
}

func TestMenuUninstallSuccessSummarizesPreservedConfigWithoutPaths(t *testing.T) {
	report := map[string]any{
		"removed":        []string{"/private/host/xray", "/private/host/nginx"},
		"serviceStopped": true, "serviceDisabled": true, "configPreserved": true,
		"warnings": []string{"failed to remove 203.0.113.10 at host.example"},
	}
	out, calls := runMenuUninstallForTest(t, "1\n0\n", report, 0)
	if calls != 1 {
		t.Fatalf("calls=%d", calls)
	}
	want := menuComparableText(i18n.T("en", "menu.uninstall.resultSummary", 2, true, true, true))
	if !strings.Contains(menuComparableText(out), want) {
		t.Fatalf("summary %q missing from %q", want, out)
	}
	for _, forbidden := range []string{"/private/host", "203.0.113.10", "host.example", "xray.uninstall.removed"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("raw detail %q leaked: %q", forbidden, out)
		}
	}
}

func TestMenuUninstallInvalidSuccessDoesNotClaimConfigPreserved(t *testing.T) {
	out, calls := runMenuUninstallForTest(t, "1\n0\n", map[string]any{"removed": []string{}}, 0)
	if calls != 1 {
		t.Fatalf("calls=%d", calls)
	}
	text := menuComparableText(out)
	if strings.Contains(text, menuComparableText(i18n.T("en", "menu.network.result.success"))) ||
		strings.Contains(text, menuComparableText(i18n.T("en", "menu.uninstall.configPreserved.true"))) {
		t.Fatalf("invalid report claimed success/config preservation: %q", out)
	}
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.ops.invalidReport"))) {
		t.Fatalf("invalid report reason missing: %q", out)
	}
}

func TestMenuUninstallFailureHidesPath(t *testing.T) {
	out, _ := runMenuUninstallForTest(t, "1\n0\n", nil, 1)
	if strings.Contains(out, "/private/host") || !strings.Contains(out, i18n.T("en", "menu.network.result.failed")) {
		t.Fatalf("failure output unsafe: %q", out)
	}
}
