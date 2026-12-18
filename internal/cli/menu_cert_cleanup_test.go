package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuCertCleanupKeepReasonGroups(t *testing.T) {
	entries := []deploy.CertPlanEntry{
		{Action: "keep", Owner: "project", InUse: true, Reason: "referenced by an effective configuration", Path: "/private/reference"},
		{Action: "keep", Owner: "third-party", Reason: "the .user-managed marker forbids automatic removal", Path: "/private/user"},
		{Action: "keep", Owner: "unknown", Reason: "ownership is not proven by the manager's ownership record; not removed", Path: "/private/owner"},
		{Action: "keep", Owner: "unknown", Reason: "cannot read /private/dir while proving ownership: permission denied", Path: "/private/read"},
		{Action: "keep", Owner: "unknown", Reason: "empty directory has no ownership record", Path: "/private/empty"},
		{Action: "keep", Owner: "project", Reason: "the effective configuration could not be fully scanned; cannot prove this certificate is unused", Path: "/private/scan"},
		{Action: "keep", Owner: "unknown", Kind: "symlink", Reason: "symlink left untouched", Path: "/private/link"},
		{Action: "keep", Owner: "third-party", Reason: "external acme.sh accounts, renewal state, CA material, hooks, and files are retained for manual management", Path: "/private/acme"},
	}
	counts := menuCertCleanupKeepCounts(entries)
	want := map[string]int{"inUse": 1, "userManaged": 1, "ownership": 1, "scanIncomplete": 2, "special": 2, "acme": 1}
	if len(counts) != len(want) {
		t.Fatalf("groups=%v, want %v", counts, want)
	}
	for key, n := range want {
		if counts[key] != n {
			t.Errorf("%s=%d, want %d", key, counts[key], n)
		}
	}
	rows := menuCertCleanupKeepRows("en", entries)
	text := menuRowsText(rows)
	for group, n := range want {
		key := menuCertCleanupKeepKey(group)
		if !strings.Contains(text, i18n.T("en", key, n)) {
			t.Errorf("missing localized reason %s count %d: %q", key, n, text)
		}
	}
	for _, private := range []string{"/private/reference", "/private/user", "/private/owner", "/private/scan", "/private/link", "/private/acme"} {
		if strings.Contains(text, private) {
			t.Fatalf("keep summary leaked private path %s: %q", private, text)
		}
	}
}

func TestMenuCertCleanupUnknownKeepReasonIsGeneric(t *testing.T) {
	entries := []deploy.CertPlanEntry{{
		Action: "keep", Owner: "unknown", Path: "/private/path",
		Reason: "unmapped internal failure with /private/path and token=secret",
	}}
	counts := menuCertCleanupKeepCounts(entries)
	if counts["other"] != 1 {
		t.Fatalf("counts=%v, want other=1", counts)
	}
	text := menuRowsText(menuCertCleanupKeepRows("en", entries))
	if strings.Contains(text, "/private/path") || strings.Contains(text, "token=secret") || strings.Contains(text, "unmapped internal") {
		t.Fatalf("unknown reason leaked raw diagnostic: %q", text)
	}
	if !strings.Contains(text, i18n.T("en", "menu.certCleanup.keep.other", 1)) {
		t.Fatalf("missing generic preserved reason: %q", text)
	}
}

const testMenuCertPreviewJSON = `{"missing":false,"dryRun":true,"planSha256":"plan-123","planned":[{"action":"delete","path":"etc/idleleo/cert/xray.crt"},{"action":"delete","path":"etc/idleleo/cert/xray.key"},{"action":"keep","owner":"unknown","reason":"ownership is not proven by the manager's ownership record; not removed","path":"third.pem"}]}`
const testMenuCertApplyJSON = `{"missing":false,"dryRun":false,"planSha256":"plan-123","removed":["xray.crt","xray.key"],"skipped":["third.pem"],"planned":[{"action":"delete","path":"xray.crt"},{"action":"delete","path":"xray.key"},{"action":"keep","owner":"unknown","path":"third.pem"}]}`

func TestMenuCertCleanupBindsPlanAndOnlyAppliesAfterTwoConfirmations(t *testing.T) {
	old := menuCertCleanupDispatch
	t.Cleanup(func() { menuCertCleanupDispatch = old })
	for _, tc := range []struct {
		name               string
		input              string
		wantCalls          int
		cancelAfterPreview bool
	}{
		{name: "preview zero cancels", input: "0\n0\n", wantCalls: 1},
		{name: "EOF before apply", input: "", wantCalls: 1},
		{name: "preview one then confirmation zero", input: "1\n0\n0\n", wantCalls: 1},
		{name: "two explicit ones apply", input: "1\n1\n0\n", wantCalls: 2},
		{name: "context cancelled before preview", input: "1\n1\n0\n", wantCalls: 1, cancelAfterPreview: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls [][]string
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			menuCertCleanupDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
				calls = append(calls, append([]string{}, args...))
				if len(calls) == 1 {
					if tc.cancelAfterPreview {
						cancel()
					}
					return 0, []byte(testMenuCertPreviewJSON), nil
				}
				return 0, []byte(testMenuCertApplyJSON), nil
			}
			in := strings.NewReader(tc.input)
			var out, errOut bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &errOut}
			menuCertCleanup(ctx, bufio.NewScanner(in), opts, config{lang: "en", root: "/"})
			if len(calls) != tc.wantCalls {
				t.Fatalf("dispatch calls=%d want %d; args=%v", len(calls), tc.wantCalls, calls)
			}
			for i, args := range calls {
				joined := strings.Join(args, " ")
				if len(args) < 2 || args[0] != "cert" || args[1] != "clear" {
					t.Fatalf("unexpected args: %v", args)
				}
				if i == 0 && !strings.Contains(joined, "--include-plan-sha256") {
					t.Fatalf("preview lacks plan hash request: %v", args)
				}
				if i == 1 {
					if !strings.Contains(joined, "--expected-plan-sha256 plan-123") || !strings.Contains(joined, "--yes") {
						t.Fatalf("apply did not bind approved plan: %v", args)
					}
				}
			}
		})
	}
}

func TestMenuCertCleanupApplyInvalidReportIsUnconfirmed(t *testing.T) {
	old := menuCertCleanupDispatch
	t.Cleanup(func() { menuCertCleanupDispatch = old })
	for _, raw := range []string{`null`, `{}`, `not-json`,
		`{"dryRun":false,"planSha256":"other","removed":[],"skipped":[],"planned":[]}`,
		`{"dryRun":false,"planSha256":"plan-123","removed":[],"skipped":[],"planned":[{"action":"keep"}]}`,
		`{"dryRun":false,"planSha256":"plan-123","removed":[],"skipped":["third.pem"],"planned":[{"action":"delete"},{"action":"delete"},{"action":"keep"}]}`,
		`{"dryRun":true,"planSha256":"plan-123","removed":[],"skipped":["x"],"planned":[{"action":"keep"}]}`} {
		t.Run(raw, func(t *testing.T) {
			calls := 0
			menuCertCleanupDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
				calls++
				if calls == 1 {
					return 0, []byte(testMenuCertPreviewJSON), nil
				}
				return 0, []byte(raw), nil
			}
			in := strings.NewReader("1\n1\n0\n")
			var out, errOut bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &errOut}
			menuCertCleanup(context.Background(), bufio.NewScanner(in), opts, config{lang: "en", root: "/"})
			text := menuComparableText(out.String())
			if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.certCleanup.resultUnconfirmed"))) {
				t.Fatalf("invalid apply report claimed a normal result: %q", out.String())
			}
			if strings.Contains(text, menuComparableText(i18n.T("en", "menu.certCleanup.done", 0, 0))) {
				t.Fatalf("zero-value success was displayed: %q", out.String())
			}
		})
	}
}

func TestMenuCertCleanupLongPreview40ColumnsPaginatesWithoutApply(t *testing.T) {
	old := menuCertCleanupDispatch
	t.Cleanup(func() { menuCertCleanupDispatch = old })
	calls := 0
	menuCertCleanupDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		calls++
		var entries []string
		for i := 0; i < 30; i++ {
			entries = append(entries, fmt.Sprintf(`{"action":"delete","path":"etc/idleleo/cert/very-long-managed-certificate-name-%02d.crt"}`, i))
		}
		raw := `{"missing":false,"dryRun":true,"planSha256":"plan-long","planned":[` + strings.Join(entries, ",") + `]}`
		return 0, []byte(raw), nil
	}
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "24")
	in := strings.NewReader("n\np\n0\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut}
	menuCertCleanup(context.Background(), bufio.NewScanner(in), opts, config{lang: "zh", root: "/"})
	if calls != 1 {
		t.Fatalf("calls=%d, N/P/cancel must not apply", calls)
	}
	text := stripTerminalControls(out.String())
	if !strings.Contains(text, i18n.T("zh", "menu.result.nextPage")) || !strings.Contains(text, i18n.T("zh", "menu.result.previousPage")) {
		t.Fatalf("long preview did not expose pager actions: %q", out.String())
	}
}

func TestMenuCertCleanupFailureDoesNotClaimSuccessOrLeakDetail(t *testing.T) {
	old := menuCertCleanupDispatch
	t.Cleanup(func() { menuCertCleanupDispatch = old })
	for _, tc := range []struct {
		name string
		code int
		raw  string
	}{
		{name: "nonzero", code: 7, raw: `{}`},
		{name: "invalidJSON", code: 0, raw: `not-json`},
		{name: "missingPlanHash", code: 0, raw: `{"missing":false,"planned":[{"action":"delete","path":"x"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			menuCertCleanupDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
				return tc.code, []byte(tc.raw), []byte("sensitive /private/path token=secret")
			}
			in := strings.NewReader("0\n")
			var out, errOut bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &errOut}
			menuCertCleanup(context.Background(), bufio.NewScanner(in), opts, config{lang: "en", root: "/"})
			text := menuComparableText(out.String())
			if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.certCleanup.failed"))) {
				t.Fatalf("failure title missing: %q", out.String())
			}
			if strings.Contains(text, menuComparableText(i18n.T("en", "menu.certCleanup.done", 0, 0))) || strings.Contains(out.String(), "/private/path") || strings.Contains(out.String(), "token=secret") {
				t.Fatalf("failure leaked success or raw detail: %q", out.String())
			}
		})
	}
}

func TestMenuCertCleanupPreview40ColumnsHeight(t *testing.T) {
	report := deploy.ClearCertsReport{PlanSHA256: "plan", Planned: []deploy.CertPlanEntry{
		{Action: "delete", Path: "etc/idleleo/cert/xray.crt"},
		{Action: "delete", Path: "etc/idleleo/cert/xray.key"},
		{Action: "keep", Owner: "project", InUse: true, Reason: "referenced by an effective configuration"},
		{Action: "keep", Owner: "unknown", Reason: "ownership is not proven by the manager's ownership record; not removed"},
		{Action: "keep", Owner: "third-party", Reason: "the .user-managed marker forbids automatic removal"},
	}}
	cfg := config{lang: "zh", root: "/"}
	page := menuCertCleanupPage(cfg, menuCertCleanupPreviewRows(cfg.lang, cfg.root, report))
	page.Summary = append(page.Summary,
		menuRow{Text: i18n.T(cfg.lang, "menu.confirm.certCleanup"), Wrap: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Wrap: true},
	)
	page.Sections = []menuSection{{Rows: []menuRow{{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes")}, {Text: "0  " + i18n.T(cfg.lang, "menu.cancel")}}}}
	page.Footer = nil
	page.Prompt = i18n.T(cfg.lang, "menu.confirm.heading")
	caps := menuTerminalCaps{Columns: 40, Rows: 23}
	if got := len(pageRowsForCaps(page, caps, false)); got > caps.Rows {
		t.Fatalf("40x24 confirmation uses %d rows > %d; needs pagination or compact grouping", got, caps.Rows)
	}
}

func TestMenuCertCleanupPreviewRowsContainPlanAndSafety(t *testing.T) {
	report := deploy.ClearCertsReport{Planned: []deploy.CertPlanEntry{
		{Action: "delete", Path: "etc/idleleo/cert/xray.crt"},
		{Action: "delete", Path: "etc/idleleo/cert/xray.key"},
		{Action: "keep", Owner: "third-party", Reason: "ownership is not proven by the manager's ownership record; not removed", Path: "etc/idleleo/cert/third-party.pem"},
	}}
	rows := menuCertCleanupPreviewRows("zh", "/", report)
	text := menuRowsText(rows)
	for _, want := range []string{
		i18n.T("zh", "menu.certCleanup.plan", 2, 1),
		i18n.T("zh", "menu.certCleanup.impact"),
		i18n.T("zh", "menu.certCleanup.removePath", "etc/idleleo/cert/xray.crt"),
		i18n.T("zh", "menu.certCleanup.removePath", "etc/idleleo/cert/xray.key"),
		i18n.T("zh", "menu.certCleanup.keep.ownership", 1),
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in preview: %q", want, text)
		}
	}
}
