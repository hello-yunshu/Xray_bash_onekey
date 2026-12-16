package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func writeMenuLogFixture(t *testing.T, root, kind, body string) string {
	t.Helper()
	path := filepath.Join(root, "var/log/xray", kind+".log")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMenuLogsCleanRequiresConfirmationAndUsesCore(t *testing.T) {
	for _, tc := range []struct {
		name      string
		input     string
		wantEmpty bool
	}{
		{name: "default no preserves log", input: "5\nT\n4\n0\n0\n0\n", wantEmpty: false},
		{name: "confirmed truncates", input: "5\nT\n4\n1\n0\n0\n0\n", wantEmpty: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := menuInstalledTestRoot(t)
			markSandbox(t, root)
			path := writeMenuLogFixture(t, root, "access", "sensitive diagnostic records\n")
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
				In: strings.NewReader(tc.input), Out: &out, Err: &errOut, TTY: true,
			})
			if code != 0 {
				t.Fatalf("logs clean rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
			}
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantEmpty && len(body) != 0 {
				t.Fatalf("confirmed log was not truncated: %q\nOUTPUT=%s\nSTDERR=%s", body, out.String(), errOut.String())
			}
			if !tc.wantEmpty && string(body) == "" {
				t.Fatal("default-No confirmation truncated the log")
			}
			after, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) {
				t.Fatal("cleanup replaced the inode instead of truncating the active file")
			}
			if tc.wantEmpty && !strings.Contains(out.String(), i18n.T("en", "menu.logs.clean.done")) {
				t.Fatalf("success result missing: %q", out.String())
			}
		})
	}
}

func TestMenuLogsCleanFailureAndPartialRemainVisible(t *testing.T) {
	original := menuLogsCleanDispatch
	t.Cleanup(func() { menuLogsCleanDispatch = original })
	for _, tc := range []struct {
		name    string
		code    int
		raw     []byte
		errRaw  []byte
		wantKey string
		detail  string
	}{
		{name: "dispatch failure", code: 1, errRaw: []byte("permission denied\n"), wantKey: "menu.logs.clean.failed", detail: "permission denied"},
		{name: "partial report", code: 0, raw: []byte(`{"truncated":[],"failed":[{"path":"protected.log","error":"permission denied"}],"freedBytes":0}`), wantKey: "menu.logs.clean.partial", detail: "protected.log: permission denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			menuLogsCleanDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
				return tc.code, tc.raw, tc.errRaw
			}
			in := strings.NewReader("1\n0\n")
			var out bytes.Buffer
			menuLogsCleanTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			text := menuComparableText(menuLogDisplayText(out.String()))
			wantTitle := i18n.T("en", tc.wantKey)
			if tc.wantKey == "menu.logs.clean.partial" {
				wantTitle = i18n.T("en", tc.wantKey, 1)
			}
			if !strings.Contains(text, menuComparableText(wantTitle)) || !strings.Contains(text, menuComparableText(tc.detail)) {
				t.Fatalf("result missing %s/detail %q:\n%s", tc.wantKey, tc.detail, out.String())
			}
		})
	}
}

func TestMenuLogsRotateRequiresConfirmationAndUsesCore(t *testing.T) {
	original := menuLogsRotateDispatch
	t.Cleanup(func() { menuLogsRotateDispatch = original })
	var calls [][]string
	menuLogsRotateDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls = append(calls, append([]string(nil), args...))
		raw, _ := json.Marshal(deploy.RotationReport{Enabled: args[1] == "enable", TimerActive: false, TimerStateKnown: true, Removed: []string{}})
		return 0, raw, nil
	}
	for _, tc := range []struct {
		name  string
		input string
		want  string
		calls int
	}{
		{name: "default no", input: "1\n0\n", calls: 0},
		{name: "enable", input: "1\n1\n1\n0\n", want: "enable", calls: 1},
		{name: "disable", input: "2\n1\n1\n0\n", want: "disable", calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			in := strings.NewReader(tc.input)
			var out bytes.Buffer
			menuLogsRotateTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			if len(calls) != tc.calls {
				t.Fatalf("dispatch calls=%d want %d output=%s", len(calls), tc.calls, out.String())
			}
			if tc.want != "" && (len(calls[0]) < 4 || calls[0][0] != "logs" || calls[0][1] != "rotate" || calls[0][2] != tc.want) {
				t.Fatalf("args=%q want mode %s", calls[0], tc.want)
			}
			if tc.want == "enable" && !strings.Contains(menuComparableText(menuLogDisplayText(out.String())), menuComparableText(i18n.T("en", "menu.logs.rotate.timerUntouched"))) {
				t.Fatalf("sandbox/inactive timer boundary missing: %s", out.String())
			}
		})
	}
}

func TestMenuLogsRotateDisableDistinguishesUnknownTimer(t *testing.T) {
	original := menuLogsRotateDispatch
	t.Cleanup(func() { menuLogsRotateDispatch = original })
	for _, tc := range []struct {
		name string
		rep  deploy.RotationReport
		want string
	}{
		{name: "active confirmed", rep: deploy.RotationReport{TimerActive: true, TimerStateKnown: true}, want: "menu.logs.rotate.timerKept"},
		{name: "inactive confirmed", rep: deploy.RotationReport{TimerStateKnown: true}, want: "menu.logs.rotate.timerUntouched"},
		{name: "unknown not claimed kept", rep: deploy.RotationReport{}, want: "menu.logs.rotate.timerUnknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			menuLogsRotateDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
				raw, _ := json.Marshal(tc.rep)
				return 0, raw, nil
			}
			in := strings.NewReader("2\n1\n0\n")
			var out bytes.Buffer
			menuLogsRotateTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			text := menuComparableText(menuLogDisplayText(out.String()))
			if !strings.Contains(text, menuComparableText(i18n.T("en", tc.want))) {
				t.Fatalf("missing %q in %s", tc.want, out.String())
			}
			for _, other := range []string{"menu.logs.rotate.timerKept", "menu.logs.rotate.timerUntouched", "menu.logs.rotate.timerUnknown"} {
				if other != tc.want && strings.Contains(text, menuComparableText(i18n.T("en", other))) {
					t.Fatalf("contradictory timer state %q also shown: %s", other, out.String())
				}
			}
		})
	}
}

func TestXrayLogsRotateTextAndJSONKeepTimerState(t *testing.T) {
	original := xrayLogsEnableRotation
	t.Cleanup(func() { xrayLogsEnableRotation = original })
	xrayLogsEnableRotation = func(context.Context, deploy.LogsSpec) (deploy.RotationReport, error) {
		return deploy.RotationReport{
			Enabled: true, ConfigPath: "/managed/logrotate", DropinPath: "/managed/dropin",
			Warnings: []string{},
		}, nil
	}
	var out, errOut bytes.Buffer
	code := xrayLogs(t.Context(), Options{Out: &out, Err: &errOut}, config{lang: "en"}, []string{"rotate", "enable"})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("text rotate rc=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "timerActive=false") || !strings.Contains(out.String(), "timerState=unknown") {
		t.Fatalf("text output lost unknown timer state: %q", out.String())
	}

	xrayLogsEnableRotation = func(context.Context, deploy.LogsSpec) (deploy.RotationReport, error) {
		return deploy.RotationReport{Partial: true, TimerActive: true, TimerStateKnown: true}, errors.New("validation failed")
	}
	out.Reset()
	errOut.Reset()
	code = xrayLogs(t.Context(), Options{Out: &out, Err: &errOut}, config{lang: "en", json: true}, []string{"rotate", "enable", "--json"})
	if code == 0 {
		t.Fatal("partial failure must remain nonzero")
	}
	var report deploy.RotationReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("failure stdout must retain the JSON report: %v\n%s", err, out.String())
	}
	if !report.Partial || !report.TimerActive || !report.TimerStateKnown {
		t.Fatalf("failure report lost observed state: %+v", report)
	}
	if !strings.Contains(errOut.String(), "validation failed") {
		t.Fatalf("error detail missing: %q", errOut.String())
	}
}

func TestMenuLogsRotateFailureShowsPartialTimerReport(t *testing.T) {
	original := menuLogsRotateDispatch
	t.Cleanup(func() { menuLogsRotateDispatch = original })
	menuLogsRotateDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		raw, _ := json.Marshal(deploy.RotationReport{
			Enabled: false, TimerActive: true, TimerStateKnown: true, Partial: true,
			Warnings: []string{},
		})
		return 1, raw, []byte("logrotate --debug failed\n")
	}
	in := strings.NewReader("1\n1\n0\n")
	var out bytes.Buffer
	menuLogsRotateTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
	text := menuComparableText(menuLogDisplayText(out.String()))
	for _, key := range []string{
		"menu.logs.rotate.failed",
		"menu.logs.rotate.failedPartial",
		"menu.logs.rotate.timerActive",
	} {
		if !strings.Contains(text, menuComparableText(i18n.T("en", key))) {
			t.Fatalf("failure result missing %s:\n%s", key, out.String())
		}
	}
}

func TestMenuLogsRotateFailureShowsInstallHint(t *testing.T) {
	original := menuLogsRotateDispatch
	t.Cleanup(func() { menuLogsRotateDispatch = original })
	menuLogsRotateDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		return 1, nil, []byte("logrotate is not installed; install it first\n")
	}
	in := strings.NewReader("1\n1\n0\n")
	var out bytes.Buffer
	menuLogsRotateTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
	text := menuComparableText(menuLogDisplayText(out.String()))
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.logs.rotate.failed"))) ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.logs.rotate.installHint"))) {
		t.Fatalf("failure/install guidance missing:\n%s", out.String())
	}
}

func TestMainMenuLogsRotateUsesTypedTask(t *testing.T) {
	original := menuLogsRotateDispatch
	t.Cleanup(func() { menuLogsRotateDispatch = original })
	called := false
	menuLogsRotateDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		called = true
		raw, _ := json.Marshal(deploy.RotationReport{Enabled: true, Warnings: []string{"sandbox root: systemd timer not touched"}})
		return 0, raw, nil
	}
	root := menuInstalledTestRoot(t)
	in := strings.NewReader("5\nT\n6\n1\n1\n0\n0\n0\n")
	var out, errOut bytes.Buffer
	code := menu(t.Context(), Options{In: in, Out: &out, Err: &errOut, TTY: true}, config{root: root, lang: "en"})
	if code != 0 || !called {
		t.Fatalf("main loop did not route logs rotate: rc=%d called=%v stderr=%s", code, called, errOut.String())
	}
}

func captureMenuLogsTask(t *testing.T, root, language, input string, follow bool) (string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	reader := strings.NewReader(input)
	opts := Options{In: reader, Out: &out, Err: &errOut, TTY: true}
	cfg := config{root: root, lang: language}
	menuLogsTask(context.Background(), bufio.NewScanner(reader), opts, cfg, follow)
	return out.String(), errOut.String()
}

func TestMenuLogsSnapshotShowsRecordsAndReturns(t *testing.T) {
	root := t.TempDir()
	writeMenuLogFixture(t, root, "access", "first-record\nsecond-record\n")
	out, errOut := captureMenuLogsTask(t, root, "en", "1\n0\n", false)

	if errOut != "" {
		t.Fatalf("unexpected stderr: %q", errOut)
	}
	for _, want := range []string{
		i18n.T("en", "menu.logs.scope", i18n.T("en", "menu.logs.access"), menuLogSnapshotLimit),
		"first-record", "second-record", "0  Back", "R  " + i18n.T("en", "menu.logs.refresh"),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("snapshot output omitted %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "COMMITTED") || strings.Contains(out, "menu.command.failed") {
		t.Fatalf("read-only snapshot implied a mutation or command failure: %q", out)
	}
}

func TestMenuLogsSnapshotMissingAndEmptyAreDistinct(t *testing.T) {
	for _, tc := range []struct {
		name string
		body *string
		want string
		tone menuTone
	}{
		{name: "missing", want: "menu.logs.missing", tone: menuToneWarning},
		{name: "empty", body: stringPtr(""), want: "menu.logs.empty", tone: menuToneMuted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.body != nil {
				writeMenuLogFixture(t, root, "error", *tc.body)
			}
			snapshot := menuLogsLoad(context.Background(), config{root: root, lang: "en"}, "error")
			page := menuLogsSnapshotPage(config{lang: "en"}, menuTerminalCaps{Columns: 80, Rows: 24}, snapshot, []menuLogPageRange{{}}, 0, "menu.action.logs")
			if !menuPageContainsText(page, i18n.T("en", tc.want)) {
				t.Fatalf("page omitted %s: %#v", tc.want, page.Summary)
			}
			if len(page.Summary) < 2 || page.Summary[1].Tone != tc.tone {
				t.Fatalf("state tone/page rows incorrect: %#v", page.Summary)
			}
		})
	}
}

func TestMenuLogsSnapshotFailureShowsReason(t *testing.T) {
	old := menuLogsShow
	t.Cleanup(func() { menuLogsShow = old })
	menuLogsShow = func(context.Context, string, string, int, bool, io.Writer) error {
		return errors.New("permission denied for /private/var/log/xray/error.log")
	}
	snapshot := menuLogsLoad(context.Background(), config{root: "/tmp/root", lang: "en"}, "error")
	page := menuLogsSnapshotPage(config{lang: "en"}, menuTerminalCaps{Columns: 80, Rows: 24}, snapshot, []menuLogPageRange{{}}, 0, "menu.action.logs")
	if !menuPageContainsText(page, i18n.T("en", "menu.logs.readFailed")) || !menuPageContainsText(page, "permission denied") {
		t.Fatalf("failure did not retain actionable cause: %#v", page.Summary)
	}
}

func TestMenuLogDisplayTextFiltersTerminalAndCredentialValues(t *testing.T) {
	raw := "safe\x1b[2J\x1b]0;bad-title\x07 line\r\n" +
		"uuid=11111111-1111-4111-8111-111111111111 \u202ehidden\u202c " +
		"https://example.test/?pbk=secret-public-key&sid=secret-sid\n"
	got := menuLogDisplayText(raw)
	for _, forbidden := range []string{"\x1b", "\r", "\u202e", "\u202c", "11111111-1111-4111-8111-111111111111", "secret-public-key", "secret-sid", "bad-title"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("display text retained %q: %q", forbidden, got)
		}
	}
	if !strings.Contains(got, "safe line") || !strings.Contains(got, "uuid=[REDACTED]") {
		t.Fatalf("safe log content was lost: %q", got)
	}
}

func TestMenuLogPaginationNeverDropsOrDuplicatesRecords(t *testing.T) {
	lines := make([]string, 180)
	for i := range lines {
		lines[i] = fmt.Sprintf("record-%03d %s", i, strings.Repeat("x", 90))
	}
	snapshot := menuLogSnapshot{kind: "access", lines: lines}
	for _, width := range []int{20, 40, 80, 120} {
		caps := menuTerminalCaps{Columns: width, Rows: 24}
		pages := menuLogPaginate("zh", caps, snapshot)
		if len(pages) < 2 {
			t.Fatalf("width %d produced %d pages, want multiple", width, len(pages))
		}
		var displayed strings.Builder
		for i, pageRange := range pages {
			if len(pageRange.rows) == 0 {
				t.Fatalf("width %d page %d has no display rows", width, i)
			}
			for _, row := range pageRange.rows {
				displayed.WriteString(row)
			}
			frame := menuLogsSnapshotPage(config{lang: "zh"}, caps, snapshot, pages, i, "menu.action.logs")
			frame.Prompt = i18n.T("zh", "menu.prompt")
			if height := menuLogPageHeight(frame, caps); height > caps.Rows {
				t.Fatalf("width %d page %d height=%d rows=%d", width, i, height, caps.Rows)
			}
		}
		want := strings.Join(lines, "")
		if got := displayed.String(); got != want {
			t.Fatalf("width %d display chunks changed raw records: got %d bytes want %d", width, len(got), len(want))
		}
	}
}

func TestMenuLogSplitDisplayRecordPreservesUTF8AndBytes(t *testing.T) {
	for _, line := range []string{
		"  " + strings.Repeat("abc/", 100),
		"2026 删除节点 " + strings.Repeat("数据", 80) + " https://example.test/path",
		strings.Repeat("é", 120),
	} {
		parts := menuLogSplitDisplayRecord(line, 24)
		if got := strings.Join(parts, ""); got != line {
			t.Fatalf("split changed record bytes: got %q want %q", got, line)
		}
		for _, part := range parts {
			if !utf8.ValidString(part) {
				t.Fatalf("split produced invalid UTF-8: %x", []byte(part))
			}
			if displayColumns(part) > 24 {
				t.Fatalf("part width=%d exceeds 24: %q", displayColumns(part), part)
			}
		}
	}
}

func TestMenuLogsSnapshotSixLanguages(t *testing.T) {
	root := t.TempDir()
	writeMenuLogFixture(t, root, "access", "real-log-record\n")
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		out, errOut := captureMenuLogsTask(t, root, language, "1\n0\n", false)
		if errOut != "" {
			t.Fatalf("%s stderr=%q", language, errOut)
		}
		if !strings.Contains(out, i18n.T(language, "menu.logs.scope", i18n.T(language, "menu.logs.access"), menuLogSnapshotLimit)) {
			t.Errorf("%s omitted localized scope: %q", language, out)
		}
		if language != "en" && strings.Contains(out, "latest 200 records") {
			t.Errorf("%s leaked English source into snapshot: %q", language, out)
		}
	}
}

func TestMainMenuLogsRouteOpensTaskAndReturns(t *testing.T) {
	root := menuInstalledTestRoot(t)
	writeMenuLogFixture(t, root, "access", "main-menu-log-marker\n")
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("5\nt\n2\n1\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "main-menu-log-marker") {
		t.Fatalf("5/L/2/1 did not open log snapshot: %q", out.String())
	}
}

func TestMenuLogsFollowStopsOnZeroWithoutSecondReader(t *testing.T) {
	oldShow, oldLimit := menuLogsShow, menuLogsFollowLimit
	t.Cleanup(func() { menuLogsShow, menuLogsFollowLimit = oldShow, oldLimit })
	menuLogsFollowLimit = time.Second
	menuLogsShow = func(ctx context.Context, _ string, _ string, _ int, follow bool, out io.Writer) error {
		if !follow {
			t.Error("follow used snapshot mode")
		}
		_, _ = out.Write([]byte("live-line\n"))
		<-ctx.Done()
		return nil
	}
	var out, errOut bytes.Buffer
	input := strings.NewReader("x\n0\n0\n")
	scanner := bufio.NewScanner(input)
	done := make(chan struct{})
	go func() {
		menuLogsFollow(context.Background(), scanner, Options{In: input, Out: &out, Err: &errOut, TTY: true}, config{lang: "en", root: t.TempDir()}, "access", "menu.action.logsFollow")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("follow did not stop and return")
	}
	text := out.String()
	if !strings.Contains(text, "live-line") || !strings.Contains(text, i18n.T("en", "menu.logs.followStopped")) {
		t.Fatalf("follow output missing line or stop result: %q", text)
	}
	if !strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("invalid follow key was not retried: %q", errOut.String())
	}
}

func TestMenuLogsStoppedResultLanguageKeyRebuildsWithoutSecondReader(t *testing.T) {
	oldShow, oldLang := menuLogsShow, menuSessionLang
	t.Cleanup(func() { menuLogsShow, menuSessionLang = oldShow, oldLang })
	menuSessionLang = ""
	menuLogsShow = func(ctx context.Context, _ string, _ string, _ int, follow bool, out io.Writer) error {
		<-ctx.Done()
		return nil
	}
	reader := strings.NewReader("0\nl\n2\n0\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: reader, Out: &out, Err: &errOut, TTY: true}
	done := make(chan struct{})
	go func() {
		menuLogsFollow(context.Background(), bufio.NewScanner(reader), opts, config{lang: "zh", langExplicit: true, root: t.TempDir()}, "access", "menu.action.logsFollow")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stopped log result did not process L and return")
	}
	if strings.Contains(errOut.String(), i18n.T("zh", "menu.invalid")) || strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("L was not handled by stopped result: %q", errOut.String())
	}
	if !strings.Contains(out.String(), "English") || !strings.Contains(out.String(), i18n.T("en", "menu.logs.followStopped")) {
		t.Fatalf("language page or rebuilt English stop result missing: %q", out.String())
	}
}

func TestMenuLogLineWriterBoundsUnterminatedRecord(t *testing.T) {
	var out bytes.Buffer
	writer := &menuLogLineWriter{out: &out}
	if _, err := writer.Write(bytes.Repeat([]byte("x"), menuLogMaxRecordBytes+1)); err == nil {
		t.Fatal("oversized unterminated record was accepted without an error")
	}
	if out.Len() != 0 {
		t.Fatalf("oversized partial record was emitted: %d bytes", out.Len())
	}
}

func TestMenuLogsFollowFailureIsNotSuccess(t *testing.T) {
	oldShow := menuLogsShow
	t.Cleanup(func() { menuLogsShow = oldShow })
	menuLogsShow = func(context.Context, string, string, int, bool, io.Writer) error {
		return errors.New("read failed: permission denied")
	}
	var out, errOut bytes.Buffer
	input := strings.NewReader("0\n")
	menuLogsFollow(context.Background(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &errOut, TTY: true}, config{lang: "en"}, "access", "menu.action.logsFollow")
	normalized := strings.Join(strings.Fields(stripTestANSI(out.String())), " ")
	if !strings.Contains(normalized, i18n.T("en", "menu.logs.followFailed")) || strings.Contains(normalized, i18n.T("en", "menu.logs.followStopped")) {
		t.Fatalf("early read failure was hidden as ordinary stop: %q", out.String())
	}
	if strings.Contains(normalized, "permission denied") {
		t.Fatalf("raw log path diagnostic must stay behind Details, not the main result: %q", out.String())
	}
}

func menuPageContainsText(page menuPage, want string) bool {
	for _, row := range page.Summary {
		if strings.Contains(row.Text, want) {
			return true
		}
	}
	for _, section := range page.Sections {
		for _, row := range section.Rows {
			if strings.Contains(row.Text, want) {
				return true
			}
		}
	}
	return false
}

func stringPtr(value string) *string { return &value }
