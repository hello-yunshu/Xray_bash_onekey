package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuShareRowsExcludeStandaloneUUIDAndClashYAML(t *testing.T) {
	info := menuShareReport{
		Mode: "reality", Transport: "raw", UUID: "11111111-1111-4111-8111-111111111111",
		Email: "alice", Host: "example.test", Port: 8443,
		ShareURI:  "vless://11111111-1111-4111-8111-111111111111@example.test:8443?type=raw#alice",
		ClashYAML: "proxies:\n  - uuid: 11111111-1111-4111-8111-111111111111\n",
	}
	rows := menuShareResultRows("en", info, true, nil, "", "")
	parts := make([]string, 0, len(rows))
	for _, row := range rows {
		parts = append(parts, row.Text)
	}
	text := strings.Join(parts, "\n")
	for _, want := range []string{"example.test", "8443", "vless://", "contains the selected user's credentials"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %q", want, text)
		}
	}
	if strings.Contains(text, "proxies:") || strings.Contains(text, "uuid=") {
		t.Fatalf("duplicate credential/YAML output leaked: %q", text)
	}
}

func TestMenuUsersShareJSONDispatchAndReturn(t *testing.T) {
	old := menuShareDispatch
	oldLang := menuSessionLang
	t.Cleanup(func() { menuShareDispatch = old; menuSessionLang = oldLang })
	menuSessionLang = ""
	calls := 0
	menuShareDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		calls++
		if cmd != "xray" || strings.Contains(strings.Join(args, " "), "--qr") {
			t.Fatalf("unexpected share command: %s %v", cmd, args)
		}
		return 0, []byte(`{"mode":"reality","transport":"raw","email":"alice","host":"example.test","port":8443,"shareUri":"vless://user@example.test:8443","warnings":[]}`), nil
	}
	in := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	menuUsersShareJSON(context.Background(), bufio.NewScanner(in), opts, config{lang: "en"}, "alice", 0, "example.test", "/tmp/config.json", false)
	if calls != 1 {
		t.Fatalf("calls=%d", calls)
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, "vless://user@example.test:8443") || !strings.Contains(text, "credentials") {
		t.Fatalf("share result missing URI or notice: %q", out.String())
	}
}

func TestMenuShareHostSessionDefaultIsExplicitAndScoped(t *testing.T) {
	var out, errOut bytes.Buffer
	in := strings.NewReader("\nnode.example.net\n")
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	host, ok := menuShareHostForUser(context.Background(), bufio.NewScanner(in), opts, config{lang: "en"}, "alice", "Reality · 8443", "")
	if !ok || host != "node.example.net" {
		t.Fatalf("first host=%q ok=%v", host, ok)
	}
	if !strings.Contains(out.String(), "alice") || !strings.Contains(out.String(), "Reality · 8443") {
		t.Fatalf("host input lost selected user/node context: %q", out.String())
	}

	out.Reset()
	in2 := strings.NewReader("\n")
	opts2 := Options{In: in2, Out: &out, Err: &errOut, TTY: true}
	host, ok = menuShareHostForUser(context.Background(), bufio.NewScanner(in2), opts2, config{lang: "en"}, "bob", "Reality · 8443", host)
	if !ok || host != "node.example.net" {
		t.Fatalf("empty input did not reuse confirmed session host: %q %v", host, ok)
	}
	if !strings.Contains(out.String(), "Default: node.example.net") {
		t.Fatalf("session default was not visible before submission: %q", out.String())
	}

	out.Reset()
	in3 := strings.NewReader("\n0\n")
	opts3 := Options{In: in3, Out: &out, Err: &errOut, TTY: true}
	if host, ok = menuShareHostForUser(context.Background(), bufio.NewScanner(in3), opts3, config{lang: "en"}, "carol", "", ""); ok || host != "" {
		t.Fatalf("empty first host or cancel returned %q %v", host, ok)
	}
}

func TestMenuShareHostCancelReturnsWithoutHost(t *testing.T) {
	in := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	host, ok := menuShareHost(context.Background(), bufio.NewScanner(in), opts, config{lang: "en"})
	if ok || host != "" {
		t.Fatalf("cancel returned host=%q ok=%v", host, ok)
	}
}

func TestMenuShareURIControlCharactersAreRemoved(t *testing.T) {
	info := menuShareReport{Mode: "reality", Host: "example.test", Port: 443, ShareURI: "vless://user@example.test\nFAKE RESULT\x1b[2J"}
	rows := menuShareResultRows("en", info, true, nil, "", "")
	uri := rows[1].Text
	if strings.ContainsAny(uri, "\r\n\x1b") || strings.Contains(uri, "\n") {
		t.Fatalf("URI can inject another terminal line/control sequence: %q", uri)
	}
	if !strings.HasPrefix(uri, "vless://user@example.test") {
		t.Fatalf("normal URI prefix was removed: %q", uri)
	}
}

func TestMenuShareQRRowsKeepMatrixAndCredentialBoundary(t *testing.T) {
	info := menuShareReport{Mode: "reality", Transport: "raw", Email: "alice", Host: "example.test", Port: 443, ShareURI: "vless://secret@example.test:443"}
	qr := "  █████\n██   █\n  █████\n"
	rows := menuShareResultRows("en", info, true, nil, qr, "")
	text := menuRowsText(rows)
	if !strings.Contains(text, "█████") || strings.Contains(text, info.ShareURI) {
		t.Fatalf("QR view should contain matrix but not duplicate URI: %q", text)
	}
	if !strings.Contains(text, "credentials") {
		t.Fatalf("QR view lost credential notice: %q", text)
	}
	for _, row := range rows {
		if strings.Contains(row.Text, "█████") && !strings.HasPrefix(row.Text, "  ") {
			t.Fatalf("matrix row lacks uniform indentation: %q", row.Text)
		}
	}
}

func TestMenuShareQRErrorFallsBackToCompleteURI(t *testing.T) {
	info := menuShareReport{Mode: "reality", Transport: "raw", Email: "alice", Host: "example.test", Port: 443, ShareURI: "vless://secret@example.test:443"}
	rows := menuShareResultRows("en", info, true, nil, "", i18n.T("en", "menu.share.qrUnavailable"), "qrencode missing")
	text := menuRowsText(rows)
	for _, want := range []string{"could not be generated", info.ShareURI, "qrencode missing"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in QR fallback: %q", want, text)
		}
	}
	if strings.Contains(text, "invalid") || strings.Contains(text, "Connection details are unavailable") {
		t.Fatalf("QR encoder failure was misreported as invalid share data: %q", text)
	}
}

func TestMenuUsersShareQRDispatchAndUnavailableFallback(t *testing.T) {
	oldDispatch, oldQR, oldLang := menuShareDispatch, menuShareTerminalQR, menuSessionLang
	t.Cleanup(func() {
		menuShareDispatch, menuShareTerminalQR, menuSessionLang = oldDispatch, oldQR, oldLang
	})
	menuSessionLang = ""
	dispatchCalls, qrCalls := 0, 0
	menuShareDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		dispatchCalls++
		if strings.Contains(strings.Join(args, " "), "--qr") {
			t.Fatalf("menu must obtain JSON and render QR itself: %v", args)
		}
		return 0, []byte(`{"mode":"reality","transport":"raw","email":"alice","host":"example.test","port":443,"shareUri":"vless://secret@example.test:443"}`), nil
	}
	menuShareTerminalQR = func(link, lang string) (string, error) {
		qrCalls++
		if link != "vless://secret@example.test:443" {
			t.Fatalf("QR encoded wrong link: %q", link)
		}
		return "", errors.New("qrencode unavailable")
	}
	in := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	t.Setenv("COLUMNS", "80")
	t.Setenv("LINES", "40")
	menuUsersShareJSON(context.Background(), bufio.NewScanner(in), opts, config{lang: "en"}, "alice", 0, "example.test", "/tmp/config.json", true)
	if dispatchCalls != 1 || qrCalls != 1 {
		t.Fatalf("dispatch=%d qr=%d, want one each", dispatchCalls, qrCalls)
	}
	text := stripTerminalControls(out.String())
	compact := strings.Join(strings.Fields(text), "")
	if !strings.Contains(compact, "couldnotbegenerated") || !strings.Contains(compact, "vless://secret@example.test:443") {
		t.Fatalf("QR failure did not retain URI fallback: %q", out.String())
	}
}

func TestMenuShareQRFitsOnlyCompletePage(t *testing.T) {
	oldQR := menuShareTerminalQR
	t.Cleanup(func() { menuShareTerminalQR = oldQR })
	qr := strings.Repeat("████████████████████████████████████████████████████████\n", 31)
	wideQR := strings.Repeat("████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████\n", 31)
	menuShareTerminalQR = func(link, lang string) (string, error) {
		if link == "vless://wide@example.test:443" {
			return wideQR, nil
		}
		return qr, nil
	}
	info := menuShareReport{Mode: "reality", Transport: "raw", Email: "alice", Host: "example.test", Port: 443, ShareURI: "vless://secret@example.test:443"}
	for _, tc := range []struct {
		name       string
		cols       int
		rows       int
		wideURI    bool
		wantQR     bool
		wantNotice string
	}{
		{name: "80x24 falls back without partial matrix", cols: 80, rows: 24, wantQR: false, wantNotice: "QR code not shown"},
		{name: "40x40 rejects wide matrix", cols: 40, rows: 40, wantQR: false, wantNotice: "QR code not shown"},
		{name: "120x40 shows complete matrix", cols: 120, rows: 40, wantQR: true},
		{name: "over 120 columns gives actionable fallback", cols: 120, rows: 80, wideURI: true, wantQR: false, wantNotice: "wider than the menu’s 120-column layout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("COLUMNS", strconv.Itoa(tc.cols))
			t.Setenv("LINES", strconv.Itoa(tc.rows))
			in := strings.NewReader("0\n")
			var out, errOut bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &errOut}
			oldDispatch, oldLang := menuShareDispatch, menuSessionLang
			menuSessionLang = ""
			shareURI := info.ShareURI
			if tc.wideURI {
				shareURI = "vless://wide@example.test:443"
			}
			menuShareDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
				return 0, []byte(`{"mode":"reality","transport":"raw","email":"alice","host":"example.test","port":443,"shareUri":"` + shareURI + `"}`), nil
			}
			t.Cleanup(func() { menuShareDispatch = oldDispatch; menuSessionLang = oldLang })
			menuUsersShareJSON(context.Background(), bufio.NewScanner(in), opts, config{lang: "en"}, "alice", 0, "example.test", "/tmp/config.json", true)
			ansi := regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
			text := ansi.ReplaceAllString(out.String(), "")
			compact := strings.Join(strings.Fields(text), "")
			hasQR := strings.Contains(text, "████")
			if hasQR != tc.wantQR {
				t.Fatalf("QR shown=%v want %v; output=%q", hasQR, tc.wantQR, text)
			}
			if !tc.wantQR {
				if !strings.Contains(text, tc.wantNotice) || !strings.Contains(compact, strings.Join(strings.Fields(shareURI), "")) {
					t.Fatalf("QR fallback missing %q or complete link: %q", tc.wantNotice, text)
				}
				if strings.Contains(text, "██") {
					t.Fatalf("partial QR matrix leaked into fallback: %q", text)
				}
			} else if strings.Contains(text, info.ShareURI) {
				t.Fatalf("successful QR should not duplicate full URI: %q", text)
			} else if got := menuShareQRLineCount(text); got != 31 {
				t.Fatalf("QR matrix rows=%d, want 31 complete rows; output=%q", got, text)
			}
		})
	}
}

func TestMenuShareLongURI40ColumnsPhysicalRowsFit(t *testing.T) {
	oldDispatch, oldLang := menuShareDispatch, menuSessionLang
	t.Cleanup(func() { menuShareDispatch, menuSessionLang = oldDispatch, oldLang })
	menuSessionLang = ""
	uri := "vless://11111111-1111-4111-8111-111111111111@share.example.test:8443?encryption=none&flow=&security=reality&sni=example.com&fp=chrome&pbk=j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8&sid=0123456789abcdef&type=raw#idleleo-reality"
	if len(uri) != 227 {
		t.Fatalf("fixture URI length=%d, want 227 (real PTY regression)", len(uri))
	}
	raw, err := json.Marshal(menuShareReport{Mode: "reality", Transport: "raw", Email: "alice", Host: "example.test", Port: 443, ShareURI: uri})
	if err != nil {
		t.Fatal(err)
	}
	menuShareDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		return 0, raw, nil
	}
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "24")
	t.Setenv("IDLELEO_ASCII", "")
	in := strings.NewReader("n\np\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut}
	menuUsersShareJSON(context.Background(), bufio.NewScanner(in), opts, config{lang: "zh"}, "alice", 0, "example.test", "/tmp/config.json", false)
	info, ok := menuShareReportValid(0, raw, "alice")
	if !ok {
		t.Fatal("fixture rejected")
	}
	caps := menuTerminalCaps{Columns: 40, Rows: 23}
	rows := menuShareResultRows("zh", info, true, nil, "", "")
	base := menuPage{Title: i18n.T("zh", "menu.users.action.share"), Breadcrumb: i18n.T("zh", "menu.category.2")}
	build := func(summary []menuRow, index, count int) menuPage {
		page := base
		page.Summary = menuResultWithPageStatus("zh", summary, index, count)
		page.Footer = menuResultPagerFooter("zh", "menu.result.return", index, count, caps)
		page.Prompt = i18n.T("zh", "menu.prompt")
		return page
	}
	pages := menuPaginateResultRowsWithOptions(rows, caps, build, false)
	if len(pages) == 0 {
		t.Fatal("no result pages")
	}
	foundURI := false
	for _, row := range rows {
		if row.Text == uri {
			foundURI = true
			if !row.MeasureTerminalWrap {
				t.Fatal("URI must participate in physical-row measurement without hard wrapping")
			}
		}
	}
	if !foundURI {
		t.Fatal("result builder changed the complete URI before pagination")
	}
	for i, pageRows := range pages {
		page := build(pageRows, i, len(pages))
		if got := len(pageRowsForCaps(page, caps, false)); got > caps.Rows {
			t.Fatalf("page %d physical rows=%d > %d", i+1, got, caps.Rows)
		}
	}
	rendered := pageRowsForCaps(build(rows, 0, 1), caps, false)
	noWriteRows := 0
	for _, row := range rendered {
		if row.NoWrite {
			noWriteRows++
		}
	}
	if noWriteRows == 0 {
		t.Fatal("long URI did not reserve its automatic terminal-wrap continuation rows")
	}
	var rawPage bytes.Buffer
	renderTerminalMenuPage(&rawPage, caps, build(rows, 0, 1))
	if !strings.Contains(rawPage.String(), uri) {
		t.Fatal("rendered output does not contain the original contiguous URI")
	}
	if strings.Contains(rawPage.String(), uri[:40]+"\n") {
		t.Fatal("renderer inserted a newline inside the copyable URI")
	}
	if len(pages) > 1 && (!strings.Contains(out.String(), i18n.T("zh", "menu.result.nextPage")) || !strings.Contains(out.String(), i18n.T("zh", "menu.result.previousPage"))) {
		t.Fatalf("pager keys missing from multipage output: %q", out.String())
	}
}

func TestMenuShareTerminalWidthIsNormalizedForMeasurement(t *testing.T) {
	t.Setenv("COLUMNS", "200")
	t.Setenv("LINES", "40")
	caps := detectMenuTerminalCaps(strings.NewReader(""), &bytes.Buffer{})
	if caps.Columns != 120 {
		t.Fatalf("columns=%d, want render-clamped 120", caps.Columns)
	}
}

func menuShareQRLineCount(output string) int {
	count := 0
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.ContainsAny(trimmed, "█▀▄") {
			count++
		}
	}
	return count
}

func TestMenuShareInvalidReportHasNoURI(t *testing.T) {
	valid := `{"mode":"reality","transport":"raw","email":"alice","host":"host","port":443,"shareUri":"vless://secret@host"}`
	if _, ok := menuShareReportValid(0, []byte(`{"shareUri":"vless://secret@host","uuid":"x"}`), "alice"); ok {
		t.Fatal("report missing required mode/transport/host/port accepted")
	}
	if _, ok := menuShareReportValid(8, []byte(valid), "alice"); ok {
		t.Fatal("nonzero exit accepted")
	}
	if _, ok := menuShareReportValid(0, []byte(valid), "bob"); ok {
		t.Fatal("report for a different selected user accepted")
	}
	if _, ok := menuShareReportValid(0, []byte(valid), ""); ok {
		t.Fatal("empty selected user bypassed binding validation")
	}
	if _, ok := menuShareReportValid(0, []byte(valid), "alice"); !ok {
		t.Fatal("valid matching report rejected")
	}
}
