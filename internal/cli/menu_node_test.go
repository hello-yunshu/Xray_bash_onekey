package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestMenuNodeShowRouteOpensStructuredOverview(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("1\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu exit=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "Node overview") {
		t.Fatalf("1/1 did not open the structured node overview: %q", out.String())
	}
	if strings.Contains(out.String(), "inbound[") || strings.Contains(out.String(), "sha256:") {
		t.Fatalf("node overview exposed raw command output: %q", out.String())
	}
}

func testMenuNodeReport() menuNodeReport {
	return menuNodeReport{
		Status: app.StatusReport{
			SchemaVersion: 1, Installed: true, Engine: "xray", Role: "node", TLS: "Reality", Transport: "raw",
			Service: runtime.ServiceState{Xray: "active", Nginx: "inactive", Enabled: "enabled"},
			Config:  app.ConfigStatus{MatchesMetadata: true},
		},
		PublicPort:  menuDataValue[string]{State: menuDataKnown, Value: "8443"},
		UserCount:   3,
		UserCountOK: true,
		Config: store.ConfigView{
			Path: "/private/managed/config.json", SHA256: "secret-fingerprint", Bytes: 1702,
			TopLevelKeys: []string{"dns", "inbounds", "outbounds", "routing"},
			Inbounds: []store.InboundView{{
				Index: 0, Tag: "main", Protocol: "vless", Listen: "0.0.0.0", Port: "8443", Network: "raw", Security: "reality",
			}},
			Custom: store.CustomView{DNS: true, Routing: true, Outbounds: true, OtherTopLevelKeys: []string{"customPolicy"}},
		},
	}
}

func TestMenuNodeOverviewDetailsReturnToOverview(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("1\n1\n2\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("overview/details return failed: rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	if strings.Count(out.String(), "Node overview / Nodes and sharing") < 2 {
		t.Fatalf("0 from details did not return to overview: %q", out.String())
	}
	if !strings.Contains(out.String(), "Inbound listeners") {
		t.Fatalf("overview action 2 did not open details: %q", out.String())
	}
}

func TestMenuNodeSummaryAndDetailsLocalizeWithoutSecrets(t *testing.T) {
	report := testMenuNodeReport()
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		summary := menuPageAllText(menuPage{Summary: menuNodeSummaryRows(lang, report)})
		for _, want := range []string{
			i18n.T(lang, "menu.status.configMatched"),
			i18n.T(lang, "menu.summary.publicPort", "8443"),
			i18n.T(lang, "menu.summary.users", 3),
			i18n.T(lang, "menu.node.inboundCount", 1),
		} {
			if want != "" && !strings.Contains(summary, want) {
				t.Errorf("%s node summary omitted %q: %q", lang, want, summary)
			}
		}
		details := menuRowsText(menuNodeDetailRows(lang, report))
		for _, want := range []string{
			i18n.T(lang, "menu.node.inboundLine", 0, "vless", "8443", "raw", "reality", "0.0.0.0"),
			i18n.T(lang, "menu.node.inboundTag", "main"),
			i18n.T(lang, "menu.node.preservedLine", i18n.T(lang, "menu.yes"), i18n.T(lang, "menu.yes"), i18n.T(lang, "menu.yes")),
			i18n.T(lang, "menu.node.sections", "dns, inbounds, outbounds, routing"),
			i18n.T(lang, "menu.node.customSections", "customPolicy"),
		} {
			if !strings.Contains(details, want) {
				t.Errorf("%s node details omitted %q: %q", lang, want, details)
			}
		}
		for _, leaked := range []string{"/private/managed", "secret-fingerprint", "1702"} {
			if strings.Contains(summary+details, leaked) {
				t.Errorf("%s node page leaked machine/secret field %q", lang, leaked)
			}
		}
	}
}

func TestMenuCertificateRowUsesSingularDayOnlyForOne(t *testing.T) {
	for _, lang := range []string{"en", "fr"} {
		for _, tc := range []struct {
			days int
			want string
		}{
			{days: 0, want: i18n.T(lang, "menu.summary.certDays", 0)},
			{days: 1, want: i18n.T(lang, "menu.summary.certDay", 1)},
			{days: 2, want: i18n.T(lang, "menu.summary.certDays", 2)},
		} {
			data := menuDailyData{}
			data.Certificate.State = menuDataKnown
			data.Certificate.Value.RemainingDays = tc.days
			row, ok := menuCertificateRow(lang, data)
			if !ok || row.Text != tc.want {
				t.Errorf("%s days=%d row=%q ok=%v want=%q", lang, tc.days, row.Text, ok, tc.want)
			}
			compact, ok := menuCertificateRow(lang, data, true)
			compactKey := "menu.home.compact.certDays"
			if tc.days == 1 {
				compactKey = "menu.home.compact.certDay"
			}
			wantCompact := i18n.T(lang, compactKey, tc.days)
			if !ok || compact.Text != wantCompact {
				t.Errorf("%s compact days=%d row=%q ok=%v want=%q", lang, tc.days, compact.Text, ok, wantCompact)
			}
		}
	}
	if got := i18n.T("en", "menu.home.compact.certDay", 1); got != "Cert 1 day" {
		t.Fatalf("English singular compact row = %q", got)
	}
}

func TestMenuNodeMixedServiceStatesAreNotPaintedAllHealthy(t *testing.T) {
	report := testMenuNodeReport()
	rows := menuNodeSummaryRows("en", report)
	for _, row := range rows {
		if strings.Contains(row.Text, "Xray:") && row.Tone == menuToneHealthy {
			t.Fatalf("merged Xray/Nginx row used healthy tone while Nginx was inactive: %+v", row)
		}
	}
}

func TestMenuNodeNginxApplicabilityFollowsOwnership(t *testing.T) {
	report := testMenuNodeReport()
	report.NginxState = menuDataNotApplicable
	text := menuRowsText(menuNodeSummaryRows("en", report))
	if !strings.Contains(text, "Nginx: "+i18n.T("en", "menu.notApplicable")) {
		t.Fatalf("unmanaged Nginx was not shown as N/A: %q", text)
	}
	report.NginxState = menuDataKnown
	text = menuRowsText(menuNodeSummaryRows("en", report))
	if !strings.Contains(text, "Nginx: inactive") || strings.Contains(text, "Nginx: "+i18n.T("en", "menu.notApplicable")) {
		t.Fatalf("managed stopped Nginx was hidden as N/A: %q", text)
	}
}

func TestMenuNodeCompactSummaryAndDetailsPaginateInsteadOfClip(t *testing.T) {
	report := testMenuNodeReport()
	report.Config.Inbounds = make([]store.InboundView, 8)
	for i := range report.Config.Inbounds {
		report.Config.Inbounds[i] = store.InboundView{Index: i, Tag: "long-operator-defined-inbound-tag", Protocol: "vless", Listen: "0.0.0.0", Port: "8443", Network: "xhttp", Security: "reality"}
	}
	summaryPage := menuPage{Title: i18n.T("fr", "menu.node.title"), Breadcrumb: i18n.T("fr", "menu.category.1"), Summary: menuNodeSummaryRows("fr", report)}
	var out bytes.Buffer
	info := renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 23}, summaryPage)
	if info.NeedsScroll {
		t.Fatalf("40x24 node summary needs scroll: %+v", info)
	}
	detailPage := menuPage{Title: i18n.T("fa", "menu.node.title"), Breadcrumb: i18n.T("fa", "menu.node.details"), Summary: menuNodeDetailRows("fa", report)}
	caps := menuTerminalCaps{Columns: 40, Rows: 23}
	build := func(rows []menuRow, index, count int) menuPage {
		p := detailPage
		p.Summary = menuResultWithPageStatus("fa", rows, index, count)
		p.Footer = menuResultPagerFooter("fa", "menu.back", index, count, caps)
		p.Prompt = i18n.T("fa", "menu.prompt")
		return p
	}
	pages := menuPaginateResultRowsWithOptions(detailPage.Summary, menuTerminalCaps{Columns: 40, Rows: 23}, build, false)
	if len(pages) < 2 {
		t.Fatalf("8 inbound details produced %d page, want explicit pagination", len(pages))
	}
	seen := map[int]bool{}
	for pageIndex, rows := range pages {
		built := build(rows, pageIndex, len(pages))
		rendered := pageRowsForCaps(built, caps, false)
		if len(rendered) > caps.Rows {
			t.Errorf("detail page %d uses %d rows, available %d", pageIndex, len(rendered), caps.Rows)
		}
		text := menuRowsText(rows)
		for i := range report.Config.Inbounds {
			if strings.Contains(text, i18n.T("fa", "menu.node.inboundLine", i, "vless", "8443", "xhttp", "reality", "0.0.0.0")) {
				seen[i] = true
			}
		}
	}
	for i := range report.Config.Inbounds {
		if !seen[i] {
			t.Errorf("inbound %d missing from all detail pages", i)
		}
	}
}

func TestMenuNodeTaskRetriesInvalidReport(t *testing.T) {
	old := menuNodeDispatch
	t.Cleanup(func() { menuNodeDispatch = old })
	calls := 0
	menuNodeDispatch = func(_ context.Context, _ Options, _ config, cmd string, args []string) (int, []byte, []byte) {
		calls++
		if cmd == "status" && calls == 1 {
			return 0, []byte(`{"schemaVersion":99,"installed":true}`), nil
		}
		if cmd == "status" {
			status := testMenuNodeReport().Status
			status.Config.Path = "/sandbox/etc/idleleo/conf/xray/config.json"
			raw, _ := json.Marshal(status)
			return 0, raw, nil
		}
		if cmd != "config" || len(args) == 0 {
			t.Fatalf("unexpected config dispatch: %s %v", cmd, args)
		}
		if len(args) != 4 || args[0] != "inspect" || args[1] != "--json" || args[2] != "--path" || args[3] != "etc/idleleo/conf/xray/config.json" {
			t.Fatalf("config inspect did not reuse root-relative status path: %v", args)
		}
		raw, _ := json.Marshal(testMenuNodeReport().Config)
		return 0, raw, nil
	}
	var out, errOut bytes.Buffer
	in := strings.NewReader("R\n0\n")
	menuNodeTask(context.Background(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &errOut, TTY: true}, config{lang: "en", root: "/sandbox"}, menuDailyData{}, false)
	if calls != 3 || !strings.Contains(out.String(), i18n.T("en", "menu.node.title")) {
		t.Fatalf("invalid report retry did not recover: calls=%d out=%q err=%q", calls, out.String(), errOut.String())
	}
}

func TestMenuNodeUsesStatusRuntimePathForNonDefaultConfig(t *testing.T) {
	defaultConfig := `{"inbounds":[{"tag":"default-file","port":8443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	customConfig := `{"inbounds":[{"tag":"custom-file","port":9443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	root := menuDailyNodeFixture(t, defaultConfig)
	customRel := "etc/idleleo/conf/xray/custom.json"
	writeMenuDailyFixture(t, root, customRel, []byte(customConfig), 0o600)
	metadataPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	rawMetadata, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	var metadata store.Metadata
	if err := json.Unmarshal(rawMetadata, &metadata); err != nil {
		t.Fatal(err)
	}
	metadata.RuntimeConfigPath = customRel
	metadata.RuntimeSHA256 = store.HashBytes([]byte(customConfig))
	rawMetadata, _ = json.Marshal(metadata)
	if err := os.WriteFile(metadataPath, rawMetadata, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("1\n3\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("non-default runtime path route failed: rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText("custom-file")) || !strings.Contains(text, "9443") {
		t.Fatalf("custom runtime config was not inspected: %q", out.String())
	}
	if strings.Contains(out.String(), "default-file") {
		t.Fatalf("menu inspected the default config instead of status runtime path: %q", out.String())
	}
}

func TestMenuNodeFailureDoesNotRenderRawHostPath(t *testing.T) {
	old := menuNodeDispatch
	t.Cleanup(func() { menuNodeDispatch = old })
	menuNodeDispatch = func(_ context.Context, _ Options, _ config, _ string, _ []string) (int, []byte, []byte) {
		return 1, nil, []byte("symlink refused: /private/host/root/etc/idleleo/conf/xray/config.json")
	}
	var out, errOut bytes.Buffer
	in := strings.NewReader("0\n")
	menuNodeTask(context.Background(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &errOut, TTY: true}, config{lang: "en"}, menuDailyData{}, false)
	if strings.Contains(out.String(), "/private/host") || strings.Contains(out.String(), "symlink refused") {
		t.Fatalf("node failure leaked raw host diagnostic: %q", out.String())
	}
	comparable := menuComparableText(out.String())
	if !strings.Contains(comparable, menuComparableText(i18n.T("en", "menu.node.unavailable"))) || !strings.Contains(comparable, menuComparableText(i18n.T("en", "menu.port.result.runDiagnostics"))) {
		t.Fatalf("failure lost safe explanation or diagnostics action: %q", out.String())
	}
}

func TestMenuNodeReadAllowedDuringDriftButShareStaysBlocked(t *testing.T) {
	raw := `{"inbounds":[{"tag":"main","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	root := menuDailyNodeFixture(t, raw)
	path := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	if err := os.WriteFile(path, []byte(strings.Replace(raw, `"port":443`, `"port":8443`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	data := readMenuDailyData(context.Background(), root, "en")
	for _, cmd := range []string{"show", "config inspect"} {
		if state := menuActionState(data, menuActionByCmd(t, "1", cmd)); state != menuDataKnown {
			t.Errorf("read-only %s blocked during drift: %s", cmd, state)
		}
	}
	if state := menuActionState(data, menuActionByCmd(t, "1", "xray share")); state == menuDataKnown {
		t.Fatalf("share became available during drift: %s", state)
	}
}
