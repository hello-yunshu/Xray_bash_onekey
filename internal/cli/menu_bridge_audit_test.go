package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
)

func testMenuBridgeAudit() legacybridge.Audit {
	return legacybridge.Audit{
		SchemaVersion: 1, Verdict: legacybridge.VerdictNeedsFix, Role: "node", TLS: "Reality", Transport: "raw",
		UserCount: 3, CustomDNS: true, CustomRouting: true, CustomOutbounds: true, CustomItems: []legacybridge.CustomItem{{Kind: "dns", Path: "/private/host/custom.json", Detail: "secret detail"}},
		PermissionFixes: []legacybridge.PermissionFix{{Path: "/private/host/etc/idleleo/conf", Reason: "tighten"}},
		CertRenewal:     legacybridge.CertRenewalPlan{InventoryComplete: false, Domain: "node.example.invalid", OtherRenewalWriters: []string{"cron"}, Blockers: []string{"private /host/path blocker"}},
		Findings: []legacybridge.Finding{
			{Code: "legacy-unit-missing", Severity: "fix", Message: "missing /private/host/etc/systemd unit"},
			{Code: "port-conflict", Severity: "block", Message: "conflict at /private/host"},
			{Code: "custom-dns-present", Severity: "warn", Message: "custom DNS at /private/host"},
			{Code: "permissions-etc-idleleo-conf-xray-config", Severity: "fix", Message: "mode includes /private/host/etc/idleleo/conf/xray/config.json"},
		},
	}
}

func TestMenuBridgeAuditLocalizesSummaryWithoutRawPaths(t *testing.T) {
	audit := testMenuBridgeAudit()
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		rows := menuBridgeAuditSummaryRows(lang, audit)
		text := menuRowsText(rows)
		for _, want := range []string{
			i18n.T(lang, "menu.bridge.verdict.needsFix"),
			i18n.T(lang, "menu.bridge.findingCounts", 1, 2, 1),
			i18n.T(lang, "menu.bridge.customLine", 1, 1, 1, 1),
			i18n.T(lang, "menu.bridge.certIncomplete"),
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s audit summary omitted %q: %q", lang, want, text)
			}
		}
		for _, leaked := range []string{"/private/host", "secret detail", "private /host/path blocker"} {
			if strings.Contains(text, leaked) {
				t.Errorf("%s summary leaked %q", lang, leaked)
			}
		}
	}
}

func TestMenuBridgeAuditDetailsShowStableCodesOnly(t *testing.T) {
	text := menuRowsText(menuBridgeAuditDetailRows("en", testMenuBridgeAudit()))
	for _, want := range []string{"legacy-unit-missing", "port-conflict", "custom-dns-present", "permissions-managed-path", "block", "fix", "warn"} {
		if !strings.Contains(text, want) {
			t.Errorf("details omitted %q: %q", want, text)
		}
	}
	for _, leaked := range []string{"/private/host", "missing /private", "permissions-etc-idleleo", "node.example.invalid"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("details leaked raw finding message/path/domain %q: %q", leaked, text)
		}
	}
	for _, unsafe := range []string{"../../private", "UPPER CASE", "bad\nnewline", "permissions-/etc/idleleo/conf"} {
		if got := menuBridgeFindingCode("en", unsafe); got == unsafe && got != "permissions-managed-path" {
			t.Errorf("unsafe finding code %q passed through unchanged as %q", unsafe, got)
		}
	}
}

func TestMenuBridgeAuditTopologyUsesClosedEnums(t *testing.T) {
	for _, value := range []string{"/private/host/install_config.json", "TLS\n/secret/path", "Reality;rm -rf /"} {
		audit := testMenuBridgeAudit()
		audit.Role = value
		audit.TLS = value
		audit.Transport = value
		text := menuRowsText(menuBridgeAuditSummaryRows("en", audit))
		if strings.Contains(text, value) || strings.Contains(text, "/private/host") || strings.Contains(text, "/secret/path") {
			t.Fatalf("unsafe topology value %q was displayed: %q", value, text)
		}
	}
	if got := menuBridgeTLS("en", "Reality"); got != "Reality" {
		t.Fatalf("valid TLS enum changed: %q", got)
	}
	if got := menuBridgeTransport("en", "onlygrpc"); got != "onlygrpc" {
		t.Fatalf("valid legacy transport changed: %q", got)
	}
}

func TestMenuBridgeAuditUnknownVerdictIsNotSuccess(t *testing.T) {
	if got := menuBridgeVerdictTone(""); got == menuToneSuccess {
		t.Fatal("empty verdict used success tone")
	}
	if got := menuBridgeVerdictTone("future-state"); got != menuToneWarning {
		t.Fatalf("unknown verdict tone=%v, want warning", got)
	}
}

func TestMenuBridgeAuditCompactLayoutAndManyFindings(t *testing.T) {
	caps := menuTerminalCaps{Columns: 40, Rows: 23}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		audit := testMenuBridgeAudit()
		page := menuPage{Title: i18n.T(lang, "menu.bridge.title"), Breadcrumb: i18n.T(lang, "menu.group.migrationRepair"), Summary: menuBridgeAuditSummaryRows(lang, audit)}
		var out bytes.Buffer
		info := renderTerminalMenuPage(&out, caps, page)
		if info.NeedsScroll {
			t.Errorf("%s bridge summary needs scroll at 40x24: %+v", lang, info)
		}

		detailPage := page
		detailPage.Summary = menuBridgeAuditDetailRows(lang, audit)
		build := func(rows []menuRow, index, count int) menuPage {
			p := detailPage
			p.Summary = menuResultWithPageStatus(lang, rows, index, count)
			p.Footer = menuResultPagerFooter(lang, "menu.back", index, count, caps)
			p.Prompt = i18n.T(lang, "menu.prompt")
			return p
		}
		pages := menuPaginateResultRowsWithOptions(detailPage.Summary, caps, build, false)
		if len(pages) == 0 || !strings.Contains(menuRowsText(pages[0]), "legacy-unit-missing") {
			t.Errorf("%s first detail page hides finding codes behind repeated summary: %q", lang, menuRowsText(pages[0]))
		}
	}
	audit := testMenuBridgeAudit()
	for i := 0; i < 20; i++ {
		audit.Findings = append(audit.Findings, legacybridge.Finding{Code: "stable-test-code", Severity: "warn", Message: "/private/host/raw"})
	}
	page := menuPage{Title: "audit", Summary: menuBridgeAuditDetailRows("en", audit)}
	build := func(rows []menuRow, index, count int) menuPage {
		p := page
		p.Summary = menuResultWithPageStatus("en", rows, index, count)
		p.Footer = menuResultPagerFooter("en", "menu.back", index, count, caps)
		p.Prompt = i18n.T("en", "menu.prompt")
		return p
	}
	pages := menuPaginateResultRowsWithOptions(page.Summary, caps, build, false)
	if len(pages) < 2 {
		t.Fatalf("23 findings produced %d page, want pagination", len(pages))
	}
	for i, rows := range pages {
		if got := len(pageRowsForCaps(build(rows, i, len(pages)), caps, false)); got > caps.Rows {
			t.Fatalf("page %d rows=%d > %d", i, got, caps.Rows)
		}
	}
}

func TestMenuBridgeAuditNavigationDoesNotEnterMigrationWriteFlow(t *testing.T) {
	for _, tc := range []struct {
		name        string
		input       string
		want        string
		allowLadder bool
	}{
		{name: "details and back", input: "6\n4\n3\n2\n0\n0\n0\n", want: "legacy-metadata-missing"},
		{name: "recheck", input: "6\n4\n3\nr\n0\n0\n0\n", want: i18n.T("en", "menu.bridge.verdict.blocked")},
		{name: "diagnostics", input: "6\n4\n3\nd\n0\n0\n0\n0\n", want: i18n.T("en", "menu.doctor.title")},
		{name: "migration ladder only", input: "6\n4\n3\nm\n0\n0\n0\n0\n", want: i18n.T("en", "menu.migrate.step.status"), allowLadder: true},
		{name: "eof", input: "6\n4\n3\n", want: i18n.T("en", "menu.bridge.title")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := menuInstalledTestRoot(t)
			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
				In: strings.NewReader(tc.input), Out: &out, Err: &errOut, TTY: true,
			})
			if code != 0 || errOut.Len() != 0 {
				t.Fatalf("navigation rc=%d stderr=%q", code, errOut.String())
			}
			normalized := menuComparableText(out.String())
			if !strings.Contains(normalized, menuComparableText(tc.want)) {
				t.Fatalf("navigation did not render %q: %q", tc.want, out.String())
			}
			if !tc.allowLadder {
				for _, forbidden := range []string{
					i18n.T("en", "menu.migrate.step.prepare"),
					i18n.T("en", "menu.migrate.step.activate"),
				} {
					if strings.Contains(out.String(), forbidden) {
						t.Fatalf("read-only navigation entered migration/write flow via %q", forbidden)
					}
				}
			}
			for _, forbidden := range []string{"bridge prepare", "bridge activate", "bridge validate"} {
				if strings.Contains(out.String(), forbidden) {
					t.Fatalf("navigation dispatched migration write command %q", forbidden)
				}
			}
		})
	}
}

func TestMenuBridgeAuditMainRouteIsStructured(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n4\n3\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("bridge audit route rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if strings.Contains(out.String(), "verdict:") || strings.Contains(out.String(), "finding[") {
		t.Fatalf("6/4/3 still prints raw audit: %q", out.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.bridge.title")) {
		t.Fatalf("6/4/3 did not open structured audit: %q", out.String())
	}
}
