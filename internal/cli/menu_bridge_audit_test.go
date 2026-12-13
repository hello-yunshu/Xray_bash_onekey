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
			i18n.T(lang, "menu.bridge.findingCounts", 1, 1, 1),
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
	for _, want := range []string{"legacy-unit-missing", "port-conflict", "custom-dns-present", "block", "fix", "warn"} {
		if !strings.Contains(text, want) {
			t.Errorf("details omitted %q: %q", want, text)
		}
	}
	if strings.Contains(text, "/private/host") || strings.Contains(text, "missing /private") {
		t.Fatalf("details leaked raw finding message/path: %q", text)
	}
}

func TestMenuBridgeAuditCompactLayoutAndManyFindings(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		audit := testMenuBridgeAudit()
		page := menuPage{Title: i18n.T(lang, "menu.bridge.title"), Breadcrumb: i18n.T(lang, "menu.group.migrationRepair"), Summary: menuBridgeAuditSummaryRows(lang, audit)}
		var out bytes.Buffer
		info := renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 23}, page)
		if info.NeedsScroll {
			t.Errorf("%s bridge summary needs scroll at 40x24: %+v", lang, info)
		}
	}
	audit := testMenuBridgeAudit()
	for i := 0; i < 20; i++ {
		audit.Findings = append(audit.Findings, legacybridge.Finding{Code: "stable-test-code", Severity: "warn", Message: "/private/host/raw"})
	}
	page := menuPage{Title: "audit", Summary: menuBridgeAuditDetailRows("en", audit)}
	caps := menuTerminalCaps{Columns: 40, Rows: 23}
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
