package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

var menuCertCleanupDispatch = menuDispatchJSONErr

// menuCertCleanupKeepGroup classifies the core's stable reason strings for a
// localized summary. It never decides whether a file may be removed; that
// remains exclusively in deploy.ClearCertificates.
func menuCertCleanupKeepGroup(entry deploy.CertPlanEntry) string {
	reason := strings.ToLower(strings.TrimSpace(entry.Reason))
	switch {
	case entry.InUse || strings.Contains(reason, "referenced by an effective configuration"):
		return "inUse"
	case strings.Contains(reason, "user-managed marker"):
		return "userManaged"
	case strings.Contains(reason, "acme.sh"):
		return "acme"
	case strings.Contains(reason, "could not be fully scanned") ||
		strings.Contains(reason, "cannot read ") ||
		strings.Contains(reason, "deeper than the supported limit"):
		return "scanIncomplete"
	case entry.Kind == "symlink" || entry.Kind == "special" ||
		strings.Contains(reason, "symlink") || strings.Contains(reason, "special file") ||
		strings.Contains(reason, "empty directory"):
		return "special"
	case strings.Contains(reason, "ownership"):
		return "ownership"
	default:
		return "other"
	}
}

func menuCertCleanupKeepCounts(entries []deploy.CertPlanEntry) map[string]int {
	counts := make(map[string]int)
	for _, entry := range entries {
		if entry.Action != "keep" {
			continue
		}
		counts[menuCertCleanupKeepGroup(entry)]++
	}
	return counts
}

var menuCertCleanupKeepOrder = []string{"inUse", "userManaged", "ownership", "scanIncomplete", "special", "acme", "other"}

func menuCertCleanupKeepKey(group string) string {
	switch group {
	case "inUse":
		return "menu.certCleanup.keep.inUse"
	case "userManaged":
		return "menu.certCleanup.keep.userManaged"
	case "ownership":
		return "menu.certCleanup.keep.ownership"
	case "scanIncomplete":
		return "menu.certCleanup.keep.scanIncomplete"
	case "special":
		return "menu.certCleanup.keep.special"
	case "acme":
		return "menu.certCleanup.keep.acme"
	default:
		return "menu.certCleanup.keep.other"
	}
}

func menuCertCleanupKeepRows(lang string, entries []deploy.CertPlanEntry) []menuRow {
	counts := menuCertCleanupKeepCounts(entries)
	rows := make([]menuRow, 0, len(counts))
	for _, group := range menuCertCleanupKeepOrder {
		if counts[group] == 0 {
			continue
		}
		rows = append(rows, menuRow{
			Text: i18n.T(lang, menuCertCleanupKeepKey(group), counts[group]),
			Tone: menuToneMuted, Wrap: true, Card: true,
		})
	}
	return rows
}

func menuCertCleanupDisplayPath(root, value string) string {
	value = menuFirstLine(host.RedactDiagnostic(value))
	if root == "" || root == "/" {
		return value
	}
	if rel, err := filepath.Rel(root, value); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(rel)
	}
	return value
}

func menuCertCleanupPreviewRows(lang, root string, report deploy.ClearCertsReport) []menuRow {
	remove, keep := 0, 0
	for _, entry := range report.Planned {
		switch entry.Action {
		case "delete":
			remove++
		case "keep":
			keep++
		}
	}
	rows := []menuRow{
		{Text: i18n.T(lang, "menu.certCleanup.impact"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.certCleanup.plan", remove, keep), Tone: menuToneTitle, Wrap: true, Card: true},
	}
	for _, entry := range report.Planned {
		if entry.Action == "delete" {
			path := menuCertCleanupDisplayPath(root, entry.Path)
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.certCleanup.removePath", path), Tone: menuToneNormal, Wrap: true, Card: true})
		}
	}
	return append(rows, menuCertCleanupKeepRows(lang, report.Planned)...)
}

func menuCertCleanupTitle(cfg config) string {
	return i18n.T(cfg.lang, "menu.action.certCleanup")
}

func menuCertCleanupPage(cfg config, rows []menuRow) menuPage {
	return menuPage{
		Title:          menuCertCleanupTitle(cfg),
		Breadcrumb:     i18n.T(cfg.lang, "menu.category.4"),
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
}

func menuCertCleanupFailureRows(lang string) []menuRow {
	return []menuRow{{Text: i18n.T(lang, "menu.certCleanup.failed"), Tone: menuToneError, Wrap: true, Card: true}}
}

func menuCertCleanupValidReport(raw []byte, wantPlan string, dryRun bool) (deploy.ClearCertsReport, bool) {
	var report *deploy.ClearCertsReport
	if err := json.Unmarshal(raw, &report); err != nil || report == nil {
		return deploy.ClearCertsReport{}, false
	}
	if report.DryRun != dryRun {
		return *report, false
	}
	if dryRun {
		if report.Missing {
			return *report, true
		}
		if report.PlanSHA256 == "" || len(report.Planned) == 0 {
			return *report, false
		}
	} else if wantPlan == "" || report.PlanSHA256 != wantPlan {
		return *report, false
	}
	deletePlanned, keptPlanned := 0, 0
	for _, entry := range report.Planned {
		switch entry.Action {
		case "delete":
			deletePlanned++
		case "keep":
			keptPlanned++
		default:
			return *report, false
		}
	}
	if !dryRun && (len(report.Removed) != deletePlanned || len(report.Skipped) != keptPlanned) {
		return *report, false
	}
	return *report, true
}

// menuCertCleanupPreviewLoop paginates the complete removal plan. It returns
// true only after the operator explicitly chooses 1; N/P never apply changes.
func menuCertCleanupPreviewLoop(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, report deploy.ClearCertsReport) (bool, bool) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	rows := menuCertCleanupPreviewRows(cfg.lang, cfg.root, report)
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.certCleanup.previewContinue"), Tone: menuToneAction, Wrap: true, Card: true})
	pageIndex := 0
	for ctx.Err() == nil {
		build := func(summary []menuRow, index, count int) menuPage {
			page := menuCertCleanupPage(cfg, menuResultWithPageStatus(cfg.lang, summary, index, count))
			page.Footer = menuResultPagerFooter(cfg.lang, "menu.back", index, count, caps)
			page.Prompt = i18n.T(cfg.lang, "menu.prompt")
			if count > 1 {
				page.OverflowNotice = ""
			}
			return page
		}
		pages := menuPaginateResultRowsWithOptions(rows, caps, build, false)
		pageIndex = min(pageIndex, len(pages)-1)
		renderTerminalMenuPage(opts.Out, caps, build(pages[pageIndex], pageIndex, len(pages)))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return false, false
		}
		choice := strings.TrimSpace(line)
		switch {
		case choice == "1":
			return true, true
		case choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "b") || strings.EqualFold(choice, "back"):
			return false, true
		case strings.EqualFold(choice, "n") || strings.EqualFold(choice, "next"):
			if pageIndex+1 < len(pages) {
				pageIndex++
			}
		case strings.EqualFold(choice, "p") || strings.EqualFold(choice, "prev"):
			if pageIndex > 0 {
				pageIndex--
			}
		default:
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
	return false, false
}

// menuCertCleanup previews through the existing CLI/core, requires default-No
// confirmation, then applies the same plan hash. It does not alter ownership,
// reference scanning or transaction behavior.
func menuCertCleanup(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	cfg = menuSessionConfig(cfg)
	previewArgs := []string{"cert", "clear", "--dry-run", "--json", "--include-plan-sha256"}
	if cfg.root != "/" || host.InContainer() {
		previewArgs = append(previewArgs, "--container")
	}
	code, raw, _ := menuCertCleanupDispatch(ctx, opts, cfg, "xray", previewArgs)
	if ctx.Err() != nil {
		return
	}
	if code != 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, menuCertCleanupFailureRows(cfg.lang)), nil, "menu.back")
		return
	}
	preview, ok := menuCertCleanupValidReport(raw, "", true)
	if !ok {
		menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, menuCertCleanupFailureRows(cfg.lang)), nil, "menu.back")
		return
	}
	if preview.Missing {
		menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, []menuRow{{Text: i18n.T(cfg.lang, "menu.certCleanup.none"), Tone: menuToneMuted, Wrap: true, Card: true}}), nil, "menu.back")
		return
	}
	remove := 0
	for _, entry := range preview.Planned {
		if entry.Action == "delete" {
			remove++
		}
	}
	if remove == 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, menuCertCleanupPreviewRows(cfg.lang, cfg.root, preview)), nil, "menu.back")
		return
	}
	proceed, completed := menuCertCleanupPreviewLoop(ctx, scanner, opts, cfg, preview)
	if !proceed {
		if completed && ctx.Err() == nil {
			menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, []menuRow{{Text: i18n.T(cfg.lang, "menu.cancelled"), Tone: menuToneMuted, Wrap: true, Card: true}}), nil, "menu.back")
		}
		return
	}
	confirmRows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.certCleanup.plan", remove, len(preview.Planned)-remove), Tone: menuToneTitle, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.certCleanup"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	page := menuCertCleanupPage(cfg, confirmRows)
	page.Sections = []menuSection{{SeparatorBefore: true, Rows: []menuRow{
		{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
		{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
	}}}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		if ctx.Err() == nil {
			menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, []menuRow{{Text: i18n.T(cfg.lang, "menu.cancelled"), Tone: menuToneMuted, Wrap: true, Card: true}}), nil, "menu.back")
		}
		return
	}
	if ctx.Err() != nil {
		return
	}
	applyArgs := []string{"cert", "clear", "--yes", "--json", "--expected-plan-sha256", preview.PlanSHA256}
	if cfg.root != "/" || host.InContainer() {
		applyArgs = append(applyArgs, "--container")
	}
	code, raw, _ = menuCertCleanupDispatch(ctx, opts, cfg, "xray", applyArgs)
	if ctx.Err() != nil {
		return
	}
	if code != 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, menuCertCleanupFailureRows(cfg.lang)), nil, "menu.back")
		return
	}
	result, ok := menuCertCleanupValidReport(raw, preview.PlanSHA256, false)
	if !ok {
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.certCleanup.resultUnconfirmed"), Tone: menuToneError, Wrap: true, Card: true}}
		menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, rows), nil, "menu.back")
		return
	}
	rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.certCleanup.done", len(result.Removed), len(result.Skipped)), Tone: menuToneTitle, Wrap: true, Card: true}}
	rows = append(rows, menuCertCleanupKeepRows(cfg.lang, result.Planned)...)
	// Core warnings include paths and detailed ownership diagnostics. The
	// grouped summary above is the public menu representation; raw warnings
	// remain available through the CLI JSON contract.
	menuShowResult(ctx, scanner, opts, cfg, menuCertCleanupPage(cfg, rows), nil, "menu.back")
}
