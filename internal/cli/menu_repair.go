package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/repair"
)

var menuMaintenanceRepairDispatch = menuDispatchJSONErr

func menuMaintenanceRepairPreview(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	menuMaintenanceRepairTask(ctx, scanner, opts, cfg, false)
}

func menuMaintenanceRepairTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, apply bool) {
	cfg = menuSessionConfig(cfg)
	args := []string{"--json"}
	if !apply {
		args = append(args, "--dry-run")
	}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	_, raw, _ := menuMaintenanceRepairDispatch(ctx, opts, cfg, "repair", args)
	if ctx.Err() != nil {
		return
	}
	var report repair.Report
	if err := json.Unmarshal(raw, &report); err != nil || report.SchemaVersion != 1 {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.repairPreview", "menu.repair.result.unavailable")
		return
	}
	if apply || len(report.Actions) == 0 {
		menuMaintenanceRepairResult(ctx, scanner, opts, cfg, report)
		return
	}
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, "menu.action.repairPreview"),
			Breadcrumb: i18n.T(cfg.lang, "menu.group.migrationRepair"),
			Summary:    menuRepairSummaryRows(cfg.lang, report),
		}, menuRepairPreviewOptions(report), "menu.back")
		switch action {
		case "L":
			menuMaintenanceFixStaleLock(ctx, scanner, opts, cfg)
			return
		case "1":
			rows := menuRepairSummaryRows(cfg.lang, report)
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.repair.preview.confirm"), Tone: menuToneWarning, Wrap: true, Card: true})
			if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.action.repairPreview", rows)) || ctx.Err() != nil {
				menuMaintenanceCancelled(ctx, scanner, opts, cfg, "menu.action.repairPreview")
				return
			}
			menuMaintenanceRepairTask(ctx, scanner, opts, cfg, true)
			return
		case "2":
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{Title: i18n.T(c.lang, "menu.action.repairPreview"), Breadcrumb: i18n.T(c.lang, "menu.repair.preview.details"), Summary: menuRepairDetailRows(c.lang, report)}
			}, "menu.back", false)
		case "R":
			menuMaintenanceRepairTask(ctx, scanner, opts, cfg, false)
			return
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		default:
			return
		}
	}
}

func menuRepairHasStaleLock(report repair.Report) bool {
	for _, remaining := range report.Remaining {
		if strings.Contains(remaining, "stale update lock") {
			return true
		}
	}
	return false
}

func menuRepairPreviewOptions(report repair.Report) []menuResultOption {
	options := []menuResultOption{
		{Key: "1", LabelKey: "menu.repair.preview.apply"},
		{Key: "2", LabelKey: "menu.repair.preview.details"},
		{Key: "R", LabelKey: "menu.doctor.recheck"},
		{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
	}
	if menuRepairHasStaleLock(report) {
		options = append(options, menuResultOption{Key: "L", LabelKey: "menu.repair.lock.fix"})
	}
	return options
}

func menuMaintenanceFixStaleLock(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.repair.lock.confirmImpact"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.repair.lock.heldSafety"), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.repair.lock.fix", rows)) || ctx.Err() != nil {
		menuMaintenanceCancelled(ctx, scanner, opts, cfg, "menu.repair.lock.fix")
		return
	}
	args := []string{"--json", "--fix-lock"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuMaintenanceRepairDispatch(ctx, opts, cfg, "repair", args)
	var report repair.Report
	if code != 0 || json.Unmarshal(raw, &report) != nil || report.SchemaVersion != 1 {
		detail := menuFirstLine(menuLogDisplayText(string(errRaw)))
		resultRows := []menuRow{{Text: i18n.T(cfg.lang, "menu.repair.lock.failed"), Tone: menuToneError, Wrap: true, Card: true}}
		if detail != "" {
			resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.repair.lock.fix"), Summary: resultRows}, nil, "menu.back")
		return
	}
	menuMaintenanceRepairResult(ctx, scanner, opts, cfg, report)
}

func menuMaintenanceRepairResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, report repair.Report) {
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		rows := menuRepairResultRows(cfg.lang, report)
		if len(report.Actions) > 0 {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.repair.result.actions", len(report.Actions)), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		if len(report.Remaining) > 0 {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.repair.result.remaining", len(report.Remaining)), Tone: menuToneWarning, Wrap: true, Card: true})
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.repairPreview"), Summary: rows}, []menuResultOption{{Key: "D", LabelKey: "menu.port.result.runDiagnostics"}}, "menu.back")
		if action != "D" {
			return
		}
		menuDoctorTask(ctx, scanner, opts, cfg)
	}
}

func menuRepairSummaryRows(lang string, report repair.Report) []menuRow {
	state := i18n.T(lang, "menu.repair.preview.clean")
	tone := menuToneSuccess
	if len(report.Actions) > 0 {
		state = i18n.T(lang, "menu.repair.preview.changes", len(report.Actions))
		tone = menuToneWarning
	}
	rows := []menuRow{{Text: state, Tone: tone, Wrap: true, Card: true}}
	if len(report.Actions) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.repair.preview.scope"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if len(report.Remaining) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.repair.preview.remaining", len(report.Remaining)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	return rows
}

func menuRepairDetailRows(lang string, report repair.Report) []menuRow {
	rows := menuRepairSummaryRows(lang, report)
	counts := menuRepairActionCounts(report.Actions)
	for _, item := range []struct {
		kind string
		key  string
	}{
		{"directories", "menu.repair.action.directories"},
		{"permissions", "menu.repair.action.permissions"},
		{"group", "menu.repair.action.group"},
		{"locks", "menu.repair.action.locks"},
		{"other", "menu.repair.action.other"},
	} {
		if counts[item.kind] > 0 {
			rows = append(rows, menuRow{Text: i18n.T(lang, item.key, counts[item.kind]), Tone: menuToneNormal, Wrap: true, Card: true})
		}
	}
	return rows
}

func menuRepairActionCounts(actions []string) map[string]int {
	counts := map[string]int{}
	for _, action := range actions {
		label := strings.TrimPrefix(strings.TrimSpace(action), "would ")
		kind := "other"
		switch {
		case strings.HasPrefix(label, "create "):
			kind = "directories"
		case strings.HasPrefix(label, "set mode of "):
			kind = "permissions"
		case strings.HasPrefix(label, "set group of "):
			kind = "group"
		case strings.HasPrefix(label, "remove stale update lock"), strings.HasPrefix(label, "remove abandoned staging directory"):
			kind = "locks"
		}
		counts[kind]++
	}
	return counts
}

func menuRepairResultRows(lang string, report repair.Report) []menuRow {
	switch {
	case report.DryRun && report.Healthy:
		return []menuRow{{Text: i18n.T(lang, "menu.repair.preview.clean"), Tone: menuToneSuccess, Wrap: true, Card: true}}
	case report.Healthy:
		return []menuRow{{Text: i18n.T(lang, "menu.repair.result.healthy"), Tone: menuToneSuccess, Wrap: true, Card: true}}
	default:
		return []menuRow{{Text: i18n.T(lang, "menu.repair.result.unresolved"), Tone: menuToneWarning, Wrap: true, Card: true}}
	}
}
