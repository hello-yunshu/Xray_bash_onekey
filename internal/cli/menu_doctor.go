package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/doctor"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

const menuDoctorMaxIssues = 3

var menuDoctorLoadReport = menuDoctorReport

// menuDoctorTask presents the same typed doctor report as the CLI while
// keeping the menu's summary/detail/next-step hierarchy. Inspection and report
// navigation are read-only. The optional backup action reuses the existing
// confirmation and transactional backup flow; it never writes directly.
func menuDoctorTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	report, err := menuDoctorLoadReport(ctx, opts, cfg)
	if err != nil {
		page := menuPage{
			Title:   i18n.T(cfg.lang, "menu.doctor.title"),
			Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.doctor.reportFailed"), Tone: menuToneError, Wrap: true, Card: true}},
		}
		menuShowResult(ctx, scanner, opts, cfg, page, nil, "menu.back")
		return
	}
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		options := []menuResultOption{
			{Key: "1", LabelKey: "menu.doctor.allChecks"},
			{Key: "2", LabelKey: "menu.doctor.recheck"},
		}
		if menuDoctorNeedsBackup(report) {
			options = append(options, menuResultOption{Key: "B", LabelKey: "menu.doctor.createBackup"})
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuDoctorSummaryPage(cfg, report, caps), options, "menu.back")
		cfg = menuSessionConfig(cfg)
		switch action {
		case "1":
			menuReadonlyPage(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuDoctorChecksPage(c, report)
			})
		case "2":
			fresh, reportErr := menuDoctorLoadReport(ctx, opts, cfg)
			if reportErr != nil {
				report = doctor.Report{}
				menuShowResult(ctx, scanner, opts, cfg, menuPage{
					Title:   i18n.T(cfg.lang, "menu.doctor.title"),
					Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.doctor.reportFailed"), Tone: menuToneError, Wrap: true, Card: true}},
				}, nil, "menu.back")
				return
			}
			report = fresh
		case "B":
			menuBackupCreate(ctx, scanner, opts, cfg)
		default:
			return
		}
	}
}

func menuDoctorReport(ctx context.Context, opts Options, cfg config) (doctor.Report, error) {
	code, raw := menuDispatchJSON(ctx, opts, cfg, "doctor", nil)
	var report doctor.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		return doctor.Report{}, fmt.Errorf("decode doctor report (code=%d): %w", code, err)
	}
	if len(report.Checks) == 0 {
		return doctor.Report{}, fmt.Errorf("doctor report contains no checks (code=%d)", code)
	}
	// doctor returns 1 when any check failed. A valid report with that code is
	// expected; only malformed/empty output is a presentation failure.
	return report, nil
}

func menuDoctorSummaryPage(cfg config, report doctor.Report, caps ...menuTerminalCaps) menuPage {
	lang := cfg.lang
	terminal := menuTerminalCaps{Columns: 80, Rows: 24}
	if len(caps) > 0 {
		terminal = caps[0]
	}
	compact := terminal.Columns <= 60 || terminal.Rows <= 26
	maxIssues := menuDoctorMaxIssues
	if compact {
		maxIssues = 1
	}
	stateKey, tone := menuDoctorOverall(report)
	rows := []menuRow{
		{Text: i18n.T(lang, stateKey), Tone: tone, Wrap: true, Card: true},
		menuLocalizedCountRow(lang, "menu.doctor.counts", report.Summary.OK, report.Summary.Warn,
			report.Summary.Fail, report.Summary.Unknown, report.Summary.Skip),
	}
	if !compact {
		rows = append(rows, menuLocalizedCountRow(lang, "menu.doctor.evidence", menuDoctorEvidenceLabel(lang, report.EvidenceLevel)))
	}
	issues := menuDoctorIssueChecks(report)
	if len(issues) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.needsAttention"), Tone: menuToneTitle, Card: true})
		for _, check := range issues[:min(len(issues), maxIssues)] {
			rows = append(rows, menuDoctorCheckRow(cfg, check, false))
		}
		if !compact && len(issues) > maxIssues {
			rows = append(rows, menuRow{
				Text: i18n.T(lang, "menu.doctor.moreIssues", len(issues)-maxIssues),
				Tone: menuToneMuted, Wrap: true, Card: true,
			})
		}
	}
	if len(issues) > 0 {
		nextKey := menuDoctorNextStepKey(issues[0])
		next := i18n.T(lang, nextKey)
		if compact {
			next = i18n.T(lang, "menu.doctor.nextStepDetails")
		}
		rows = append(rows, menuRow{
			Text: i18n.T(lang, "menu.doctor.nextStep", next),
			Tone: menuToneWarning, Wrap: true, Card: true,
		})
	}
	if report.Summary.Fail == 0 && report.Summary.Warn == 0 && report.Summary.Unknown == 0 && report.Summary.Skip > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.skippedNote"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	page := menuPage{
		Title:          i18n.T(lang, "menu.doctor.title"),
		Summary:        rows,
		OverflowNotice: i18n.T(lang, "menu.overflow"),
	}
	if !compact {
		page.Breadcrumb = i18n.T(lang, "menu.doctor.breadcrumb")
	}
	return page
}

func menuDoctorChecksPage(cfg config, report doctor.Report) menuPage {
	rows := make([]menuRow, 0, len(report.Checks)*2)
	for _, check := range report.Checks {
		rows = append(rows, menuDoctorCheckRow(cfg, check, true))
		if check.Cause != "" {
			rows = append(rows, menuRow{
				Text: i18n.T(cfg.lang, "menu.doctor.cause", sanitizeMenuText(strings.TrimSpace(check.Cause))),
				Tone: menuToneWarning, Wrap: true, Card: true,
			})
		}
		if check.Detail != "" {
			// Keep the complete bounded command output. Xray often puts the
			// actual rejection on a later line; taking only the first line can
			// hide the actionable error while preserving harmless preamble.
			detail := sanitizeMenuText(strings.TrimSpace(check.Detail))
			if detail != "" {
				rows = append(rows, menuRow{
					Text: i18n.T(cfg.lang, "menu.doctor.detail", detail),
					Tone: menuToneMuted, Wrap: true, Card: true,
				})
			}
		}
		if check.Suggestion != "" {
			rows = append(rows, menuRow{
				Text: i18n.T(cfg.lang, "menu.doctor.suggestion", localizedDoctorSuggestion(cfg.lang, check.Suggestion)),
				Tone: menuToneMuted, Wrap: true, Card: true,
			})
		}
	}
	for _, limitation := range report.Limitations {
		rows = append(rows, menuRow{
			Text: i18n.T(cfg.lang, "menu.doctor.limitation", localizedDoctorLimitation(cfg.lang, limitation)),
			Tone: menuToneMuted, Wrap: true, Card: true,
		})
	}
	rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.doctor.evidence", menuDoctorEvidenceLabel(cfg.lang, report.EvidenceLevel)))
	return menuPage{
		Title:          i18n.T(cfg.lang, "menu.doctor.allTitle"),
		Breadcrumb:     i18n.T(cfg.lang, "menu.doctor.breadcrumb"),
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
}

func menuDoctorCheckRow(cfg config, check doctor.Check, withID bool) menuRow {
	label := i18n.T(cfg.lang, "menu.doctor.area."+check.ID)
	if label == "menu.doctor.area."+check.ID {
		label = menuDoctorFallbackArea(check.ID)
	}
	statusLabel, tone := menuDoctorStatus(cfg.lang, check.Status)
	message := localizedDoctorCheckMessage(cfg.lang, check.ID, check.Message)
	text := fmt.Sprintf("%s · %s · %s", statusLabel, label, message)
	if withID {
		text += "  [" + check.ID + "]"
	}
	return menuRow{Text: text, Tone: tone, Wrap: true, Card: true}
}

func menuDoctorOverall(report doctor.Report) (string, menuTone) {
	if report.Summary.Fail > 0 {
		return "menu.doctor.overallFailed", menuToneError
	}
	if report.Summary.Unknown > 0 {
		return "menu.doctor.overallUnknown", menuToneWarning
	}
	if report.Summary.Warn > 0 {
		return "menu.doctor.overallWarning", menuToneWarning
	}
	if report.Summary.Skip > 0 {
		return "menu.doctor.overallPartial", menuToneWarning
	}
	return "menu.doctor.overallHealthy", menuToneHealthy
}

func menuDoctorStatus(lang string, status doctor.Status) (string, menuTone) {
	switch status {
	case doctor.StatusOK:
		return i18n.T(lang, "menu.doctor.status.ok"), menuToneHealthy
	case doctor.StatusWarn:
		return i18n.T(lang, "menu.doctor.status.warn"), menuToneWarning
	case doctor.StatusFail:
		return i18n.T(lang, "menu.doctor.status.fail"), menuToneError
	case doctor.StatusUnknown:
		return i18n.T(lang, "menu.doctor.status.unknown"), menuToneWarning
	default:
		return i18n.T(lang, "menu.doctor.status.skip"), menuToneMuted
	}
}

func menuDoctorIssueChecks(report doctor.Report) []doctor.Check {
	issues := make([]doctor.Check, 0, len(report.Checks))
	for _, check := range report.Checks {
		switch check.Status {
		case doctor.StatusFail, doctor.StatusWarn, doctor.StatusUnknown:
			issues = append(issues, check)
		}
	}
	return issues
}

func menuDoctorNextStepKey(check doctor.Check) string {
	switch check.ID {
	case "layout", "metadata", "permissions", "lock":
		return "menu.doctor.repairPath"
	case "backup":
		return "menu.doctor.backupPath"
	case "services", "service-access", "connectivity", "client-probe", "relay-probe":
		return "menu.doctor.servicePath"
	default:
		return "menu.doctor.nextStepDetails"
	}
}

func menuDoctorNeedsBackup(report doctor.Report) bool {
	for _, check := range report.Checks {
		if check.ID == "backup" && (check.Status == doctor.StatusWarn || check.Status == doctor.StatusFail) {
			return true
		}
	}
	return false
}

func menuDoctorTopSuggestion(issues []doctor.Check) string {
	for _, check := range issues {
		if check.Suggestion != "" {
			return check.Suggestion
		}
	}
	return ""
}

func menuDoctorEvidenceLabel(lang, level string) string {
	key := "menu.doctor.evidence." + strings.ToLower(level)
	if value := i18n.T(lang, key); value != key {
		return value
	}
	return level
}

// Unknown future check IDs remain readable instead of displaying a raw i18n
// key. The stable ID is a diagnostic identifier, not a prompt for a path.
func menuDoctorFallbackArea(id string) string {
	if id == "" {
		return "check"
	}
	return id
}
