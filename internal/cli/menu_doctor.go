package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/doctor"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

const menuDoctorMaxIssues = 3

var (
	menuDoctorLoadReport    = menuDoctorReport
	menuDoctorProbeDispatch = menuDispatchJSON
)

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
			{Key: "3", LabelKey: "menu.doctor.runProbe"},
		}
		if menuDoctorNeedsBackup(report) {
			options = append(options, menuResultOption{Key: "B", LabelKey: "menu.doctor.createBackup"})
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuDoctorSummaryPage(cfg, report, caps), options, "menu.back")
		cfg = menuSessionConfig(cfg)
		switch action {
		case "1":
			menuDoctorChecksTask(ctx, scanner, opts, cfg, report)
		case "3":
			if fresh, ran := menuDoctorProbeTask(ctx, scanner, opts, cfg); ran {
				report = fresh
			}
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

// menuDoctorChecksTask is a compact index into every check. A long report no
// longer pushes failures and the title out of the terminal before the operator
// can read them; selecting one check opens its complete bounded detail.
// menuDoctorProbeTask collects only the public HTTP origin and optional body
// marker. The existing doctor command remains the sole owner of the real Xray
// client, SOCKS handshake, relay request and evidence classification.
func menuDoctorProbeTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (doctor.Report, bool) {
	cfg = menuSessionConfig(cfg)
	probeURL, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title:      i18n.T(c.lang, "menu.doctor.probe.title"),
			Breadcrumb: i18n.T(c.lang, "menu.doctor.title"),
			Summary: []menuRow{
				{Text: i18n.T(c.lang, "menu.doctor.probe.urlHelp"), Tone: menuToneMuted, Wrap: true, Card: true},
			},
			Prompt: i18n.T(c.lang, "menu.doctor.probe.urlPrompt"),
			Help: []menuRow{
				{Text: i18n.T(c.lang, "menu.doctor.probe.urlHelp"), Tone: menuToneMuted, Wrap: true, Card: true},
				{Text: i18n.T(c.lang, "menu.doctor.probe.safetyHelp"), Tone: menuToneMuted, Wrap: true, Card: true},
			},
			Validate: func(raw string) string {
				if menuValidProbeOrigin(raw) {
					return ""
				}
				return i18n.T(c.lang, "menu.doctor.probe.invalidURL")
			},
		}
	})
	if !ok {
		return doctor.Report{}, false
	}
	marker, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title:      i18n.T(c.lang, "menu.doctor.probe.title"),
			Breadcrumb: i18n.T(c.lang, "menu.doctor.title"),
			Summary: []menuRow{
				{Text: i18n.T(c.lang, "menu.doctor.probe.markerHelp"), Tone: menuToneMuted, Wrap: true, Card: true},
			},
			Prompt:           i18n.T(c.lang, "menu.doctor.probe.markerPrompt"),
			AllowEmpty:       true,
			AllowLiteralZero: true,
			Help: []menuRow{
				{Text: i18n.T(c.lang, "menu.doctor.probe.markerHelp"), Tone: menuToneMuted, Wrap: true, Card: true},
				menuHelpNote(c.lang, "menu.input.literalZero"),
			},
		}
	})
	if !ok {
		return doctor.Report{}, false
	}
	cfg = menuSessionConfig(cfg)
	args := []string{"--json", "--client-probe", "--probe-url", probeURL}
	if marker = strings.TrimSpace(marker); marker != "" {
		args = append(args, "--probe-expect", marker)
	}
	renderTerminalMenuPage(opts.Out, detectMenuTerminalCaps(opts.In, opts.Out), menuPage{
		Title:      i18n.T(cfg.lang, "menu.doctor.probe.title"),
		Breadcrumb: i18n.T(cfg.lang, "menu.doctor.title"),
		Summary: []menuRow{{
			Text: i18n.T(cfg.lang, "menu.doctor.probe.running"), Tone: menuToneTitle, Wrap: true, Card: true,
		}},
	})
	// doctor returns 1 for a failed check while still emitting a complete typed
	// report. That is a result state, not a menu transport/decode failure.
	_, raw := menuDoctorProbeDispatch(ctx, opts, cfg, "doctor", args)
	var report doctor.Report
	if err := json.Unmarshal(raw, &report); err != nil || len(report.Checks) == 0 {
		page := menuPage{
			Title: i18n.T(cfg.lang, "menu.doctor.probe.title"),
			Summary: []menuRow{{
				Text: i18n.T(cfg.lang, "menu.doctor.probe.reportFailed"),
				Tone: menuToneError, Wrap: true, Card: true,
			}},
		}
		menuShowResult(ctx, scanner, opts, cfg, page, nil, "menu.back")
		return doctor.Report{}, false
	}
	probeCheck := menuDoctorProbeCheck(report)
	probeRows := func(c config) []menuRow {
		rows := []menuRow{}
		if probeCheck.ID == "client-probe" && probeCheck.Status == doctor.StatusUnknown && probeCheck.Message == "" {
			rows = append(rows, menuRow{Text: i18n.T(c.lang, "menu.doctor.probe.missingResult"), Tone: menuToneWarning, Wrap: true, Card: true})
		} else {
			rows = append(rows, menuDoctorCheckRow(c, probeCheck, true))
		}
		if probeCheck.Cause != "" {
			rows = append(rows, menuRow{
				Text: i18n.T(c.lang, "menu.doctor.cause", sanitizeMenuText(localizedDoctorCause(c.lang, probeCheck.Cause))),
				Tone: menuToneWarning, Wrap: true, Card: true,
			})
		}
		if detail := sanitizeMenuText(strings.TrimSpace(probeCheck.Detail)); detail != "" {
			rows = append(rows, menuRow{
				Text: i18n.T(c.lang, "menu.doctor.detail", detail),
				Tone: menuToneMuted, Wrap: true, Card: true,
			})
		}
		return append(rows, menuLocalizedCountRow(c.lang, "menu.doctor.evidence",
			menuDoctorCheckEvidenceLabel(c.lang, probeCheck, report.EvidenceLevel)))
	}
	page := menuPage{
		Title:          i18n.T(cfg.lang, "menu.doctor.probe.resultTitle"),
		Breadcrumb:     i18n.T(cfg.lang, "menu.doctor.title"),
		Summary:        probeRows(cfg),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	options := []menuResultOption{
		{Key: "1", LabelKey: "menu.doctor.allChecks"},
		{Key: "2", LabelKey: "menu.doctor.probe.again"},
	}
	for {
		cfg = menuSessionConfig(cfg)
		page.Title = i18n.T(cfg.lang, "menu.doctor.probe.resultTitle")
		page.Breadcrumb = i18n.T(cfg.lang, "menu.doctor.title")
		page.Summary = probeRows(cfg)
		action := menuShowResult(ctx, scanner, opts, cfg, page, options, "menu.back")
		switch action {
		case "1":
			menuDoctorChecksTask(ctx, scanner, opts, cfg, report)
		case "2":
			fresh, ran := menuDoctorProbeTask(ctx, scanner, opts, cfg)
			if ran {
				return fresh, true
			}
		default:
			return report, true
		}
	}
}

func menuValidProbeOrigin(raw string) bool {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

func menuDoctorProbeCheck(report doctor.Report) doctor.Check {
	for _, id := range []string{"client-probe", "relay-probe"} {
		for _, check := range report.Checks {
			if check.ID == id {
				return check
			}
		}
	}
	return doctor.Check{ID: "client-probe", Status: doctor.StatusUnknown}
}

func menuDoctorChecksTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, report doctor.Report) {
	ordered := menuDoctorOrderedChecks(report)
	pageIndex := 0
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		caps.Rows = max(1, caps.Rows-1)
		perPage := perPageForDoctorCaps(caps)
		page, actions, totalPages := menuDoctorChecksPage(cfg, report, ordered, pageIndex, caps)
		pageIndex = min(pageIndex, totalPages-1)
		action := menuShowResult(ctx, scanner, opts, cfg, page, actions, "menu.back")
		switch {
		case action == "N":
			pageIndex = min(pageIndex+1, totalPages-1)
		case action == "P":
			pageIndex = max(0, pageIndex-1)
		case action == "?":
			menuDoctorLimitationsPage(ctx, scanner, opts, cfg, report)
		case action == "":
			return
		default:
			var offset int
			if _, err := fmt.Sscanf(action, "%d", &offset); err == nil && strconv.Itoa(offset) == action {
				index := pageIndex*perPage + offset - 1
				if index >= 0 && index < len(ordered) {
					check := ordered[index]
					menuReadonlyPage(ctx, scanner, opts, cfg, func(c config) menuPage {
						return menuDoctorCheckDetailPage(c, check, report.EvidenceLevel)
					})
				}
			}
		}
	}
}

func menuDoctorOrderedChecks(report doctor.Report) []doctor.Check {
	rank := func(status doctor.Status) int {
		switch status {
		case doctor.StatusFail:
			return 0
		case doctor.StatusUnknown:
			return 1
		case doctor.StatusWarn:
			return 2
		case doctor.StatusOK:
			return 3
		default:
			return 4
		}
	}
	ordered := append([]doctor.Check(nil), report.Checks...)
	sort.SliceStable(ordered, func(i, j int) bool { return rank(ordered[i].Status) < rank(ordered[j].Status) })
	return ordered
}

func menuDoctorChecksPage(cfg config, report doctor.Report, ordered []doctor.Check, pageIndex int, caps ...menuTerminalCaps) (menuPage, []menuResultOption, int) {
	terminal := menuTerminalCaps{Columns: 80, Rows: 24}
	if len(caps) > 0 {
		terminal = caps[0]
	}
	perPage := perPageForDoctorCaps(terminal)
	totalPages := max(1, (len(ordered)+perPage-1)/perPage)
	pageIndex = max(0, min(pageIndex, totalPages-1))
	start := pageIndex * perPage
	end := min(len(ordered), start+perPage)
	rows := []menuRow{menuLocalizedCountRow(cfg.lang, "menu.doctor.counts", report.Summary.OK, report.Summary.Warn,
		report.Summary.Fail, report.Summary.Unknown, report.Summary.Skip)}
	if len(ordered) == 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.unavailable"), Tone: menuToneWarning, Card: true})
	}
	actions := make([]menuResultOption, 0, perPage+3)
	for i := start; i < end; i++ {
		// Stable numbering is local to this page. The action carries the
		// absolute ordered index, so pagination cannot open the wrong check.
		key := strconv.Itoa(i - start + 1)
		check := ordered[i]
		statusLabel, tone := menuDoctorStatus(cfg.lang, check.Status)
		area := i18n.T(cfg.lang, "menu.doctor.area."+check.ID)
		if area == "menu.doctor.area."+check.ID {
			area = menuDoctorFallbackArea(check.ID)
		}
		// The index answers "which area needs attention"; the raw dynamic
		// message and command output belong to the single-check detail page.
		rows = append(rows, menuRow{Text: fmt.Sprintf("%s  %s · %s", key, statusLabel, area), Tone: tone, Wrap: true, Card: true})
		actions = append(actions, menuResultOption{Key: key, LabelKey: "menu.doctor.allTitle", Hidden: true})
	}
	if totalPages > 1 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.page", pageIndex+1, totalPages), Tone: menuToneMuted, Card: true})
		if pageIndex+1 < totalPages {
			actions = append(actions, menuResultOption{Key: "N", LabelKey: "menu.maintenance.archive.nextPage"})
		}
		if pageIndex > 0 {
			actions = append(actions, menuResultOption{Key: "P", LabelKey: "menu.maintenance.archive.previousPage"})
		}
	}
	actions = append(actions, menuResultOption{Key: "?", LabelKey: "menu.help"})
	page := menuPage{
		Title:          i18n.T(cfg.lang, "menu.doctor.allTitle"),
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if terminal.Columns > 60 {
		page.Breadcrumb = i18n.T(cfg.lang, "menu.doctor.breadcrumb")
	}
	return page, actions, totalPages
}

func perPageForDoctorCaps(caps menuTerminalCaps) int {
	if caps.Rows <= 28 || caps.Columns <= 60 {
		return 5
	}
	return 8
}

func menuDoctorCheckDetailPage(cfg config, check doctor.Check, evidence string) menuPage {
	rows := []menuRow{menuDoctorCheckRow(cfg, check, true)}
	if check.Cause != "" {
		rows = append(rows, menuRow{
			Text: i18n.T(cfg.lang, "menu.doctor.cause", sanitizeMenuText(localizedDoctorCause(cfg.lang, strings.TrimSpace(check.Cause)))),
			Tone: menuToneWarning, Wrap: true, Card: true,
		})
	}
	if check.Detail != "" {
		// Keep the complete bounded command output. Xray often puts the actual
		// rejection on a later line; first-line-only rendering hid that error.
		detail := strings.TrimSpace(check.Detail)
		if detail == "a restart would take xray down" {
			detail = i18n.T(cfg.lang, "menu.doctor.detail.serviceRestartRisk")
		}
		detail = sanitizeMenuText(detail)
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
	rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.doctor.evidence", menuDoctorCheckEvidenceLabel(cfg.lang, check, evidence)))
	return menuPage{
		Title:          i18n.T(cfg.lang, "menu.doctor.checkTitle"),
		Breadcrumb:     i18n.T(cfg.lang, "menu.doctor.allTitle"),
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
}

func menuDoctorLimitationsPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, report doctor.Report) {
	menuReadonlyPage(ctx, scanner, opts, cfg, func(c config) menuPage {
		rows := make([]menuRow, 0, len(report.Limitations)+1)
		for _, limitation := range report.Limitations {
			rows = append(rows, menuRow{
				Text: i18n.T(c.lang, "menu.doctor.limitation", localizedDoctorLimitation(c.lang, limitation)),
				Tone: menuToneMuted, Wrap: true, Card: true,
			})
		}
		if len(rows) == 0 {
			rows = append(rows, menuRow{Text: i18n.T(c.lang, "menu.doctor.noLimitations"), Tone: menuToneMuted, Card: true})
		}
		rows = append(rows, menuLocalizedCountRow(c.lang, "menu.doctor.evidence", menuDoctorEvidenceLabel(c.lang, report.EvidenceLevel)))
		return menuPage{
			Title:      i18n.T(c.lang, "menu.doctor.limitations"),
			Breadcrumb: i18n.T(c.lang, "menu.doctor.allTitle"),
			Summary:    rows,
		}
	})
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

// A check carrying REAL_CLIENT_PASS means the real-client path was attempted,
// not that it succeeded. The aggregate report level only rises after an OK
// probe, so showing that aggregate on a failed item would contradict the row.
// Keep the JSON evidence enum unchanged and clarify only its menu meaning.
func menuDoctorCheckEvidenceLabel(lang string, check doctor.Check, aggregate string) string {
	switch check.ID {
	case "client-probe", "relay-probe":
		switch {
		case check.Status == doctor.StatusOK:
			return i18n.T(lang, "menu.doctor.evidence.probePassed")
		case check.Status == doctor.StatusFail && check.Evidence == doctor.EvidenceRealClient:
			return i18n.T(lang, "menu.doctor.evidence.probeAttemptedFailed")
		case check.Evidence == doctor.EvidenceNotRun || check.Status == doctor.StatusSkip:
			return i18n.T(lang, "menu.doctor.evidence.probeNotRun")
		}
	}
	return menuDoctorEvidenceLabel(lang, aggregate)
}

// Unknown future check IDs remain readable instead of displaying a raw i18n
// key. The stable ID is a diagnostic identifier, not a prompt for a path.
func menuDoctorFallbackArea(id string) string {
	if id == "" {
		return "check"
	}
	return id
}
