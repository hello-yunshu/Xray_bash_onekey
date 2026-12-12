package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/ops"
)

var menuOpsDispatch = menuDispatchJSONErr

func menuOpsTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	cfg = menuSessionConfig(cfg)
	code, raw, errRaw := menuOpsDispatch(ctx, opts, cfg, "ops", []string{"summary", "--json"})
	if ctx.Err() != nil {
		return
	}
	pages := menuOpsPages(cfg.lang, code, raw, errRaw)
	language := cfg.lang
	index := 0
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		if cfg.lang != language {
			pages = menuOpsPages(cfg.lang, code, raw, errRaw)
			language = cfg.lang
		}
		if index >= len(pages) {
			index = len(pages) - 1
		}
		if index < 0 {
			index = 0
		}
		page := pages[index]
		page.Title = i18n.T(cfg.lang, "menu.action.ops")
		page.Breadcrumb = i18n.T(cfg.lang, "menu.ia.diagnostics")
		page.Footer = menuShortcutRows(cfg.lang, caps, "0", "menu.back")
		page.OverflowNotice = i18n.T(cfg.lang, "menu.overflow")
		renderTerminalMenuPage(opts.Out, caps, page)
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		choice := strings.TrimSpace(line)
		switch {
		case choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "b") || strings.EqualFold(choice, "back"):
			return
		case strings.EqualFold(choice, "n") && index+1 < len(pages):
			index++
		case strings.EqualFold(choice, "p") && index > 0:
			index--
		default:
			if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, choice, nil); handled {
				cfg = next
				continue
			}
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
}

func menuOpsPages(lang string, code int, raw, errRaw []byte) []menuPage {
	if code != 0 {
		rows := []menuRow{{Text: i18n.T(lang, "menu.ops.unavailable"), Tone: menuToneError, Wrap: true, Card: true}}
		if detail := menuFirstLine(host.RedactDiagnostic(string(errRaw))); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		return []menuPage{{Summary: rows}}
	}
	var report ops.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		return []menuPage{{Summary: []menuRow{{Text: i18n.T(lang, "menu.ops.invalidReport"), Tone: menuToneError, Wrap: true, Card: true}}}}
	}
	summary := menuOpsSummaryRows(lang, report)
	warnings := menuOpsWarningRows(lang, report)
	ports := menuOpsPortRows(lang, report)
	changes := menuOpsChangeRows(lang, report)
	pages := []menuPage{{Summary: summary}}
	if len(warnings) > 0 {
		pages = append(pages, menuPage{Summary: []menuRow{{Text: i18n.T(lang, "menu.ops.warningsTitle"), Tone: menuToneTitle, Card: true}}, Sections: []menuSection{{Rows: warnings}}})
	}
	if len(ports) > 0 {
		pages = append(pages, menuPage{Summary: []menuRow{{Text: i18n.T(lang, "menu.ops.portsTitle"), Tone: menuToneTitle, Card: true}}, Sections: []menuSection{{Rows: ports}}})
	}
	if len(changes) > 0 {
		pages = append(pages, menuPage{Summary: []menuRow{{Text: i18n.T(lang, "menu.ops.changesTitle"), Tone: menuToneTitle, Card: true}}, Sections: []menuSection{{Rows: changes}}})
	}
	for i := range pages {
		actions := []menuRow{}
		if i+1 < len(pages) {
			actions = append(actions, menuRow{Text: "N  " + i18n.T(lang, "menu.logs.next"), Tone: menuToneAction})
		}
		if i > 0 {
			actions = append(actions, menuRow{Text: "P  " + i18n.T(lang, "menu.logs.previous"), Tone: menuToneAction})
		}
		if len(actions) > 0 {
			pages[i].Sections = append(pages[i].Sections, menuSection{SeparatorBefore: true, Rows: actions})
		}
	}
	return pages
}

func menuOpsSummaryRows(lang string, report ops.Report) []menuRow {
	status := report.Status
	if !status.Installed {
		return []menuRow{{Text: i18n.T(lang, "menu.ops.notInstalled"), Tone: menuToneWarning, Wrap: true, Card: true}}
	}
	role := sanitizeMenuText(status.Role)
	if role == "" {
		role = i18n.T(lang, "menu.unknown")
	}
	rows := []menuRow{
		{Text: i18n.T(lang, "menu.ops.role", sanitizeMenuText(status.Engine), role, sanitizeMenuText(status.TLS), sanitizeMenuText(status.Transport)), Tone: menuToneTitle, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.ops.services", localizedServiceState(lang, status.Service.Xray), localizedServiceState(lang, status.Service.Nginx), localizedServiceState(lang, status.Service.Enabled)), Tone: menuServiceTone(status.Service.Xray), Wrap: true, Card: true},
	}
	cert := report.Certificate
	if cert.Present {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.certificateDays", cert.DaysLeft), Tone: menuToneNormal, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.certificateMissing"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if report.RestartCount >= 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.restartCount", report.RestartCount), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.counts", len(status.Drift), len(status.Warnings), len(report.Failures), len(status.Alerts)), Tone: menuToneMuted, Wrap: true, Card: true})
	if status.AlertsUnreadable {
		detail := menuFirstLine(host.RedactDiagnostic(status.AlertsError))
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.alertsUnreadable", detail), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	shown := 0
	for _, warning := range status.Warnings {
		if shown >= 2 {
			break
		}
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", menuFirstLine(host.RedactDiagnostic(warning))), Tone: menuToneWarning, Wrap: true, Card: true})
		shown++
	}
	for _, drift := range status.Drift {
		if shown >= 2 {
			break
		}
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.drift", menuFirstLine(host.RedactDiagnostic(drift))), Tone: menuToneWarning, Wrap: true, Card: true})
		shown++
	}
	if len(status.Warnings)+len(status.Drift) > shown {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.moreWarnings", len(status.Warnings)+len(status.Drift)-shown), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return rows
}

func menuOpsWarningRows(lang string, report ops.Report) []menuRow {
	rows := []menuRow{}
	for _, warning := range report.Status.Warnings {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.warningLine", menuFirstLine(host.RedactDiagnostic(warning))), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	for _, drift := range report.Status.Drift {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.drift", menuFirstLine(host.RedactDiagnostic(drift))), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	return rows
}

func menuOpsPortRows(lang string, report ops.Report) []menuRow {
	rows := []menuRow{}
	for _, port := range report.Ports {
		listen := sanitizeMenuText(port.Listen)
		if listen == "" {
			listen = "*"
		}
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.portLine", port.Port, sanitizeMenuText(port.Protocol), listen, sanitizeMenuText(port.Tag)), Wrap: true, Card: true})
	}
	return rows
}

func menuOpsChangeRows(lang string, report ops.Report) []menuRow {
	rows := []menuRow{}
	if report.LastChange != nil {
		entry := report.LastChange
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.lastChange", sanitizeMenuText(entry.Target), sanitizeMenuText(entry.State), sanitizeMenuText(entry.UpdatedAt)), Tone: menuToneNormal, Wrap: true, Card: true})
		if reason := menuFirstLine(host.RedactDiagnostic(entry.Reason)); reason != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", reason), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	for _, entry := range report.Failures {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.failureLine", sanitizeMenuText(entry.Target), sanitizeMenuText(entry.State), sanitizeMenuText(entry.UpdatedAt)), Tone: menuToneWarning, Wrap: true, Card: true})
		if reason := menuFirstLine(host.RedactDiagnostic(entry.Reason)); reason != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", reason), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	return rows
}
