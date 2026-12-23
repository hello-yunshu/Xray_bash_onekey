package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

var menuStatusDispatch = menuDispatchJSONErr

// menuStatusTask is the menu presentation for the same read-only App.Status
// report used by `status --json`. It deliberately does not reuse the richer
// ops summary's certificate/change sections: status must not imply that a
// Reality node has an X.509 certificate or that no recent change failure exists
// merely because those fields are outside this report.
func menuStatusTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	cfg = menuSessionConfig(cfg)
	_, raw, errRaw := menuStatusDispatch(ctx, opts, cfg, "status", []string{"--json"})
	if ctx.Err() != nil {
		return
	}
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		var report app.StatusReport
		// status can return 1 for unreadable alerts while emitting a valid report.
		if err := json.Unmarshal(raw, &report); err != nil || report.SchemaVersion != 1 {
			rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.ops.invalidReport"), Tone: menuToneError, Wrap: true, Card: true}}
			if detail := menuFirstLine(host.RedactDiagnostic(string(errRaw))); detail != "" {
				rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
			}
			menuShowResult(ctx, scanner, opts, cfg, menuPage{
				Title: i18n.T(cfg.lang, "menu.action.status"), Breadcrumb: i18n.T(cfg.lang, "menu.ia.diagnostics"), Summary: rows,
			}, nil, "menu.back")
			return
		}

		detailRows := menuStatusDetailRows(cfg.lang, report, errRaw)
		options := []menuResultOption{
			{Key: "R", LabelKey: "menu.doctor.recheck"},
			{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		}
		if len(detailRows) > 0 {
			options = append(options, menuResultOption{Key: "2", LabelKey: "menu.status.details"})
		}
		var action string
		cfg, action = menuReadonlyPaginatedResultLoop(ctx, scanner, opts, cfg, func(c config) menuPage {
			return menuPage{
				Title:          i18n.T(c.lang, "menu.action.status"),
				Breadcrumb:     i18n.T(c.lang, "menu.ia.diagnostics"),
				Summary:        menuStatusSummaryRows(c.lang, report),
				OverflowNotice: i18n.T(c.lang, "menu.overflow"),
			}
		}, options, "menu.result.return.diagnostics")
		switch action {
		case "R":
			_, raw, errRaw = menuStatusDispatch(ctx, opts, cfg, "status", []string{"--json"})
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		case "2":
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{
					Title:      i18n.T(c.lang, "menu.action.status"),
					Breadcrumb: i18n.T(c.lang, "menu.ops.warningsTitle"),
					Summary:    menuStatusDetailRows(c.lang, report, errRaw),
				}
			}, "menu.back", true)
		default:
			return
		}
	}
}

func menuStatusSummaryRows(lang string, report app.StatusReport) []menuRow {
	if report.MetadataUnreadable {
		msg := sanitizeMenuText(report.MetadataError)
		if msg == "" {
			msg = "manager metadata"
		}
		return []menuRow{{Text: strings.TrimSpace(i18n.T(lang, "permission", msg)), Tone: menuToneError, Wrap: true, Card: true}}
	}
	if !report.Installed {
		return []menuRow{{Text: i18n.T(lang, "menu.ops.notInstalled"), Tone: menuToneWarning, Wrap: true, Card: true}}
	}
	role := sanitizeMenuText(report.Role)
	if role == "" {
		role = i18n.T(lang, "menu.unknown")
	}
	rows := []menuRow{
		{Text: i18n.T(lang, "menu.ops.role", sanitizeMenuText(report.Engine), role, sanitizeMenuText(report.TLS), sanitizeMenuText(report.Transport)), Tone: menuToneTitle, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.ops.services", localizedServiceState(lang, report.Service.Xray), localizedServiceState(lang, report.Service.Nginx), localizedServiceState(lang, report.Service.Enabled)), Tone: menuServiceTone(report.Service.Xray), Wrap: true, Card: true},
	}
	if report.Config.MatchesMetadata {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.status.configMatched"), Tone: menuToneNormal, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.status.configMismatch"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, "menu.status.counts", len(report.Drift), len(report.Warnings), len(report.Alerts)), Tone: menuToneMuted, Wrap: true, Card: true})
	if report.AlertsUnreadable {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.alertsUnreadable", menuFirstLine(host.RedactDiagnostic(report.AlertsError))), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	shown := 0
	for _, warning := range report.Warnings {
		if shown >= 2 {
			break
		}
		rows = append(rows, menuRow{Text: menuStatusWarningText(lang, warning), Tone: menuToneWarning, Wrap: true, Card: true})
		shown++
	}
	for _, drift := range report.Drift {
		if shown >= 2 {
			break
		}
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.drift", menuStatusWarningText(lang, drift)), Tone: menuToneWarning, Wrap: true, Card: true})
		shown++
	}
	if len(report.Warnings)+len(report.Drift) > shown {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.moreWarnings", len(report.Warnings)+len(report.Drift)-shown), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return rows
}

func menuStatusDetailRows(lang string, report app.StatusReport, errRaw []byte) []menuRow {
	rows := []menuRow{}
	for _, drift := range report.Drift {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.drift", menuStatusWarningText(lang, drift)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	for _, warning := range report.Warnings {
		rows = append(rows, menuRow{Text: menuStatusWarningText(lang, warning), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	for _, alert := range report.Alerts {
		rows = append(rows, menuRow{
			Text: i18n.T(lang, "menu.status.alertLine", sanitizeMenuText(alert.Job), sanitizeMenuText(alert.Result), sanitizeMenuText(alert.At)),
			Tone: menuToneWarning, Wrap: true, Card: true,
		})
		if detail := menuFirstLine(host.RedactDiagnostic(alert.Detail)); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	if report.AlertsUnreadable {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.ops.alertsUnreadable", menuFirstLine(host.RedactDiagnostic(report.AlertsError))), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if detail := menuFirstLine(host.RedactDiagnostic(string(errRaw))); detail != "" {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return rows
}

func menuStatusWarningText(lang, warning string) string {
	clean := menuFirstLine(host.RedactDiagnostic(warning))
	key := ""
	switch strings.TrimSpace(warning) {
	case "custom-dns-present":
		key = "menu.status.warning.customDNS"
	case "custom-routing-present":
		key = "menu.status.warning.customRouting"
	case "runtime-config-sha-mismatch":
		key = "menu.status.configMismatch"
	case "metadata-has-no-runtime-sha":
		key = "menu.status.warning.metadataNoSHA"
	}
	if key != "" {
		return i18n.T(lang, key)
	}
	return clean
}
