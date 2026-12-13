package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

var menuNodeDispatch = menuDispatchJSONErr

type menuNodeReport struct {
	Status      app.StatusReport
	Config      store.ConfigView
	NginxState  menuDataState
	PublicPort  menuDataValue[string]
	UserCount   int
	UserCountOK bool
}

// menuNodeTask presents the existing status and read-only config projections.
// It never reads client credentials itself and deliberately omits paths and
// fingerprints from the operator-facing overview.
func menuNodeTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData, details bool) {
	cfg = menuSessionConfig(cfg)
	report, errRaw, ok := menuNodeLoad(ctx, opts, cfg)
	report.NginxState = data.NginxService.State
	report.PublicPort = data.PublicPort
	report.UserCount, report.UserCountOK = menuKnownUserCount(data)
	if ctx.Err() != nil {
		return
	}
	returnToSummary := false
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		if !ok {
			rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.node.unavailable"), Tone: menuToneError, Wrap: true, Card: true}}
			if detail := menuFirstLine(host.RedactDiagnostic(string(errRaw))); detail != "" {
				rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
			}
			action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
				Title: i18n.T(cfg.lang, "menu.node.title"), Breadcrumb: i18n.T(cfg.lang, "menu.category.1"), Summary: rows,
			}, []menuResultOption{{Key: "R", LabelKey: "menu.doctor.recheck"}}, "menu.back")
			if action != "R" {
				return
			}
			report, errRaw, ok = menuNodeLoad(ctx, opts, cfg)
			continue
		}
		if details {
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{
					Title:      i18n.T(c.lang, "menu.node.title"),
					Breadcrumb: i18n.T(c.lang, "menu.node.details"),
					Summary:    menuNodeDetailRows(c.lang, report),
				}
			}, "menu.back", false)
			if returnToSummary {
				details = false
				returnToSummary = false
				continue
			}
			return
		}
		options := []menuResultOption{{Key: "2", LabelKey: "menu.node.details"}}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, "menu.node.title"),
			Breadcrumb: i18n.T(cfg.lang, "menu.category.1"),
			Summary:    menuNodeSummaryRows(cfg.lang, report),
		}, options, "menu.back")
		if action == "2" {
			details = true
			returnToSummary = true
			continue
		}
		return
	}
}

func menuNodeLoad(ctx context.Context, opts Options, cfg config) (menuNodeReport, []byte, bool) {
	_, statusRaw, statusErr := menuNodeDispatch(ctx, opts, cfg, "status", []string{"--json"})
	if ctx.Err() != nil {
		return menuNodeReport{}, nil, false
	}
	var report menuNodeReport
	if err := json.Unmarshal(statusRaw, &report.Status); err != nil || report.Status.SchemaVersion != 1 || !report.Status.Installed {
		detail := statusErr
		if len(detail) == 0 {
			detail = []byte(i18n.T(cfg.lang, "menu.ops.invalidReport"))
		}
		return menuNodeReport{}, detail, false
	}
	_, configRaw, configErr := menuNodeDispatch(ctx, opts, cfg, "config", []string{"inspect", "--json"})
	if err := json.Unmarshal(configRaw, &report.Config); err != nil {
		if len(configErr) > 0 {
			return menuNodeReport{}, configErr, false
		}
		return menuNodeReport{}, []byte(i18n.T(cfg.lang, "menu.ops.invalidReport")), false
	}
	return report, append(statusErr, configErr...), true
}

func menuNodeSummaryRows(lang string, report menuNodeReport) []menuRow {
	status := report.Status
	role := menuNodeValue(lang, status.Role)
	switch strings.ToLower(strings.TrimSpace(status.Role)) {
	case "node":
		role = i18n.T(lang, "menu.role.node")
	case "relay":
		role = i18n.T(lang, "menu.role.relay")
	}
	engine := menuNodeValue(lang, status.Engine)
	if strings.EqualFold(engine, "xray") {
		engine = "Xray"
	}
	nginx := menuNodeServiceState(lang, status.Service.Nginx)
	if report.NginxState == menuDataNotApplicable {
		nginx = i18n.T(lang, "menu.notApplicable")
	}
	rows := []menuRow{
		{Text: i18n.T(lang, "menu.ops.role", engine, role, menuNodeValue(lang, status.TLS), menuNodeValue(lang, status.Transport)), Tone: menuToneTitle, Wrap: true, Card: true},
		// One merged row contains services with different meanings (Nginx may
		// be intentionally absent on Reality), so do not paint the whole row
		// green merely because Xray is active. The textual state remains intact.
		{Text: i18n.T(lang, "menu.ops.services", menuNodeServiceState(lang, status.Service.Xray), nginx, menuNodeServiceState(lang, status.Service.Enabled)), Tone: menuToneNormal, Wrap: true, Card: true},
	}
	if status.Config.MatchesMetadata {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.status.configMatched"), Tone: menuToneNormal, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.status.configMismatch"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if report.PublicPort.State == menuDataKnown {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.summary.publicPort", sanitizeMenuText(report.PublicPort.Value)), Tone: menuToneNormal, Wrap: true, Card: true})
	}
	if report.UserCountOK {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.summary.users", report.UserCount), Tone: menuToneNormal, Wrap: true, Card: true})
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, "menu.node.inboundCount", len(report.Config.Inbounds)), Tone: menuToneMuted, Wrap: true, Card: true})
	return rows
}

func menuNodeDetailRows(lang string, report menuNodeReport) []menuRow {
	rows := []menuRow{{Text: i18n.T(lang, "menu.node.listeners"), Tone: menuToneTitle, Wrap: true, Card: true}}
	if len(report.Config.Inbounds) == 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.node.noInbounds"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	for _, inbound := range report.Config.Inbounds {
		listen := menuNodeValue(lang, inbound.Listen)
		if strings.TrimSpace(inbound.Listen) == "" {
			listen = "*"
		}
		text := i18n.T(lang, "menu.node.inboundLine", inbound.Index, menuNodeValue(lang, inbound.Protocol), menuNodeValue(lang, inbound.Port), menuNodeValue(lang, inbound.Network), menuNodeValue(lang, inbound.Security), listen)
		rows = append(rows, menuRow{Text: text, Tone: menuToneNormal, Wrap: true, Card: true})
		if tag := strings.TrimSpace(sanitizeMenuText(inbound.Tag)); tag != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.node.inboundTag", tag), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	rows = append(rows,
		menuRow{Text: i18n.T(lang, "menu.node.preservedTitle"), Tone: menuToneTitle, Wrap: true, Card: true},
		menuRow{Text: i18n.T(lang, "menu.node.preservedLine", menuNodeYesNo(lang, report.Config.Custom.DNS), menuNodeYesNo(lang, report.Config.Custom.Routing), menuNodeYesNo(lang, report.Config.Custom.Outbounds)), Tone: menuToneNormal, Wrap: true, Card: true},
	)
	if keys := menuNodeSafeKeys(report.Config.TopLevelKeys); len(keys) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.node.sections", strings.Join(keys, ", ")), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if keys := menuNodeSafeKeys(report.Config.Custom.OtherTopLevelKeys); len(keys) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.node.customSections", strings.Join(keys, ", ")), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	return rows
}

func menuNodeSafeKeys(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if clean := menuFirstLine(key); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func menuNodeValue(lang, value string) string {
	if clean := strings.TrimSpace(sanitizeMenuText(value)); clean != "" {
		return clean
	}
	return i18n.T(lang, "menu.unknown")
}

func menuNodeServiceState(lang, state string) string {
	if strings.TrimSpace(state) == "" {
		return i18n.T(lang, "menu.unknown")
	}
	return localizedServiceState(lang, state)
}

func menuNodeYesNo(lang string, present bool) string {
	if present {
		return i18n.T(lang, "menu.yes")
	}
	return i18n.T(lang, "menu.no")
}
