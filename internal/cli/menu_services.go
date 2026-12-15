package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/service"
)

var menuServiceDispatch = menuDispatchJSONErr

func menuServiceTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, mode string) {
	cfg = menuSessionConfig(cfg)
	if mode == "service-status" {
		menuServiceStatusPage(ctx, scanner, opts, cfg)
		return
	}
	if mode == "service-logs" {
		menuServiceLogsTask(ctx, scanner, opts, cfg)
		return
	}
	action := strings.TrimPrefix(mode, "service-")
	if action != "start" && action != "stop" && action != "restart" && action != "reload" {
		return
	}
	titleKey := map[string]string{
		"start":   "menu.action.serviceStart",
		"stop":    "menu.action.serviceStop",
		"restart": "menu.action.serviceRestart",
		"reload":  "menu.action.serviceReload",
	}[action]
	breadcrumb := i18n.T(cfg.lang, "menu.action.services")

	choice := menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, titleKey),
		Breadcrumb: breadcrumb,
		Summary: []menuRow{{
			Text: i18n.T(cfg.lang, "menu.service.chooseUnit"), Tone: menuToneMuted, Wrap: true, Card: true,
		}},
	}, []menuResultOption{
		{Key: "1", LabelKey: "menu.xray"},
		{Key: "2", LabelKey: "menu.nginx"},
	}, "menu.cancel")
	if choice != "1" && choice != "2" {
		return
	}
	unit := "xray"
	unitKey := "menu.xray"
	if choice == "2" {
		unit, unitKey = "nginx", "menu.nginx"
	}

	confirmed := menuConfirmPage(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, titleKey),
		Breadcrumb: breadcrumb,
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.service.unit", i18n.T(cfg.lang, unitKey)), Tone: menuToneTitle, Card: true},
			{Text: i18n.T(cfg.lang, map[string]string{
				"start": "menu.service.impact.start", "stop": "menu.service.impact.stop", "restart": "menu.service.impact.restart", "reload": "menu.service.impact.reload",
			}[action]), Tone: menuToneWarning, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneMuted, Wrap: true, Card: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	})
	if !confirmed {
		menuRenderTaskCancelled(ctx, scanner, opts, cfg, func(c config) menuPage {
			return menuPage{Title: i18n.T(c.lang, titleKey), Breadcrumb: i18n.T(c.lang, "menu.action.services")}
		}, "menu.back")
		return
	}

	args := []string{action, "--unit", unit, "--json"}
	if host.InContainer() {
		args = append(args, "--container")
	}
	actionCode, _, errRaw := menuServiceDispatch(ctx, opts, cfg, "service", args)
	if ctx.Err() != nil {
		return
	}
	actionFailed := actionCode != 0
	statusCode, statusRaw, statusErr := menuServiceDispatch(ctx, opts, cfg, "service", []string{"status", "--json"})
	var status service.StatusReport
	statusOK := statusCode == 0 && json.Unmarshal(statusRaw, &status) == nil
	unitState, found := menuServiceUnit(status, unit)

	rows := menuServiceOutcomeRows(cfg.lang, action, unitKey, actionFailed, errRaw, statusOK, unitState, found, statusErr)
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:          i18n.T(cfg.lang, titleKey),
		Breadcrumb:     breadcrumb,
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}, nil, "menu.back")
}

func menuServiceLogsTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	choice := menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, "menu.action.serviceLogs"),
		Breadcrumb: i18n.T(cfg.lang, "menu.action.services"),
		Summary:    []menuRow{{Text: i18n.T(cfg.lang, "menu.service.logs.choose"), Tone: menuToneMuted, Wrap: true, Card: true}},
	}, []menuResultOption{{Key: "1", LabelKey: "menu.xray"}, {Key: "2", LabelKey: "menu.nginx"}}, "menu.cancel")
	if choice != "1" && choice != "2" {
		return
	}
	unit, unitKey := "xray", "menu.xray"
	if choice == "2" {
		unit, unitKey = "nginx", "menu.nginx"
	}
	code, raw, errRaw := menuServiceDispatch(ctx, opts, cfg, "service", []string{"logs", "--unit", unit, "--lines", "100", "--json"})
	var report service.LogsReport
	if code != 0 || json.Unmarshal(raw, &report) != nil {
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.service.logs.unavailable"), Tone: menuToneWarning, Wrap: true, Card: true}}
		if detail := menuFirstLine(menuLogDisplayText(string(errRaw))); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.serviceLogs"), Summary: rows}, nil, "menu.back")
		return
	}
	rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.service.logs.scope", i18n.T(cfg.lang, unitKey), report.Lines), Tone: menuToneMuted, Wrap: true, Card: true}}
	output := strings.ReplaceAll(report.Output, "\r", "")
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = menuServiceLogLine(line)
		if line == "" {
			continue
		}
		rows = append(rows, menuRow{Text: line, Tone: menuToneMuted, Wrap: false})
	}
	if len(rows) == 1 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.service.logs.empty"), Tone: menuToneMuted, Card: true})
	}
	menuReadonlyPaginatedResultLoop(ctx, scanner, opts, cfg, func(c config) menuPage {
		return menuPage{Title: i18n.T(c.lang, "menu.action.serviceLogs"), Breadcrumb: i18n.T(c.lang, "menu.action.services"), Summary: rows, OverflowNotice: i18n.T(c.lang, "menu.overflow")}
	}, nil, "menu.back")
}

func menuServiceLogLine(value string) string {
	value = menuFirstLine(menuLogDisplayText(value))
	if len(value) <= 500 {
		return value
	}
	end := 500
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end] + "…"
}

func menuServiceStatusPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	code, raw, errRaw := menuServiceDispatch(ctx, opts, cfg, "service", []string{"status", "--json"})
	rows := []menuRow{}
	var report service.StatusReport
	if code != 0 || json.Unmarshal(raw, &report) != nil {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.service.statusUnavailable"), Tone: menuToneError, Wrap: true, Card: true})
		if detail := sanitizeMenuText(strings.TrimSpace(string(errRaw))); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	} else {
		for _, unit := range report.Units {
			label := menuServiceUnitLabel(cfg.lang, unit.Name)
			rows = append(rows, menuRow{
				Text: i18n.T(cfg.lang, "menu.service.statusLine", label,
					localizedServiceState(cfg.lang, unit.Active), localizedServiceState(cfg.lang, unit.Enabled)),
				Tone: menuServiceTone(unit.Active), Wrap: true, Card: true,
			})
		}
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:          i18n.T(cfg.lang, "menu.action.services"),
		Breadcrumb:     i18n.T(cfg.lang, "menu.category.5"),
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}, nil, "menu.back")
}

func menuServiceOutcomeRows(lang, action, unitKey string, actionFailed bool, errRaw []byte, statusOK bool, unitState service.UnitState, found bool, statusErr []byte) []menuRow {
	unit := i18n.T(lang, unitKey)
	rows := []menuRow{}
	if actionFailed {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.service.actionFailed", unit), Tone: menuToneError, Wrap: true, Card: true})
	} else if statusOK && found && menuServiceExpected(action, unitState.Active) {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.service.actionPassed", unit), Tone: menuToneHealthy, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.service.actionUnverified", unit), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if statusOK && found {
		rows = append(rows, menuRow{
			Text: i18n.T(lang, "menu.service.statusLine", unit,
				localizedServiceState(lang, unitState.Active), localizedServiceState(lang, unitState.Enabled)),
			Tone: menuServiceTone(unitState.Active), Wrap: true, Card: true,
		})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.service.statusUnavailable"), Tone: menuToneWarning, Wrap: true, Card: true})
		if detail := sanitizeMenuText(strings.TrimSpace(string(statusErr))); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	if detail := sanitizeMenuText(strings.TrimSpace(string(errRaw))); detail != "" {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return rows
}

func menuServiceExpected(action, active string) bool {
	if action == "stop" {
		return strings.EqualFold(active, "inactive")
	}
	return strings.EqualFold(active, "active") || strings.EqualFold(active, "running")
}

func menuServiceUnit(report service.StatusReport, bare string) (service.UnitState, bool) {
	for _, unit := range report.Units {
		if unit.Name == bare || unit.Unit == bare || unit.Unit == bare+".service" {
			return unit, true
		}
	}
	return service.UnitState{}, false
}

func menuServiceUnitLabel(lang, name string) string {
	switch name {
	case "xray":
		return i18n.T(lang, "menu.xray")
	case "nginx":
		return i18n.T(lang, "menu.nginx")
	case "idleleo-schedule.timer", "idleleo-schedule":
		return i18n.T(lang, "menu.service.scheduleTimer")
	default:
		return sanitizeMenuText(name)
	}
}

func menuServiceTone(active string) menuTone {
	switch strings.ToLower(strings.TrimSpace(active)) {
	case "active", "running":
		return menuToneHealthy
	case "failed", "error":
		return menuToneError
	case "inactive":
		return menuToneMuted
	default:
		return menuToneWarning
	}
}
