package cli

import (
	"bufio"
	"context"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/tcpcfg"
)

const (
	menuTCPCongestionKey = "net.ipv4.tcp_congestion_control"
	menuTCPQDiscKey      = "net.core.default_qdisc"
)

var menuTCPStatus = func(cfg config) (tcpcfg.Status, error) {
	manager, err := tcpcfg.New(cfg.root)
	if err != nil {
		return tcpcfg.Status{}, err
	}
	return manager.Status()
}

func runMenuTCPStatusTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) bool {
	if menuRouteID(selected) != "tcp-status" || selected.cmd != "tcp status" {
		return runMenuTCPActionTask(ctx, scanner, opts, cfg, selected)
	}
	cfg = menuSessionConfig(cfg)
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		report, err := menuTCPStatus(cfg)
		if err != nil {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, "menu.tcp.status.unavailable")
			return true
		}
		options := []menuResultOption{
			{Key: "2", LabelKey: "menu.tcp.status.details"},
			{Key: "P", LabelKey: "menu.action.tcpPlan"},
			{Key: "A", LabelKey: "menu.action.tcpApply"},
			{Key: "U", LabelKey: "menu.action.tcpRollback"},
			{Key: "R", LabelKey: "menu.doctor.recheck"},
			{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, selected.key),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.tcp"),
			Summary:    menuTCPStatusSummaryRows(cfg.lang, report),
		}, options, "menu.back")
		switch action {
		case "2":
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{
					Title:      i18n.T(c.lang, selected.key),
					Breadcrumb: i18n.T(c.lang, "menu.ia.tcp"),
					Summary:    menuTCPStatusDetailRows(c.lang, report),
				}
			}, "menu.back", false)
		case "P", "A", "U":
			routeID := map[string]string{"P": "tcp-plan", "A": "tcp-apply", "U": "tcp-rollback"}[action]
			selected := menuChoice{ID: routeID, key: map[string]string{
				"P": "menu.action.tcpPlan", "A": "menu.action.tcpApply", "U": "menu.action.tcpRollback",
			}[action], cmd: "tcp " + map[string]string{"P": "plan", "A": "apply", "U": "rollback"}[action], mode: "tcp-confirm"}
			runMenuTCPActionTask(ctx, scanner, opts, cfg, selected)
			continue
		case "R":
			continue
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		default:
			return true
		}
	}
	return true
}

func menuTCPStatusSummaryRows(lang string, report tcpcfg.Status) []menuRow {
	if !report.Supported {
		return []menuRow{{Text: i18n.T(lang, "menu.tcp.status.unsupported"), Tone: menuToneWarning, Wrap: true, Card: true}}
	}
	congestion := menuTCPValue(lang, report.Current, menuTCPCongestionKey)
	qdisc := menuTCPValue(lang, report.Current, menuTCPQDiscKey)
	managed := i18n.T(lang, "menu.tcp.status.fileAbsent")
	if report.ManagedFile.Exists {
		if report.ManagedFile.Owned {
			managed = i18n.T(lang, "menu.tcp.status.fileOwned")
		} else {
			managed = i18n.T(lang, "menu.tcp.status.fileForeign")
		}
	}
	transaction := i18n.T(lang, "menu.tcp.status.stateNone")
	tone := menuToneNormal
	if report.State != nil {
		if report.State.Pending {
			transaction = i18n.T(lang, "menu.tcp.status.statePending")
			tone = menuToneWarning
		} else {
			transaction = i18n.T(lang, "menu.tcp.status.stateCompleted")
		}
	}
	if len(report.Conflicts) > 0 || len(report.Warnings) > 0 {
		tone = menuToneWarning
	}
	return []menuRow{
		{Text: i18n.T(lang, "menu.tcp.status.runtime", congestion, qdisc), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: managed, Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: transaction, Tone: tone, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.tcp.status.issues", len(report.Conflicts), len(report.Warnings)), Tone: tone, Wrap: true, Card: true},
	}
}

func menuTCPStatusDetailRows(lang string, report tcpcfg.Status) []menuRow {
	rows := menuTCPStatusSummaryRows(lang, report)
	if !report.Supported {
		return rows
	}
	available := stringsJoinBounded(report.AvailableCongestion, 12)
	if available == "" {
		available = i18n.T(lang, "menu.unknown")
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, "menu.tcp.status.available", available), Tone: menuToneMuted, Wrap: true, Card: true})
	if report.State != nil && report.State.Profile != "" {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.tcp.status.profile", menuTCPValue(lang, map[string]string{"profile": report.State.Profile}, "profile")), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, "menu.tcp.status.advancedNote"), Tone: menuToneMuted, Wrap: true, Card: true})
	return rows
}

func menuTCPValue(lang string, values map[string]string, key string) string {
	value := menuFirstLine(values[key])
	if value == "" {
		return i18n.T(lang, "menu.unknown")
	}
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			continue
		}
		return i18n.T(lang, "menu.unknown")
	}
	if len(value) > 32 {
		return i18n.T(lang, "menu.unknown")
	}
	return value
}

func stringsJoinBounded(values []string, limit int) string {
	out := make([]string, 0, min(len(values), limit))
	for _, value := range values {
		value = menuFirstLine(value)
		if value == "" || len(value) > 32 {
			continue
		}
		safe := true
		for _, r := range value {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				safe = false
				break
			}
		}
		if safe {
			out = append(out, value)
			if len(out) == limit {
				break
			}
		}
	}
	return strings.Join(out, ", ")
}
