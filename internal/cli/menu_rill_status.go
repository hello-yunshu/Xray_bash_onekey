package cli

import (
	"bufio"
	"context"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
)

var menuRillStatus = legacybridge.RillStatus

func runMenuRillStatusTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) bool {
	if selected.mode != "rill-status" || selected.cmd != "rill status" {
		return false
	}
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		info := menuRillStatus(cfg.root)
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, selected.key),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.diagnostics"),
			Summary:    menuRillStatusRows(cfg.lang, info),
		}, []menuResultOption{
			{Key: "R", LabelKey: "menu.doctor.recheck"},
			{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		}, "menu.back")
		switch action {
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

func menuRillStatusRows(lang string, info legacybridge.RillInfo) []menuRow {
	state := menuRillState(lang, info.Status, info.Installed)
	tone := menuToneNormal
	switch info.Status {
	case "active":
		tone = menuToneSuccess
	case "stale", "installed-unobserved":
		tone = menuToneWarning
	}
	rows := []menuRow{
		{Text: state, Tone: tone, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.rill.status.enabled", menuRillEnabled(lang, info)), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	if info.Installed && info.Status != "installed-unobserved" {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.rill.status.observationAge", info.ObservationAgeSeconds), Tone: tone, Wrap: true, Card: true})
	}
	if info.Warning != "" {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.rill.status.warning"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, "menu.rill.status.note"), Tone: menuToneMuted, Wrap: true, Card: true})
	return rows
}

func menuRillEnabled(lang string, info legacybridge.RillInfo) string {
	if !info.Installed {
		return i18n.T(lang, "menu.notApplicable")
	}
	if info.Enabled {
		return i18n.T(lang, "menu.enabled")
	}
	return i18n.T(lang, "menu.disabled")
}

func menuRillState(lang, status string, installed bool) string {
	switch status {
	case "absent":
		return i18n.T(lang, "menu.rill.status.absent")
	case "installed-unobserved":
		return i18n.T(lang, "menu.rill.status.unobserved")
	case "active":
		return i18n.T(lang, "menu.rill.status.active")
	case "stale":
		return i18n.T(lang, "menu.rill.status.stale")
	default:
		if !installed {
			return i18n.T(lang, "menu.rill.status.absent")
		}
		return i18n.T(lang, "menu.rill.status.unknown")
	}
}
