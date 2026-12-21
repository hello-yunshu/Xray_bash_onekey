package cli

import (
	"bufio"
	"context"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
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
		options := []menuResultOption{
			{Key: "R", LabelKey: "menu.doctor.recheck"},
			{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		}
		if info.Installed {
			options = append(options,
				menuResultOption{Key: "M", LabelKey: "menu.rill.action.mode"},
				menuResultOption{Key: "V", LabelKey: "menu.rill.action.verify"},
				menuResultOption{Key: "G", LabelKey: "menu.rill.action.diagnose"},
				menuResultOption{Key: "T", LabelKey: "menu.rill.action.timeline"},
				menuResultOption{Key: "L", LabelKey: "menu.rill.action.rillml"},
				menuResultOption{Key: "U", LabelKey: "menu.rill.action.uninstall"},
			)
		} else {
			options = append(options, menuResultOption{Key: "I", LabelKey: "menu.rill.action.install"})
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, selected.key),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.diagnostics"),
			Summary:    menuRillStatusRows(cfg.lang, info),
		}, options, "menu.back")
		switch action {
		case "R":
			continue
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		case "I":
			menuRillInstall(ctx, scanner, opts, cfg)
		case "U":
			menuRillUninstall(ctx, scanner, opts, cfg)
		case "M":
			menuRillMode(ctx, scanner, opts, cfg)
		case "V", "G", "T":
			verb := map[string]string{"V": "verify", "G": "diagnose", "T": "timeline"}[action]
			menuRillRunJSON(ctx, scanner, opts, cfg, "menu.rill.action."+verb, []string{verb, "--json"})
		case "L":
			menuRillMLTask(ctx, scanner, opts, cfg)
		default:
			return true
		}
	}
	return true
}

func menuRillSandboxArgs(cfg config) []string {
	args := []string{"--sandbox", cfg.root, "--json"}
	if cfg.root != "/" {
		args = append(args, "--service", "/usr/bin/true")
	}
	if host.InContainer() {
		args = append(args, "--container")
	}
	return args
}

func menuRillInstall(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	rows := menuRillConfirmRows(cfg.lang, "menu.rill.confirm.install")
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.action.rill", rows)) {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"install"}
	args = append(args, "--sandbox", cfg.root, "--json")
	if host.InContainer() {
		args = append(args, "--container")
	}
	menuRillRunJSON(ctx, scanner, opts, cfg, "menu.rill.action.install", args)
}

func menuRillUninstall(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	rows := menuRillConfirmRows(cfg.lang, "menu.rill.confirm.uninstall")
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.action.rill", rows)) {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"uninstall", "--yes", "--sandbox", cfg.root, "--json"}
	if host.InContainer() {
		args = append(args, "--container")
	}
	menuRillRunJSON(ctx, scanner, opts, cfg, "menu.rill.action.uninstall", args)
}

func menuRillMode(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	choices := []menuRow{
		{Text: "1  " + i18n.T(cfg.lang, "menu.rill.mode.normal"), Tone: menuToneAction},
		{Text: "2  " + i18n.T(cfg.lang, "menu.rill.mode.observe"), Tone: menuToneAction},
		{Text: "3  " + i18n.T(cfg.lang, "menu.rill.mode.safeDisabled"), Tone: menuToneAction},
		{Text: "0  " + i18n.T(cfg.lang, "menu.back"), Tone: menuToneShortcut},
	}
	page := menuPage{
		Title:   i18n.T(cfg.lang, "menu.rill.action.mode"),
		Summary: choices,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.rill.mode.normal"), Tone: menuToneAction},
			{Text: "2  " + i18n.T(cfg.lang, "menu.rill.mode.observe"), Tone: menuToneAction},
			{Text: "3  " + i18n.T(cfg.lang, "menu.rill.mode.safeDisabled"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.back"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	renderTerminalMenuPage(opts.Out, caps, page)
	writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
	line, ok := menuReadLine(ctx, scanner, opts, caps)
	if !ok {
		return
	}
	mode := map[string]string{"1": "normal", "2": "observe-only", "3": "safe-disabled"}[strings.TrimSpace(line)]
	if mode == "" {
		return
	}
	menuRillRunJSON(ctx, scanner, opts, cfg, "menu.rill.action.mode", []string{"mode", mode, "--sandbox", cfg.root, "--json"})
}

func menuRillMLTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "rill", []string{"rillml", "status", "--sandbox", cfg.root, "--json"})
		if code != 0 {
			raw = errRaw
		}
		rows := []menuRow{}
		if code != 0 {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.rillml.unavailable"), Tone: menuToneWarning, Wrap: true, Card: true})
		} else {
			text := strings.TrimSpace(string(raw))
			if len(text) > 400 {
				text = text[:400]
			}
			rows = append(rows, menuRow{Text: sanitizeMenuText(text), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, "menu.action.rillml"),
			Breadcrumb: i18n.T(cfg.lang, "menu.action.rill"),
			Summary:    rows,
		}, []menuResultOption{
			{Key: "I", LabelKey: "menu.rillml.action.install"},
			{Key: "U", LabelKey: "menu.rillml.action.upgrade"},
			{Key: "R", LabelKey: "menu.rillml.action.reinstall"},
			{Key: "B", LabelKey: "menu.rillml.action.rollback"},
		}, "menu.back")
		switch action {
		case "I", "U", "R", "B":
			verb := map[string]string{"I": "install", "U": "upgrade", "R": "reinstall", "B": "rollback"}[action]
			if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.action.rillml",
				menuRillConfirmRows(cfg.lang, "menu.rillml.confirm."+verb))) {
				menuRenderCancelled(opts, cfg)
				continue
			}
			menuRillRunJSON(ctx, scanner, opts, cfg, "menu.rillml.action."+verb,
				[]string{"rillml", verb, "--sandbox", cfg.root, "--json"})
		default:
			return
		}
	}
}

func menuRillRunJSON(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string, args []string) {
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "rill", args)
	rows := []menuRow{}
	if code != 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.rill.action.failed"), Tone: menuToneError, Wrap: true, Card: true})
		if detail := menuFirstLine(host.RedactDiagnostic(string(errRaw))); detail != "" {
			rows = append(rows, menuRow{Text: detail, Tone: menuToneMuted, Wrap: true, Card: true})
		}
	} else {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.rill.action.done"), Tone: menuToneSuccess, Wrap: true, Card: true})
		if detail := menuFirstLine(sanitizeMenuText(string(raw))); detail != "" {
			rows = append(rows, menuRow{Text: detail, Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, titleKey), Summary: rows}, nil, "menu.back")
}

func menuRillConfirmRows(lang, key string) []menuRow {
	return []menuRow{
		{Text: i18n.T(lang, key), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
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
	if !info.Installed {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.rill.status.installHint"), Tone: menuToneMuted, Wrap: true, Card: true})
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
