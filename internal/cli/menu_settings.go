package cli

import (
	"bufio"
	"context"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// menuSettingsTerminal shows the actual terminal capabilities used by the
// renderer. Environment overrides apply at process start; this page deliberately
// does not pretend to persist a display preference that the CLI does not own.
func menuSettingsTerminal(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	boolText := func(value bool) string {
		if value {
			return i18n.T(cfg.lang, "menu.enabled")
		}
		return i18n.T(cfg.lang, "menu.disabled")
	}
	mode := "menu.settings.terminal.plain"
	if caps.TTY {
		mode = "menu.settings.terminal.interactive"
	}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.settings.terminal.intro"), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.settings.terminal.dimensions", caps.Columns, caps.Rows), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.settings.terminal.mode", i18n.T(cfg.lang, mode)), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.settings.terminal.color", boolText(caps.Color)), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.settings.terminal.screenControl", boolText(caps.ScreenControl)), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.settings.terminal.ascii", boolText(caps.ASCII)), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.settings.terminal.envHint"), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title: i18n.T(cfg.lang, "menu.settings.terminal.title"), Breadcrumb: i18n.T(cfg.lang, "menu.category.7"), Summary: rows,
	}, nil, "menu.back")
}

func menuSettingsCLI(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	groups := []string{"xray", "xray cert", "net", "fail2ban", "schedule", "backup", "update", "doctor"}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.settings.cli.intro"), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: "idleleo xray --help\nidleleo xray block --help\nidleleo backup --help", Tone: menuToneAction, Card: true},
		{Text: i18n.T(cfg.lang, "menu.settings.cli.groups", strings.Join(groups, " · ")), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.settings.cli.helpHint"), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title: i18n.T(cfg.lang, "menu.settings.cli.title"), Breadcrumb: i18n.T(cfg.lang, "menu.category.7"), Summary: rows,
	}, nil, "menu.back")
}

func runMenuSettingsTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) bool {
	switch selected.mode {
	case "settings-terminal":
		menuSettingsTerminal(ctx, scanner, opts, cfg)
		return true
	case "settings-cli":
		menuSettingsCLI(ctx, scanner, opts, cfg)
		return true
	default:
		return false
	}
}
