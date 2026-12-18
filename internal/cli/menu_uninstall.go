package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

var (
	menuUninstallStatus = func(ctx context.Context, cfg config) (bool, error) {
		paths, err := host.NewPaths(cfg.root)
		if err != nil {
			return false, err
		}
		status, err := (&app.App{Paths: paths, Lang: cfg.lang}).Status(ctx)
		return status.Installed, err
	}
	menuUninstallDispatch    = menuDispatchJSONErr
	menuUninstallInContainer = host.InContainer
)

type menuUninstallReportView struct {
	removed         int
	serviceStopped  bool
	serviceDisabled bool
	configPreserved bool
	warnings        []string
}

func menuUninstallTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	cfg = menuSessionConfig(cfg)
	installed, err := menuUninstallStatus(ctx, cfg)
	if err != nil {
		var stateErr *store.Error
		if errors.As(err, &stateErr) && stateErr.Kind == store.KindNotFound && !installed {
			menuShowUninstallMessage(ctx, scanner, opts, cfg, "menu.uninstall.notInstalled", menuToneWarning)
			return
		}
		if installed {
			menuShowUninstallMessage(ctx, scanner, opts, cfg, "menu.uninstall.impactUnavailable", menuToneWarning)
			return
		}
		menuShowUninstallMessage(ctx, scanner, opts, cfg, "menu.uninstall.statusUnavailable", menuToneError)
		return
	}
	if !installed {
		menuShowUninstallMessage(ctx, scanner, opts, cfg, "menu.uninstall.notInstalled", menuToneWarning)
		return
	}
	impactKey := "menu.uninstall.impactSystem"
	if cfg.root != "/" {
		impactKey = "menu.uninstall.impactSandbox"
	}
	page := menuMaintenanceConfirmPage(cfg, "menu.action.uninstall", []menuRow{
		{Text: i18n.T(cfg.lang, impactKey), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.uninstall"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	})
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) || ctx.Err() != nil {
		if ctx.Err() == nil {
			menuRenderCancelled(opts, cfg)
		}
		return
	}
	args := []string{"xray", "uninstall", "--keep-nginx-conf"}
	if cfg.root != "/" || menuUninstallInContainer() {
		args = append(args, "--container")
	}
	code, raw, _ := menuUninstallDispatch(ctx, opts, cfg, args[0], args[1:])
	if ctx.Err() != nil {
		return
	}
	report := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &report); err != nil {
			report = nil
		}
	}
	if code != 0 || report == nil {
		menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
			return menuPage{Title: i18n.T(c.lang, "menu.action.uninstall"), Breadcrumb: i18n.T(c.lang, "menu.category.6"), Summary: []menuRow{
				{Text: i18n.T(c.lang, "menu.network.result.failed"), Tone: menuToneError, Wrap: true, Card: true},
				{Text: i18n.T(c.lang, "menu.uninstall.failureNext"), Tone: menuToneMuted, Wrap: true, Card: true},
			}}
		}, "menu.back", true)
		return
	}
	view, ok := menuUninstallReport(report)
	if !ok {
		menuShowUninstallMessage(ctx, scanner, opts, cfg, "menu.ops.invalidReport", menuToneError)
		return
	}
	tone := menuToneNormal
	if len(view.warnings) > 0 {
		tone = menuToneWarning
	}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.uninstall.resultSummary", view.removed, view.serviceStopped, view.serviceDisabled, view.configPreserved), Tone: tone, Wrap: true, Card: true},
	}
	if len(view.warnings) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.uninstall.resultWarnings"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if view.configPreserved {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.uninstall.resultConfigNote"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	for _, warning := range view.warnings {
		if text := menuUninstallWarning(cfg.lang, warning); text != "" {
			rows = append(rows, menuRow{Text: text, Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
		return menuPage{Title: i18n.T(c.lang, "menu.action.uninstall"), Breadcrumb: i18n.T(c.lang, "menu.category.6"), Summary: rows}
	}, "menu.back", true)
}

func menuUninstallReport(report map[string]any) (menuUninstallReportView, bool) {
	removed, removedOK := report["removed"].([]any)
	stopped, stoppedOK := report["serviceStopped"].(bool)
	disabled, disabledOK := report["serviceDisabled"].(bool)
	preserved, preservedOK := report["configPreserved"].(bool)
	warnings, warningsOK := report["warnings"].([]any)
	if !removedOK || !stoppedOK || !disabledOK || !preservedOK || !warningsOK {
		return menuUninstallReportView{}, false
	}
	for _, item := range removed {
		if _, ok := item.(string); !ok {
			return menuUninstallReportView{}, false
		}
	}
	view := menuUninstallReportView{removed: len(removed), serviceStopped: stopped, serviceDisabled: disabled, configPreserved: preserved}
	for _, item := range warnings {
		text, ok := item.(string)
		if !ok {
			return menuUninstallReportView{}, false
		}
		view.warnings = append(view.warnings, text)
	}
	return view, true
}

func menuUninstallWarning(lang, warning string) string {
	text := strings.TrimSpace(warning)
	if text == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(text, "xray service stop failed;"):
		return i18n.T(lang, "menu.uninstall.warning.stopFailed")
	case strings.HasPrefix(text, "xray service disable failed;"):
		return i18n.T(lang, "menu.uninstall.warning.disableFailed")
	case strings.HasPrefix(text, "xray unit removal failed;"):
		return i18n.T(lang, "menu.uninstall.warning.unitRemoval")
	case strings.HasPrefix(text, "managed xray component removal was incomplete;"):
		return i18n.T(lang, "menu.uninstall.warning.componentRemoval")
	case strings.HasPrefix(text, "purge removal was incomplete;"):
		return i18n.T(lang, "menu.uninstall.warning.purgeRemoval")
	default:
		return i18n.T(lang, "menu.uninstall.warning.detailHidden")
	}
}

func menuShowUninstallMessage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, key string, tone menuTone) {
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:   i18n.T(cfg.lang, "menu.action.uninstall"),
		Summary: []menuRow{{Text: i18n.T(cfg.lang, key), Tone: tone, Wrap: true, Card: true}},
	}, nil, "menu.back")
}
