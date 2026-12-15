package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func menuRealityShortIDsTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) bool {
	choice := menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, "menu.reality.shortIds.title"),
		Breadcrumb: i18n.T(cfg.lang, "menu.action.editConfig"),
		Summary:    []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.shortIds.choose"), Tone: menuToneMuted, Wrap: true, Card: true}},
	}, []menuResultOption{
		{Key: "1", LabelKey: "menu.reality.shortIds.list"},
		{Key: "2", LabelKey: "menu.reality.shortIds.autoAdd"},
	}, "menu.cancel")
	switch choice {
	case "1":
		return menuRealityShortIDsList(ctx, scanner, opts, cfg)
	case "2":
		return menuRealityShortIDsAutoAdd(ctx, scanner, opts, cfg)
	default:
		return false
	}
}

var menuRealityDispatch = menuDispatchJSONErr

func menuRealityEditArgs(cfg config, extra ...string) []string {
	args := []string{"config", "edit"}
	args = append(args, extra...)
	args = append(args, "--json")
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	return args
}

func menuRealityShortIDsList(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) bool {
	code, raw, errRaw := menuRealityDispatch(ctx, opts, cfg, "xray", menuRealityEditArgs(cfg, "--short-id-list", "--dry-run"))
	var report menuConfigEditReport
	if code != 0 || json.Unmarshal(raw, &report) != nil {
		detail := menuFirstLine(menuLogDisplayText(string(errRaw)))
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.shortIds.unavailable"), Tone: menuToneError, Wrap: true, Card: true}}
		if detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: rows}, nil, "menu.back")
		return true
	}
	ids := menuSanitizeList(report.ShortIDs)
	rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.shortIds.listScope", len(ids)), Tone: menuToneMuted, Wrap: true, Card: true}}
	if len(ids) == 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.empty"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	for _, id := range ids {
		rows = append(rows, menuRow{Text: id, Tone: menuToneTitle, Card: true})
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.linkHidden"), Tone: menuToneMuted, Wrap: true, Card: true})
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: rows}, nil, "menu.back")
	return true
}

func menuRealityShortIDsAutoAdd(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) bool {
	dryArgs := menuRealityEditArgs(cfg, "--short-id-auto", "--dry-run")
	code, raw, errRaw := menuRealityDispatch(ctx, opts, cfg, "xray", dryArgs)
	var preview menuConfigEditReport
	if code != 0 || json.Unmarshal(raw, &preview) != nil {
		detail := menuFirstLine(menuLogDisplayText(string(errRaw)))
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.shortIds.previewFailed"), Tone: menuToneError, Wrap: true, Card: true}}
		if detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: rows}, nil, "menu.back")
		return true
	}
	if preview.NoChanges || len(preview.Changed) == 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.shortIds.noChange"), Tone: menuToneMuted, Wrap: true, Card: true}}}, nil, "menu.back")
		return true
	}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.reality.shortIds.autoImpact"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.edit.changed", strings.Join(menuSanitizeList(preview.Changed), ", ")), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	if preview.Disconnect {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.edit.disconnect"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuPage{
		Title: i18n.T(cfg.lang, "menu.reality.shortIds.autoAdd"), Breadcrumb: i18n.T(cfg.lang, "menu.action.editConfig"), Summary: rows,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
	}) || ctx.Err() != nil {
		menuRenderCancelled(opts, cfg)
		return false
	}
	applyArgs := menuRealityEditArgs(cfg, "--short-id-auto", "--yes")
	code, raw, errRaw = menuRealityDispatch(ctx, opts, cfg, "xray", applyArgs)
	var report menuConfigEditReport
	if json.Unmarshal(raw, &report) != nil {
		report = menuConfigEditReport{}
	}
	if code != 0 {
		report.failureDetail = menuFirstLine(menuLogDisplayText(string(errRaw)))
	}
	rows = []menuRow{}
	if code == 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.autoDone"), Tone: menuToneSuccess, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.autoFailed"), Tone: menuToneError, Wrap: true, Card: true})
	}
	if len(report.ShortIDs) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.currentCount", len(report.ShortIDs)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if report.RealityProbe != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.probe", menuFirstLine(report.RealityProbe)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if report.RealityRollbackProbe != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.rollbackProbe", menuFirstLine(report.RealityRollbackProbe)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if report.failureDetail != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", report.failureDetail), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: rows}, nil, "menu.back")
	return true
}
