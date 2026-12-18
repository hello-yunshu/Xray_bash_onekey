package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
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
		{Key: "3", LabelKey: "menu.reality.shortIds.remove"},
		{Key: "4", LabelKey: "menu.reality.rotate.entry"},
	}, "menu.cancel")
	switch choice {
	case "1":
		return menuRealityShortIDsList(ctx, scanner, opts, cfg)
	case "2":
		return menuRealityShortIDsAutoAdd(ctx, scanner, opts, cfg)
	case "3":
		return menuRealityShortIDsRemove(ctx, scanner, opts, cfg)
	case "4":
		return menuRealityPrivateKeyRotate(ctx, scanner, opts, cfg)
	default:
		return false
	}
}

var menuRealityDispatch = menuDispatchJSONErr

var menuRealityShareURI = regexp.MustCompile(`(?i)vless://[^\s"']+`)

// menuRealityDetail treats core/client diagnostics as untrusted text: they can
// echo a rejected share URI. The management page never prints full links, so
// remove the whole URI before the common secret-field and control-character
// scrubbing, then keep only the first bounded line.
func menuRealityDetail(raw string) string {
	raw = menuRealityShareURI.ReplaceAllString(raw, "[REDACTED SHARE URI]")
	return menuFirstLine(menuLogDisplayText(host.RedactDiagnostic(raw)))
}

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
		detail := menuRealityDetail(string(errRaw))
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

func menuRealityShortIDsRemove(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) bool {
	listArgs := menuRealityEditArgs(cfg, "--short-id-list", "--dry-run")
	code, raw, errRaw := menuRealityDispatch(ctx, opts, cfg, "xray", listArgs)
	var list menuConfigEditReport
	if code != 0 || json.Unmarshal(raw, &list) != nil {
		menuRealityShortIDsFailure(ctx, scanner, opts, cfg, "menu.reality.shortIds.unavailable", errRaw)
		return true
	}
	ids := menuSanitizeList(list.ShortIDs)
	if len(ids) == 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.shortIds.empty"), Tone: menuToneWarning, Wrap: true, Card: true}}}, nil, "menu.back")
		return true
	}
	rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.shortIds.removeChoose"), Tone: menuToneWarning, Wrap: true, Card: true}}
	for i, id := range ids {
		rows = append(rows, menuRow{Text: fmt.Sprintf("%d  %s", i+1, id), Tone: menuToneAction, Card: true})
	}
	choice, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title: i18n.T(c.lang, "menu.reality.shortIds.remove"), Breadcrumb: i18n.T(c.lang, "menu.action.editConfig"),
			Summary: rows, Prompt: i18n.T(c.lang, "menu.reality.shortIds.removeIndexPrompt"),
			InlineValidation: true, Numeric: true,
			Validate: func(value string) string {
				index, err := strconv.Atoi(value)
				if err != nil || index < 1 || index > len(ids) {
					return i18n.T(c.lang, "menu.reality.shortIds.removeInvalidIndex", len(ids))
				}
				return ""
			},
		}
	})
	if !ok || ctx.Err() != nil {
		return true
	}
	index, err := strconv.Atoi(menuASCIIDecimalDigits(strings.TrimSpace(choice)))
	if err != nil || index < 1 || index > len(ids) {
		return true // The input validator owns retries; keep this final guard fail-closed.
	}
	selected := ids[index-1]
	dryArgs := menuRealityEditArgs(cfg, "--short-id-remove", selected, "--dry-run")
	code, raw, errRaw = menuRealityDispatch(ctx, opts, cfg, "xray", dryArgs)
	var preview menuConfigEditReport
	if code != 0 || json.Unmarshal(raw, &preview) != nil {
		menuRealityShortIDsFailure(ctx, scanner, opts, cfg, "menu.reality.shortIds.removePreviewFailed", errRaw)
		return true
	}
	if preview.NoChanges || len(preview.Changed) == 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.shortIds.noChange"), Tone: menuToneMuted, Wrap: true, Card: true}}}, nil, "menu.back")
		return true
	}
	summary := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.reality.shortIds.removeTarget", selected), Tone: menuToneTitle, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.reality.shortIds.removeImpact"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.reality.shortIds.removeTypePrompt", selected), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	if len(ids) == 1 {
		summary = append(summary, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.removeLast"), Tone: menuToneError, Wrap: true, Card: true})
	}
	confirmed, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		local := append([]menuRow(nil), summary...)
		return menuInputPage{
			Title: i18n.T(c.lang, "menu.reality.shortIds.remove"), Breadcrumb: i18n.T(c.lang, "menu.action.editConfig"),
			Summary: local, Prompt: i18n.T(c.lang, "menu.reality.shortIds.removeTypeShort"),
			InlineValidation: true, Numeric: false,
			Validate: func(value string) string {
				if value != selected {
					return i18n.T(c.lang, "menu.reality.shortIds.removeMismatch")
				}
				return ""
			},
		}
	})
	if !ok || confirmed != selected || ctx.Err() != nil {
		return false
	}
	applyArgs := menuRealityEditArgs(cfg, "--short-id-remove", selected, "--yes")
	code, raw, errRaw = menuRealityDispatch(ctx, opts, cfg, "xray", applyArgs)
	var report menuConfigEditReport
	if json.Unmarshal(raw, &report) != nil {
		report = menuConfigEditReport{}
	}
	if code != 0 {
		report.failureDetail = menuRealityDetail(string(errRaw))
	}
	resultRows := []menuRow{}
	if code == 0 {
		doneKey := "menu.reality.shortIds.removeDone"
		if strings.HasPrefix(report.RealityProbe, "ok:") {
			doneKey = "menu.reality.shortIds.removeDoneWithProbe"
		}
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, doneKey), Tone: menuToneSuccess, Wrap: true, Card: true})
	} else {
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.removeFailed"), Tone: menuToneError, Wrap: true, Card: true})
	}
	if len(report.ShortIDs) > 0 {
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.currentCount", len(report.ShortIDs)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if report.RealityProbe != "" {
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.probe", menuRealityDetail(report.RealityProbe)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if report.RealityRollbackProbe != "" {
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.rollbackProbe", menuRealityDetail(report.RealityRollbackProbe)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if report.failureDetail != "" {
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", menuRealityDetail(report.failureDetail)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: resultRows}, nil, "menu.back")
	return true
}

func menuRealityPrivateKeyRotate(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) bool {
	dryArgs := menuRealityEditArgs(cfg, "--rotate-reality-private-key", "--dry-run")
	code, raw, errRaw := menuRealityDispatch(ctx, opts, cfg, "xray", dryArgs)
	var preview menuConfigEditReport
	if code != 0 || json.Unmarshal(raw, &preview) != nil {
		menuRealityShortIDsFailure(ctx, scanner, opts, cfg, "menu.reality.rotate.previewFailed", errRaw)
		return true
	}
	if preview.NoChanges || len(preview.Changed) == 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.rotate.title"), Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.reality.rotate.noChange"), Tone: menuToneMuted, Wrap: true, Card: true}}}, nil, "menu.back")
		return true
	}
	summary := []menuRow{
		{Text: i18n.T(cfg.lang, "cli.xray.edit.rotateImpact"), Tone: menuToneError, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.reality.rotate.oldLinkHidden"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.reality.rotate.typePrompt", rotateConfirmPhrase), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	phrase, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title: i18n.T(c.lang, "menu.reality.rotate.title"), Breadcrumb: i18n.T(c.lang, "menu.action.editConfig"),
			Summary: summary, Prompt: i18n.T(c.lang, "menu.reality.rotate.typeShort"), InlineValidation: true, PreserveOuterSpace: true,
			Validate: func(value string) string {
				if value != rotateConfirmPhrase {
					return i18n.T(c.lang, "menu.reality.rotate.mismatch")
				}
				return ""
			},
		}
	})
	if !ok || phrase != rotateConfirmPhrase || ctx.Err() != nil {
		return false
	}
	applyArgs := menuRealityEditArgs(cfg, "--rotate-reality-private-key", "--confirm-reality-rotation", rotateConfirmPhrase, "--yes")
	code, raw, errRaw = menuRealityDispatch(ctx, opts, cfg, "xray", applyArgs)
	var report menuConfigEditReport
	if json.Unmarshal(raw, &report) != nil {
		report = menuConfigEditReport{}
	}
	if code != 0 {
		report.failureDetail = menuRealityDetail(string(errRaw))
	}
	rows := []menuRow{}
	if code == 0 {
		doneKey := "menu.reality.rotate.done"
		if strings.HasPrefix(report.RealityProbe, "ok:") {
			doneKey = "menu.reality.rotate.doneWithProbe"
		}
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, doneKey), Tone: menuToneSuccess, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.rotate.failed"), Tone: menuToneError, Wrap: true, Card: true})
	}
	if report.RealityProbe != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.probe", menuRealityDetail(report.RealityProbe)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if report.RealityRollbackProbe != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.rollbackProbe", menuRealityDetail(report.RealityRollbackProbe)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if report.failureDetail != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", menuRealityDetail(report.failureDetail)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.rotate.title"), Summary: rows}, nil, "menu.back")
	return true
}

func menuRealityShortIDsFailure(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, messageKey string, errRaw []byte) {
	detail := menuRealityDetail(string(errRaw))
	rows := []menuRow{{Text: i18n.T(cfg.lang, messageKey), Tone: menuToneError, Wrap: true, Card: true}}
	if detail != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: rows}, nil, "menu.back")
}

func menuRealityShortIDsAutoAdd(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) bool {
	dryArgs := menuRealityEditArgs(cfg, "--short-id-auto", "--dry-run")
	code, raw, errRaw := menuRealityDispatch(ctx, opts, cfg, "xray", dryArgs)
	var preview menuConfigEditReport
	if code != 0 || json.Unmarshal(raw, &preview) != nil {
		detail := menuRealityDetail(string(errRaw))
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
		report.failureDetail = menuRealityDetail(string(errRaw))
	}
	rows = []menuRow{}
	if code == 0 {
		doneKey := "menu.reality.shortIds.autoDone"
		if strings.HasPrefix(report.RealityProbe, "ok:") {
			doneKey = "menu.reality.shortIds.autoDoneWithProbe"
		}
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, doneKey), Tone: menuToneSuccess, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.autoFailed"), Tone: menuToneError, Wrap: true, Card: true})
	}
	if len(report.ShortIDs) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.currentCount", len(report.ShortIDs)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if report.RealityProbe != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.probe", menuRealityDetail(report.RealityProbe)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if report.RealityRollbackProbe != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.reality.shortIds.rollbackProbe", menuRealityDetail(report.RealityRollbackProbe)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if report.failureDetail != "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", menuRealityDetail(report.failureDetail)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.reality.shortIds.title"), Summary: rows}, nil, "menu.back")
	return true
}
