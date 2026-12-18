package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

type menuBlockObjectKind string

const (
	menuBlockCountries menuBlockObjectKind = "countries"
	menuBlockDomains   menuBlockObjectKind = "domains"
	menuBlockIPs       menuBlockObjectKind = "ips"
)

type menuBlockObjectList struct {
	values  []string
	enabled bool
	custom  bool
}

func menuNetworkBlockObjectList(report map[string]any, kind menuBlockObjectKind) (menuBlockObjectList, bool) {
	switch kind {
	case menuBlockCountries:
		raw, present := report["countries"]
		if !present {
			return menuBlockObjectList{}, false
		}
		if raw == nil {
			return menuBlockObjectList{}, true
		}
		items, ok := raw.([]any)
		if !ok {
			return menuBlockObjectList{}, false
		}
		values := menuNetworkStringSlice(items)
		if len(values) != len(items) {
			return menuBlockObjectList{}, false
		}
		return menuBlockObjectList{values: values}, true
	case menuBlockDomains, menuBlockIPs:
		key := "customDomains"
		if kind == menuBlockIPs {
			key = "customIps"
		}
		item, ok := report[key].(map[string]any)
		if !ok {
			return menuBlockObjectList{}, false
		}
		enabled, ok := item["enabled"].(bool)
		if !ok {
			return menuBlockObjectList{}, false
		}
		rawItems, present := item["items"]
		if !present {
			return menuBlockObjectList{}, false
		}
		if rawItems == nil {
			return menuBlockObjectList{enabled: enabled, custom: true}, true
		}
		items, ok := rawItems.([]any)
		if !ok {
			return menuBlockObjectList{}, false
		}
		values := menuNetworkStringSlice(items)
		if len(values) != len(items) {
			return menuBlockObjectList{}, false
		}
		return menuBlockObjectList{values: values, enabled: enabled, custom: true}, true
	default:
		return menuBlockObjectList{}, false
	}
}

func menuNetworkBlockObjectTitle(lang string, kind menuBlockObjectKind) string {
	switch kind {
	case menuBlockCountries:
		return i18n.T(lang, "menu.network.block.objects.countries")
	case menuBlockDomains:
		return i18n.T(lang, "menu.network.block.objects.domains")
	default:
		return i18n.T(lang, "menu.network.block.objects.ips")
	}
}

// menuNetworkBlockObjects is the object-level entry point for countries and
// custom lists. It edits saved state only; the existing explicit Apply action
// remains the only path that rewrites Xray routing and restarts the service.
func menuNetworkBlockObjects(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, report map[string]any) {
	for {
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.network.block.objects.intro"), Tone: menuToneMuted, Wrap: true, Card: true}}
		for _, kind := range []menuBlockObjectKind{menuBlockCountries, menuBlockDomains, menuBlockIPs} {
			list, ok := menuNetworkBlockObjectList(report, kind)
			if !ok {
				menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.block.objects.title", "menu.network.block.status.unavailable")
				return
			}
			label := menuNetworkBlockObjectTitle(cfg.lang, kind)
			if list.custom {
				state := i18n.T(cfg.lang, "menu.disabled")
				if list.enabled {
					state = i18n.T(cfg.lang, "menu.enabled")
				}
				label = i18n.T(cfg.lang, "menu.network.block.objects.customSummary", label, state, len(list.values))
			} else {
				label = i18n.T(cfg.lang, "menu.network.block.objects.countrySummary", label, len(list.values))
			}
			rows = append(rows, menuRow{Text: label, Tone: menuToneNormal, Wrap: true, Card: true})
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title: i18n.T(cfg.lang, "menu.network.block.objects.title"), Breadcrumb: i18n.T(cfg.lang, "menu.ia.guard"), Summary: rows,
		}, []menuResultOption{
			{Key: "C", LabelKey: "menu.network.block.objects.countries"},
			{Key: "D", LabelKey: "menu.network.block.objects.domains"},
			{Key: "I", LabelKey: "menu.network.block.objects.ips"},
		}, "menu.back")
		switch action {
		case "C":
			menuNetworkBlockObjectCategory(ctx, scanner, opts, cfg, report, menuBlockCountries, &report)
		case "D":
			menuNetworkBlockObjectCategory(ctx, scanner, opts, cfg, report, menuBlockDomains, &report)
		case "I":
			menuNetworkBlockObjectCategory(ctx, scanner, opts, cfg, report, menuBlockIPs, &report)
		default:
			return
		}
	}
}

func menuNetworkBlockObjectCategory(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, report map[string]any, kind menuBlockObjectKind, current *map[string]any) {
	list, ok := menuNetworkBlockObjectList(report, kind)
	if !ok {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.block.objects.title", "menu.network.block.status.unavailable")
		return
	}
	start := 0
	previousStarts := []int{}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	for ctx.Err() == nil {
		if start >= len(list.values) && start > 0 {
			start = 0
			previousStarts = nil
		}
		end := min(start+8, len(list.values))
		pageSize := end - start
		var page menuPage
		for {
			end = start + pageSize
			rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.network.block.objects.categoryHint"), Tone: menuToneMuted, Wrap: true, Card: true}}
			if len(list.values) == 0 {
				rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.network.block.objects.empty"), Tone: menuToneMuted, Wrap: true, Card: true})
			}
			for i := start; i < end; i++ {
				rows = append(rows, menuRow{Text: fmt.Sprintf("%d  %s", i-start+1, list.values[i]), Tone: menuToneAction, Wrap: true, Card: true})
			}
			footer := []menuRow{
				{Text: "A  " + i18n.T(cfg.lang, "menu.network.block.objects.add"), Tone: menuToneAction},
			}
			if list.custom {
				footer = append(footer, menuRow{Text: "E  " + i18n.T(cfg.lang, "menu.network.block.objects.toggle"), Tone: menuToneAction})
			}
			if len(previousStarts) > 0 {
				footer = append(footer, menuRow{Text: "P  " + i18n.T(cfg.lang, "menu.result.previousPage"), Tone: menuToneShortcut})
			}
			if end < len(list.values) {
				footer = append(footer, menuRow{Text: "N  " + i18n.T(cfg.lang, "menu.result.nextPage"), Tone: menuToneShortcut})
			}
			footer = append(footer, menuRow{Text: "0  " + i18n.T(cfg.lang, "menu.back"), Tone: menuToneShortcut})
			page = menuPage{
				Title: menuNetworkBlockObjectTitle(cfg.lang, kind), Breadcrumb: i18n.T(cfg.lang, "menu.network.block.objects.title"),
				Summary: rows, Footer: footer, OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
			}
			if pageSize == 0 || len(pageRowsForCaps(page, caps, false)) <= caps.Rows {
				break
			}
			pageSize--
		}
		if pageSize == 0 && len(list.values) > 0 {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.block.objects.title", "menu.overflow")
			return
		}
		renderTerminalMenuPage(opts.Out, caps, page)
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		action := strings.ToLower(menuASCIIDecimalDigits(strings.TrimSpace(line)))
		switch action {
		case "0", "":
			return
		case "a":
			values, ok := menuNetworkBlockObjectAddInput(ctx, scanner, opts, cfg, kind)
			if !ok {
				continue
			}
			impact := i18n.T(cfg.lang, "menu.network.block.objects.addConfirm", strings.Join(values, ", "))
			if !menuConfirmText(ctx, scanner, opts, cfg, impact) {
				menuRenderCancelled(opts, cfg)
				continue
			}
			args := []string{}
			if kind == menuBlockCountries {
				selected := menuChoice{mode: "xray-block-object", cmd: "xray block country add"}
				args = append(args, values...)
				if !menuNetworkBlockObjectMutate(ctx, scanner, opts, cfg, selected, args, current, &list, kind) {
					return
				}
			} else {
				blockKind := "domain"
				if kind == menuBlockIPs {
					blockKind = "ip"
				}
				selected := menuChoice{mode: "xray-block-object", cmd: "xray block custom add"}
				args = append(args, "--kind", blockKind)
				for _, value := range values {
					args = append(args, "--value", value)
				}
				if !menuNetworkBlockObjectMutate(ctx, scanner, opts, cfg, selected, args, current, &list, kind) {
					return
				}
			}
			start, previousStarts = 0, nil
			continue
		case "e":
			if !list.custom {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
				continue
			}
			if !list.enabled && len(list.values) == 0 {
				// ApplyBlock rejects a policy with no effective selector. An
				// empty enabled list must not lead the operator into that
				// dead end; disabling an already-enabled list stays allowed.
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.network.block.objects.emptyEnable"))
				continue
			}
			verb := "disable"
			if !list.enabled {
				verb = "enable"
			}
			blockKind := "domain"
			if kind == menuBlockIPs {
				blockKind = "ip"
			}
			selected := menuChoice{mode: "xray-block-object", cmd: "xray block custom " + verb}
			args := []string{"--kind", blockKind}
			if !menuNetworkBlockObjectMutate(ctx, scanner, opts, cfg, selected, args, current, &list, kind) {
				return
			}
			continue
		case "n":
			if end < len(list.values) {
				previousStarts = append(previousStarts, start)
				start = end
			}
			continue
		case "p":
			if len(previousStarts) > 0 {
				start = previousStarts[len(previousStarts)-1]
				previousStarts = previousStarts[:len(previousStarts)-1]
			}
			continue
		}
		choice, err := menuAtoi(action)
		if err != nil || choice < 1 || choice > pageSize {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			continue
		}
		target := list.values[start+choice-1]
		if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.network.block.objects.removeConfirm", target)) {
			menuRenderCancelled(opts, cfg)
			continue
		}
		if kind == menuBlockCountries {
			selected := menuChoice{mode: "xray-block-object", cmd: "xray block country remove"}
			if !menuNetworkBlockObjectMutate(ctx, scanner, opts, cfg, selected, []string{target}, current, &list, kind) {
				return
			}
		} else {
			blockKind := "domain"
			if kind == menuBlockIPs {
				blockKind = "ip"
			}
			selected := menuChoice{mode: "xray-block-object", cmd: "xray block custom remove"}
			args := []string{"--kind", blockKind, "--value", target}
			if !menuNetworkBlockObjectMutate(ctx, scanner, opts, cfg, selected, args, current, &list, kind) {
				return
			}
		}
		start, previousStarts = 0, nil
	}
}

func menuNetworkBlockObjectAddInput(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, kind menuBlockObjectKind) ([]string, bool) {
	helpKey := "menu.network.block.objects.inputDomains"
	if kind == menuBlockCountries {
		helpKey = "menu.network.block.objects.inputCountries"
	} else if kind == menuBlockIPs {
		helpKey = "menu.network.block.objects.inputIPs"
	}
	raw, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title: menuNetworkBlockObjectTitle(c.lang, kind), Breadcrumb: i18n.T(c.lang, "menu.network.block.objects.add"),
			Summary: []menuRow{{Text: i18n.T(c.lang, helpKey), Tone: menuToneMuted, Wrap: true, Card: true}},
			Prompt:  i18n.T(c.lang, "menu.network.block.objects.valuesPrompt"),
			Validate: func(value string) string {
				values := menuNetworkBlockObjectSplitInput(kind, value)
				if len(values) == 0 {
					return i18n.T(c.lang, helpKey)
				}
				var err error
				switch kind {
				case menuBlockCountries:
					_, err = xraycfg.BuildBlockRules(xraycfg.RoutingBlock{Countries: values})
				case menuBlockDomains:
					_, err = xraycfg.BuildBlockRules(xraycfg.RoutingBlock{CustomDomains: values})
				case menuBlockIPs:
					_, err = xraycfg.BuildBlockRules(xraycfg.RoutingBlock{CustomIPs: values})
				}
				if err != nil {
					return i18n.T(c.lang, helpKey)
				}
				return ""
			},
		}
	})
	if !ok {
		return nil, false
	}
	values := menuNetworkBlockObjectSplitInput(kind, raw)
	if len(values) == 0 {
		return nil, false
	}
	return values, true
}

func menuNetworkBlockObjectSplitInput(kind menuBlockObjectKind, raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || (kind == menuBlockCountries && (r == ' ' || r == '\t'))
	})
	values := make([]string, 0, len(fields))
	for _, field := range fields {
		if value := strings.TrimSpace(field); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func menuNetworkBlockObjectMutate(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, args []string, current *map[string]any, list *menuBlockObjectList, kind menuBlockObjectKind) bool {
	args = append(args, menuNetworkContainerArgs(nil)...)
	execution := menuNetworkDispatchCapture(ctx, opts, cfg, selected, args, "")
	if execution.code != 0 {
		menuNetworkShowResult(ctx, scanner, opts, cfg, selected, execution.code, execution.report, execution.diagnostic)
		return false
	}
	updated, ok := menuNetworkBlockObjectList(execution.report, kind)
	if !ok {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.block.objects.title", "menu.ops.invalidReport")
		return false
	}
	*current = execution.report
	*list = updated
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.network.block.objects.saved"), Tone: menuToneSuccess, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.network.block.switches.applyHint"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	if kind != menuBlockCountries && list.enabled && len(list.values) == 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.network.block.objects.lastRemoved"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:   menuNetworkBlockObjectTitle(cfg.lang, kind),
		Summary: rows,
	}, nil, "menu.back")
	return true
}
