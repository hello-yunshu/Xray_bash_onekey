package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

var menuStatsDispatch = menuDispatchJSONErr

type menuStatsCounter struct {
	name  string
	value float64
	valid bool
}

type menuStatsReport struct {
	Stat []struct {
		Name  string `json:"name"`
		Value any    `json:"value"`
	} `json:"stat"`
}

func menuStatsTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	cfg = menuSessionConfig(cfg)
	for ctx.Err() == nil {
		code, raw, errRaw := menuStatsDispatch(ctx, opts, cfg, "stats", []string{"--json"})
		if ctx.Err() != nil {
			return
		}
		action := menuStatsPage(ctx, scanner, opts, cfg, code, raw, errRaw)
		if action != "r" {
			return
		}
	}
}

func menuStatsPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, code int, raw, errRaw []byte) string {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		page := menuPage{
			Title:      i18n.T(cfg.lang, "menu.action.stats"),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.logsTraffic"),
			Summary:    menuStatsRows(cfg.lang, code, raw, errRaw),
			Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
				{Text: "R  " + i18n.T(cfg.lang, "menu.logs.refresh"), Tone: menuToneAction},
			}}},
			Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.back"),
			OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		}
		renderTerminalMenuPage(opts.Out, caps, page)
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return ""
		}
		choice := strings.TrimSpace(line)
		if choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "b") || strings.EqualFold(choice, "back") {
			return ""
		}
		if strings.EqualFold(choice, "r") {
			return "r"
		}
		if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, choice, nil); handled {
			cfg = next
			continue
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
	return ""
}

func menuStatsRows(lang string, code int, raw, errRaw []byte) []menuRow {
	if code != 0 {
		rows := []menuRow{{Text: i18n.T(lang, "menu.stats.unavailable"), Tone: menuToneError, Wrap: true, Card: true}}
		if detail := menuFirstLine(host.RedactDiagnostic(string(errRaw))); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		return rows
	}
	var report menuStatsReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return []menuRow{{Text: i18n.T(lang, "menu.stats.invalidReport"), Tone: menuToneError, Wrap: true, Card: true}}
	}
	byInbound := map[string]map[string]float64{}
	unknown := []menuRow{}
	for _, stat := range report.Stat {
		value, ok := counterValue(stat.Value)
		name, direction, parsed := menuStatsName(stat.Name)
		if !ok || !parsed {
			if name := sanitizeMenuText(stat.Name); name != "" {
				unknown = append(unknown, menuRow{Text: i18n.T(lang, "menu.stats.otherCounter", name, menuStatsRawValue(stat.Value)), Tone: menuToneMuted, Wrap: true, Card: true})
			}
			continue
		}
		if byInbound[name] == nil {
			byInbound[name] = map[string]float64{}
		}
		byInbound[name][direction] = value
	}
	names := make([]string, 0, len(byInbound))
	for name := range byInbound {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := []menuRow{{Text: i18n.T(lang, "menu.stats.cumulativeHint"), Tone: menuToneMuted, Wrap: true, Card: true}}
	if len(names) == 0 && len(unknown) == 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.stats.empty"), Tone: menuToneWarning, Wrap: true, Card: true})
		return rows
	}
	for _, name := range names {
		counters := byInbound[name]
		sent, hasSent := counters["uplink"]
		received, hasReceived := counters["downlink"]
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.stats.inbound", sanitizeMenuText(name)), Tone: menuToneTitle, Wrap: true, Card: true})
		if hasSent || hasReceived {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.stats.totals", menuStatsValue(sent, hasSent), menuStatsValue(received, hasReceived)), Tone: menuToneNormal, Wrap: true, Card: true})
		}
	}
	rows = append(rows, unknown...)
	return rows
}

func menuStatsName(raw string) (name, direction string, ok bool) {
	if !strings.HasPrefix(raw, "inbound>>>") {
		return "", "", false
	}
	rest := strings.TrimPrefix(raw, "inbound>>>")
	name, direction, ok = strings.Cut(rest, ">>>traffic>>>")
	if !ok || name == "" || direction != "uplink" && direction != "downlink" {
		return "", "", false
	}
	return name, direction, true
}

func menuStatsValue(value float64, ok bool) string {
	if !ok {
		return "—"
	}
	return menuFormatBytes(value)
}

func menuStatsRawValue(value any) string {
	switch v := value.(type) {
	case string:
		return sanitizeMenuText(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	default:
		return ""
	}
}

func menuFormatBytes(value float64) string {
	const unit = 1024
	if value < unit {
		return strconv.FormatFloat(value, 'f', 0, 64) + " B"
	}
	div, exp := float64(unit), 0
	for n := value / unit; n >= unit && exp < 5; n /= unit {
		div *= unit
		exp++
	}
	return strconv.FormatFloat(value/div, 'f', 1, 64) + " " + []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}[exp]
}
