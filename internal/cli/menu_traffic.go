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

var (
	menuTrafficDispatch   = menuDispatchJSONErr
	menuSpeedtestDispatch = menuDispatchJSONErr
)

func menuTrafficSample(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, args []string) {
	const title = "menu.action.statsSample"
	cfg = menuSessionConfig(cfg)
	fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.traffic.sampling"))
	code, raw, errRaw := menuTrafficDispatch(ctx, opts, cfg, "stats", args)
	if ctx.Err() != nil {
		return
	}
	expectedSamples := 3
	if value, err := strconv.Atoi(flagValue(args, "--samples")); err == nil && value >= 2 {
		expectedSamples = value
	}
	samples, failed := menuTrafficReport(code, raw, expectedSamples)
	detail := ""
	if failed {
		detail = menuTrafficDetail(errRaw)
	}
	menuTrafficResultPage(ctx, scanner, opts, cfg, title, "menu.ia.logsTraffic", func(c config) []menuRow {
		if failed {
			return append(menuTrafficFailureRows(c.lang, "menu.traffic.unavailable", detail), menuRow{Text: i18n.T(c.lang, "menu.network.result.next.generic"), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		return menuTrafficRows(c.lang, samples[len(samples)-1].Stats)
	})
}

func menuTrafficReport(code int, raw []byte, expected int) ([]statsWatchSample, bool) {
	var samples []statsWatchSample
	if code != 0 || json.Unmarshal(raw, &samples) != nil || len(samples) != expected || expected < 2 {
		return nil, true
	}
	return samples, false
}

func menuTrafficDetail(errRaw []byte) string {
	return menuFirstLine(host.RedactDiagnostic(string(errRaw)))
}

func menuTrafficFailureRows(lang, headingKey, detail string) []menuRow {
	rows := []menuRow{{Text: i18n.T(lang, headingKey), Tone: menuToneError, Wrap: true, Card: true}}
	if detail != "" {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return rows
}

type menuTrafficDirection struct {
	total float64
	has   bool
	rate  string
}

func menuTrafficRows(lang string, stats []statsWatchPoint) []menuRow {
	type inbound struct {
		uplink, downlink menuTrafficDirection
	}
	byName := map[string]*inbound{}
	for _, stat := range stats {
		name, direction, ok := menuStatsName(stat.Name)
		value, numeric := counterValue(stat.Value)
		if !ok || !numeric || len(name) > 64 {
			continue
		}
		item := byName[name]
		if item == nil {
			item = &inbound{
				uplink:   menuTrafficDirection{rate: menuTrafficRateText(lang, statsWatchPoint{})},
				downlink: menuTrafficDirection{rate: menuTrafficRateText(lang, statsWatchPoint{})},
			}
			byName[name] = item
		}
		target := &item.uplink
		if direction == "downlink" {
			target = &item.downlink
		}
		target.total, target.has = value, true
		target.rate = menuTrafficRateText(lang, stat)
	}
	if len(byName) == 0 {
		return []menuRow{{Text: i18n.T(lang, "menu.traffic.empty"), Tone: menuToneWarning, Wrap: true, Card: true}}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := []menuRow{{Text: i18n.T(lang, "menu.traffic.sampleHint"), Tone: menuToneMuted, Wrap: true, Card: true}}
	for _, name := range names {
		item := byName[name]
		rows = append(rows,
			menuRow{Text: i18n.T(lang, "menu.stats.inbound", sanitizeMenuText(name)), Tone: menuToneTitle, Wrap: true, Card: true},
			menuRow{Text: i18n.T(lang, "menu.stats.totals", menuStatsValue(item.uplink.total, item.uplink.has), menuStatsValue(item.downlink.total, item.downlink.has)), Wrap: true, Card: true},
			menuRow{Text: i18n.T(lang, "menu.traffic.rateLine", item.uplink.rate, item.downlink.rate), Tone: menuToneMuted, Wrap: true, Card: true},
		)
	}
	return rows
}

func menuTrafficRateText(lang string, stat statsWatchPoint) string {
	if stat.CounterReset {
		return i18n.T(lang, "menu.traffic.counterReset")
	}
	if stat.BytesPerSec == nil || *stat.BytesPerSec < 0 {
		return "—"
	}
	rate := *stat.BytesPerSec
	if rate < 1024 {
		return fmt.Sprintf("%.1f B/s", rate)
	}
	units := []string{"KiB/s", "MiB/s", "GiB/s", "TiB/s"}
	value, unit := rate/1024, units[0]
	for i := 1; value >= 1024 && i < len(units); i++ {
		value /= 1024
		unit = units[i]
	}
	return fmt.Sprintf("%.1f %s", value, unit)
}

func menuSpeedtest(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	const title = "menu.action.speedtest"
	cfg = menuSessionConfig(cfg)
	page := menuMaintenanceConfirmPage(cfg, title, []menuRow{
		{Text: i18n.T(cfg.lang, "menu.speedtest.confirm"), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	})
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		if ctx.Err() == nil {
			menuRenderCancelled(opts, cfg)
		}
		return
	}
	fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.speedtest.running"))
	code, raw, errRaw := menuSpeedtestDispatch(ctx, opts, cfg, "speedtest", []string{"--samples", "1"})
	if ctx.Err() != nil {
		return
	}
	var result struct {
		DownMbps float64 `json:"downMbps"`
	}
	failed := code != 0 || json.Unmarshal(raw, &result) != nil || result.DownMbps <= 0
	detail := ""
	if failed {
		detail = menuTrafficDetail(errRaw)
	}
	menuTrafficResultPage(ctx, scanner, opts, cfg, title, "menu.ia.diagnostics", func(c config) []menuRow {
		if failed {
			return append(menuTrafficFailureRows(c.lang, "menu.speedtest.failed", detail), menuRow{Text: i18n.T(c.lang, "menu.network.result.next.generic"), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		return []menuRow{
			{Text: i18n.T(c.lang, "menu.speedtest.result", result.DownMbps), Tone: menuToneHealthy, Wrap: true, Card: true},
			{Text: i18n.T(c.lang, "menu.speedtest.hostOnly"), Tone: menuToneMuted, Wrap: true, Card: true},
			{Text: i18n.T(c.lang, "menu.network.result.next.success"), Tone: menuToneMuted, Wrap: true, Card: true},
		}
	})
}

func menuTrafficResultPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, title, breadcrumbKey string, rows func(config) []menuRow) {
	menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
		return menuPage{
			Title:      i18n.T(c.lang, title),
			Breadcrumb: i18n.T(c.lang, breadcrumbKey),
			Summary:    rows(c),
		}
	}, "menu.back", true)
}

// menuTrafficIftop asks for port/interface/duration and runs the iftop-backed
// xray traffic command. Invalid values are refused locally before dispatch.
func menuTrafficIftop(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	port, ok := menuRead(ctx, scanner, opts, cfg, "menu.traffic.iftop.port")
	if !ok {
		return
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.network.result.failed"))
		return
	}
	iface, ok := menuRead(ctx, scanner, opts, cfg, "menu.traffic.iftop.interface")
	if !ok {
		return
	}
	duration, ok := menuRead(ctx, scanner, opts, cfg, "menu.traffic.iftop.duration")
	if !ok {
		return
	}
	dur, err := strconv.Atoi(duration)
	if err != nil || dur < 1 || dur > 3600 {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.network.result.failed"))
		return
	}
	args := []string{"traffic", "--port", strconv.Itoa(portNum), "--duration", strconv.Itoa(dur)}
	if strings.TrimSpace(iface) != "" {
		args = append(args, "--interface", strings.TrimSpace(iface))
	}
	dispatchMenuCommand(ctx, opts, cfg, "xray", args)
}
