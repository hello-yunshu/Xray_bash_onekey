package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func menuTrafficSample(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, args []string) {
	const title = "menu.action.statsSample"
	i18nText := func(key string, args ...any) string { return i18n.T(cfg.lang, key, args...) }
	writeWrapped(opts.Out, i18nText("menu.traffic.sampling"), terminalColumns(opts))
	code, raw := menuDispatchJSON(ctx, opts, cfg, "stats", args)
	if ctx.Err() != nil {
		return
	}
	var samples []statsWatchSample
	rows := []menuRow{}
	if code != 0 || json.Unmarshal(raw, &samples) != nil || len(samples) != 3 {
		rows = append(rows, menuRow{Text: i18nText("menu.traffic.unavailable"), Tone: menuToneError, Wrap: true, Card: true})
	} else {
		for _, stat := range samples[len(samples)-1].Stats {
			name, direction, ok := strings.Cut(strings.TrimPrefix(stat.Name, "inbound>>>"), ">>>traffic>>>")
			value, numeric := counterValue(stat.Value)
			if !ok || !numeric || (direction != "uplink" && direction != "downlink") {
				continue
			}
			key := "menu.traffic.received"
			if direction == "uplink" {
				key = "menu.traffic.sent"
			}
			label := i18nText(key, sanitizeMenuText(name), value)
			if stat.BytesPerSec != nil {
				label += fmt.Sprintf(" · %.2f B/s", *stat.BytesPerSec)
			}
			rows = append(rows, menuRow{Text: label, Wrap: true, Card: true})
		}
		if len(rows) == 0 {
			rows = append(rows, menuRow{Text: i18nText("menu.traffic.empty"), Wrap: true, Card: true})
		}
	}
	menuRenderUpdateResult(opts, cfg, title, rows)
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuSpeedtest(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	const title = "menu.action.speedtest"
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.speedtest.confirm") {
		if ctx.Err() == nil {
			menuRenderCancelled(opts, cfg)
			menuPauseAfterOutput(ctx, scanner, opts, cfg)
		}
		return
	}
	code, raw := menuDispatchJSON(ctx, opts, cfg, "speedtest", []string{"--samples", "1"})
	if ctx.Err() != nil {
		return
	}
	var result struct {
		DownMbps float64 `json:"downMbps"`
	}
	row := menuRow{Text: i18n.T(cfg.lang, "menu.speedtest.failed"), Tone: menuToneError, Card: true, Wrap: true}
	if code == 0 && json.Unmarshal(raw, &result) == nil && result.DownMbps > 0 {
		row.Text = i18n.T(cfg.lang, "menu.speedtest.result", result.DownMbps)
		row.Tone = menuToneHealthy
	}
	menuRenderUpdateResult(opts, cfg, title, []menuRow{row})
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}
