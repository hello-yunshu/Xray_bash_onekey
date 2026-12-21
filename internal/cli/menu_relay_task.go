package cli

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// menuRelayEditTask edits only the managed Nginx stream relay. It never reuses
// the Xray public/inbound port transaction. Current values come from the
// read-only relay snapshot; the core repeats validation inside its transaction.
func menuRelayEditTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	if data.Relay.State != menuDataKnown {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:   i18n.T(cfg.lang, "menu.relay.edit.title"),
			Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.relay.edit.unavailable"), Tone: menuToneWarning, Wrap: true, Card: true}},
		}, nil, "menu.back")
		return
	}
	currentTarget := data.Relay.Value.Backend
	currentPort := menuRelayListenerPort(data.Relay)
	targetInput, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title:      i18n.T(c.lang, "menu.relay.edit.title"),
			Breadcrumb: i18n.T(c.lang, "menu.relay.edit.target"),
			Summary: []menuRow{
				{Text: i18n.T(c.lang, "menu.relay.edit.currentTarget", sanitizeMenuText(currentTarget)), Tone: menuToneMuted, Card: true, Wrap: true},
				{Text: i18n.T(c.lang, "menu.relay.edit.targetHint"), Tone: menuToneNormal, Card: true, Wrap: true},
			},
			Prompt:     i18n.T(c.lang, "menu.relay.edit.targetPrompt"),
			AllowEmpty: true,
			Validate: func(value string) string {
				value = strings.TrimSpace(value)
				if value == "" {
					return ""
				}
				host, port, err := net.SplitHostPort(value)
				if err != nil || strings.TrimSpace(host) == "" {
					return i18n.T(c.lang, "menu.relay.edit.targetInvalid")
				}
				n, err := menuAtoi(port)
				if err != nil || n < 1 || n > 65535 {
					return i18n.T(c.lang, "menu.relay.edit.targetInvalid")
				}
				return ""
			},
		}
	})
	if !ok {
		return
	}
	listenInput, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title:      i18n.T(c.lang, "menu.relay.edit.title"),
			Breadcrumb: i18n.T(c.lang, "menu.relay.edit.listen"),
			Summary: []menuRow{
				{Text: i18n.T(c.lang, "menu.relay.edit.currentListen", sanitizeMenuText(currentPort)), Tone: menuToneMuted, Card: true},
				{Text: i18n.T(c.lang, "menu.relay.edit.listenHint"), Tone: menuToneNormal, Card: true, Wrap: true},
			},
			Prompt:     i18n.T(c.lang, "menu.relay.edit.listenPrompt"),
			AllowEmpty: true,
			Validate: func(value string) string {
				value = strings.TrimSpace(value)
				if value == "" {
					return ""
				}
				n, err := menuAtoi(value)
				if err != nil || n < 1 || n > 65535 {
					return i18n.T(c.lang, "menu.relay.edit.listenInvalid")
				}
				return ""
			},
		}
	})
	if !ok {
		return
	}
	target := strings.TrimSpace(targetInput)
	if target == "" {
		target = currentTarget
	}
	listen := strings.TrimSpace(listenInput)
	if listen == "" {
		listen = currentPort
	}
	if n, err := menuAtoi(listen); err == nil {
		listen = strconv.Itoa(n)
	}
	if target == "" || listen == "" {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:   i18n.T(cfg.lang, "menu.relay.edit.title"),
			Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.relay.edit.defaultsUnavailable"), Tone: menuToneWarning, Card: true, Wrap: true}},
		}, nil, "menu.back")
		return
	}
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.relay.edit.title"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.relay.edit.review", sanitizeMenuText(currentTarget), sanitizeMenuText(target), sanitizeMenuText(currentPort), sanitizeMenuText(listen)), Tone: menuToneNormal, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.relay.edit.impact"), Tone: menuToneWarning, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
		},
		Sections: []menuSection{{Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"config", "edit", "--relay-target", target, "--relay-listen-port", listen, "--yes"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	fmt.Fprintln(opts.Out)
	code := dispatch(ctx, opts, cfg, "xray", args)
	fmt.Fprintln(opts.Out)
	menuPauseAfterOutput(ctx, scanner, opts, cfg)
	if code == 0 {
		// Refresh the snapshot only after the core reports success; the next
		// home/network render still performs its own authoritative read.
		data = readMenuDailyData(ctx, cfg.root, cfg.lang)
	}
}

// menuRelayInfoTask renders the relay's current listener, backend and Nginx
// state without reusing the local-Xray node page (a relay has no local Xray).
func menuRelayInfoTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	rows := []menuRow{}
	if data.Relay.State == menuDataKnown {
		port := menuRelayListenerPort(data.Relay)
		if port == "" {
			port = i18n.T(cfg.lang, "menu.unknown")
		}
		rows = append(rows,
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.home.relaySummary"), port, sanitizeMenuText(data.Relay.Value.Backend)), Tone: menuToneNormal, Wrap: true, Card: true},
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.home.relayListen"), sanitizeMenuText(data.Relay.Value.Listener)), Tone: menuToneMuted, Wrap: true, Card: true},
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.home.relayTarget"), sanitizeMenuText(data.Relay.Value.Backend)), Tone: menuToneMuted, Wrap: true, Card: true},
		)
	} else {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.home.relayConfigMissing"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	nginx := menuServiceRow(cfg.lang, "menu.nginx", data.NginxService)
	rows = append(rows,
		menuRow{Text: nginx.Text, Tone: nginx.Tone, Wrap: true, Card: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.home.relayLocalNA"), Tone: menuToneMuted, Wrap: true, Card: true},
	)
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, "menu.relay.menu.info"),
		Breadcrumb: i18n.T(cfg.lang, "menu.category.relay"),
		Summary:    rows,
	}, nil, "menu.back")
}
