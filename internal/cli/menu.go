package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

type menuChoice struct {
	key    string
	cmd    string
	args   []string
	mode   string
	target string
}

var menuActions = map[string][]menuChoice{
	"1": {
		{key: "menu.action.show", cmd: "show", mode: "local-xray-config"},
		{key: "menu.action.share", cmd: "xray share", mode: "share"},
		{key: "menu.action.inspect", cmd: "config inspect", mode: "local-xray-config"},
		{key: "menu.action.publicPort", cmd: "xray config edit", mode: "public-port"},
	},
	"2": {
		{key: "menu.action.users", cmd: "xray user list", mode: "users"},
		{key: "menu.action.addUser", cmd: "xray user add", mode: "add-user"},
		{key: "menu.action.removeUser", cmd: "xray user remove", mode: "remove-user"},
	},
	"3": {
		{key: "menu.action.guard", cmd: "xray guard show", mode: "local-xray-config"},
		{key: "menu.action.guardPolicy", cmd: "xray guard set", mode: "guard-policy"},
		{key: "menu.action.firewall", cmd: "net firewall status"},
		{key: "menu.action.firewallApply", cmd: "net firewall apply", mode: "confirm-net"},
		{key: "menu.action.firewallRevert", cmd: "net firewall revert", mode: "confirm-net"},
		{key: "menu.action.tcp", cmd: "tcp status"},
		{key: "menu.action.tcpPlan", cmd: "tcp plan"},
		{key: "menu.action.tcpApply", cmd: "tcp apply", mode: "tcp-confirm"},
		{key: "menu.action.tcpRollback", cmd: "tcp rollback", mode: "tcp-confirm"},
		{key: "menu.action.fail2ban", cmd: "fail2ban status"},
		{key: "menu.action.fail2banInstall", cmd: "fail2ban install", mode: "confirm-system"},
		{key: "menu.action.balance", cmd: "xray balance list", mode: "balance"},
	},
	"4": {
		{key: "menu.action.certs", cmd: "xray cert status", mode: "cert-status"},
		{key: "menu.action.certRenewCheck", cmd: "xray cert renew", mode: "cert-renew-check"},
		{key: "menu.action.certIssue", cmd: "xray cert issue", mode: "cert-issue"},
		{key: "menu.action.schedule", cmd: "schedule status"},
		{key: "menu.action.certCleanup", cmd: "xray cert clear", mode: "cert-cleanup"},
		{key: "menu.action.certRenewNow", cmd: "schedule run --jobs cert-renew", mode: "cert-renew-now"},
	},
	"5": {
		{key: "menu.action.status", cmd: "status"},
		{key: "menu.action.ops", cmd: "ops summary"},
		{key: "menu.action.doctor", cmd: "doctor"},
		{key: "menu.action.stats", cmd: "stats"},
		{key: "menu.action.logs", cmd: "xray logs show", mode: "logs"},
		{key: "menu.action.logsFollow", cmd: "xray logs show", mode: "logs-follow"},
		{key: "menu.action.services", cmd: "service status"},
		{key: "menu.action.serviceStart", cmd: "service start", mode: "service-start"},
		{key: "menu.action.serviceStop", cmd: "service stop", mode: "service-stop"},
		{key: "menu.action.serviceRestart", cmd: "service restart", mode: "service-restart"},
		{key: "menu.action.rill", cmd: "rill status"},
		{key: "menu.action.statsSample", cmd: "stats --watch --samples 3", mode: "traffic-sample"},
		{key: "menu.action.speedtest", cmd: "speedtest", mode: "speedtest"},
	},
	"6": {
		{key: "menu.group.updates", mode: "submenu", target: "6-updates"},
		{key: "menu.group.componentsGeoData", mode: "submenu", target: "6-components"},
		{key: "menu.group.backupRestore", mode: "submenu", target: "6-backups"},
		{key: "menu.group.migrationRepair", mode: "submenu", target: "6-migration"},
		{key: "menu.group.uninstall", cmd: "xray uninstall", mode: "uninstall"},
	},
	"6-updates": {
		{key: "menu.action.updateStatus", cmd: "update status", mode: "update-status"},
		{key: "menu.action.updates", cmd: "update check", mode: "update-check"},
		{key: "menu.action.updateApply", cmd: "update apply", mode: "update-apply"},
	},
	"6-components": {
		{key: "menu.action.geodataScheduleStatus", cmd: "schedule status", mode: "geodata-status"},
		{key: "menu.action.geodataRefresh", cmd: "schedule run --jobs geodata-refresh", mode: "geodata-refresh"},
	},
	"6-backups": {
		{key: "menu.action.backupCreate", cmd: "backup create", mode: "backup-create"},
		{key: "menu.action.backupVerify", cmd: "backup verify", mode: "backup-verify"},
		{key: "menu.action.backupRestore", cmd: "backup restore", mode: "backup-restore"},
	},
	"6-migration": {
		{key: "menu.action.repairPreview", cmd: "repair --dry-run"},
		{key: "menu.action.bridge", cmd: "bridge status"},
		{key: "menu.action.migrationAudit", cmd: "bridge audit"},
	},
	"7": {
		{key: "menu.action.language", mode: "language"},
		{key: "menu.action.help", cmd: "help"},
		{key: "menu.action.version", cmd: "version"},
	},
}

var menuCategories = []string{"1", "2", "3", "4", "5", "6", "7"}

var menuPageParents = map[string]string{
	"6-updates":    "6",
	"6-components": "6",
	"6-backups":    "6",
	"6-migration":  "6",
}

func menu(ctx context.Context, opts Options, cfg config) int {
	if opts.In == nil {
		opts.In = os.Stdin
	}
	scanner := bufio.NewScanner(opts.In)
	scanner.Buffer(make([]byte, 1024), 16*1024)
	page := ""
	for {
		if err := ctx.Err(); err != nil {
			fmt.Fprintln(opts.Out)
			return 130
		}
		data := readMenuDailyData(ctx, cfg.root, cfg.lang)
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		displayCfg := cfg
		if caps.ASCII {
			displayCfg.lang = "en"
		}
		if page == "" {
			renderHomeData(opts, displayCfg, data)
		} else {
			renderCategoryData(opts, displayCfg, page, data)
		}
		writeMenuPrompt(opts.Out, caps, i18n.T(displayCfg.lang, "menu.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			if ctx.Err() != nil {
				return 130
			}
			if err := scanner.Err(); err != nil {
				fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.inputTooLong"))
				return 2
			}
			return 0
		}
		if ctx.Err() != nil {
			fmt.Fprintln(opts.Out)
			return 130
		}
		choice := strings.TrimSpace(line)
		switch strings.ToLower(choice) {
		case "0", "q", "quit", "exit":
			if page != "" {
				if parent, ok := menuPageParents[page]; ok {
					page = parent
				} else {
					page = ""
				}
				continue
			}
			return 0
		case "?":
			printHelp(opts, displayCfg.lang)
			menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			continue
		case "l":
			cfg.lang = chooseMenuLanguage(ctx, scanner, opts, cfg)
			continue
		}
		if page == "" {
			if data.Legacy.State == menuDataKnown {
				switch strings.ToLower(choice) {
				case "d":
					dispatchMenuCommand(ctx, opts, displayCfg, "doctor", nil)
					menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
					continue
				case "m":
					dispatchMenuCommand(ctx, opts, displayCfg, "bridge", []string{"audit"})
					menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
					continue
				case "b":
					backupChoice := menuChoice{key: "menu.action.backupCreate", cmd: "backup create", mode: "backup-create"}
					if args, ok := menuArgs(ctx, scanner, opts, displayCfg, backupChoice); ok && ctx.Err() == nil {
						fmt.Fprintln(opts.Out)
						dispatchMenuCommand(ctx, opts, displayCfg, "backup", append([]string{"create"}, args...))
						fmt.Fprintln(opts.Out)
					}
					menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
					continue
				default:
					fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
					continue
				}
			}
			switch strings.ToLower(choice) {
			case "d":
				dispatchMenuCommand(ctx, opts, displayCfg, "doctor", nil)
				menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
				continue
			case "m":
				dispatchMenuCommand(ctx, opts, displayCfg, "bridge", []string{"audit"})
				menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
				continue
			case "i":
				if data.Installation.State == menuDataNotInstalled {
					menuInstallProxy(ctx, scanner, opts, displayCfg)
					continue
				}
			case "r":
				if data.Installation.State == menuDataNotInstalled {
					menuInstallRelay(ctx, scanner, opts, displayCfg)
					continue
				}
			}
			if data.Installation.State == menuDataNotInstalled {
				// The first-run page intentionally offers only I/R/M/D. Keep the
				// stable numeric categories for managed installations; accepting
				// them here would route newcomers into pages that are all disabled.
				fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.notApplicable"))
				continue
			}
			if _, ok := menuActions[choice]; ok {
				if choice == "2" && menuRoleIsRelay(data) {
					fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.notApplicable"))
					continue
				}
				page = choice
				continue
			}
			fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
			continue
		}
		if choice == "b" || choice == "back" {
			page = menuPageParents[page]
			continue
		}
		choices := menuActions[page]
		index, err := strconv.Atoi(choice)
		if err != nil || index < 1 || index > len(choices) {
			fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
			continue
		}
		selected := choices[index-1]
		if selected.mode == "submenu" {
			page = selected.target
			continue
		}
		if !menuActionApplicable(data, selected) {
			state := menuActionState(data, selected)
			message := "menu.unavailable"
			if state == menuDataNotApplicable || state == menuDataNotInstalled {
				message = "menu.notApplicable"
			}
			fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, message))
			continue
		}
		var inboundIndex *int
		shareUser := ""
		if selected.mode == "users" || selected.mode == "share" || selected.mode == "add-user" || selected.mode == "remove-user" {
			index, ok := menuSelectInbound(ctx, scanner, opts, displayCfg, data)
			if !ok {
				continue
			}
			inboundIndex = &index
		}
		if selected.mode == "share" || selected.mode == "remove-user" {
			var ok bool
			shareUser, ok = menuSelectUser(ctx, scanner, opts, displayCfg, data, *inboundIndex, selected.mode == "remove-user")
			if !ok {
				continue
			}
		}
		if selected.mode == "users" {
			menuUsersPage(ctx, scanner, opts, displayCfg, data, *inboundIndex)
			continue
		}
		if selected.mode == "language" {
			cfg.lang = chooseMenuLanguage(ctx, scanner, opts, cfg)
			continue
		}
		if selected.mode == "add-user" || selected.mode == "remove-user" {
			if cmd, rest, ok := menuUserChange(ctx, scanner, opts, displayCfg, data, selected.mode, *inboundIndex, shareUser); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuUserMutation(ctx, scanner, opts, displayCfg, cmd, rest, flagValue(rest, "--email"))
				fmt.Fprintln(opts.Out)
			} else {
				menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			}
			continue
		}
		if selected.mode == "backup-restore" {
			if args, ok := menuBackupRestore(ctx, scanner, opts, displayCfg); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, displayCfg, "backup", append([]string{"restore"}, args...))
				fmt.Fprintln(opts.Out)
			}
			menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "backup-create" {
			menuBackupCreate(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "uninstall" {
			if args, ok := menuUninstall(ctx, scanner, opts, displayCfg); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, displayCfg, "xray", append([]string{"uninstall"}, args...))
				fmt.Fprintln(opts.Out)
			}
			menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "cert-cleanup" {
			menuCertCleanup(ctx, scanner, opts, displayCfg)
			menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "cert-status" {
			menuCertStatus(ctx, opts, displayCfg)
			menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "update-status" {
			menuUpdateStatus(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "update-check" {
			menuUpdateCheck(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "update-apply" {
			menuUpdateApply(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "geodata-status" {
			menuGeodataStatus(ctx, opts, displayCfg)
			menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "change-port" {
			if args, ok := menuChangePort(ctx, scanner, opts, displayCfg); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, displayCfg, "change", append([]string{"set-inbound-port"}, args...))
				fmt.Fprintln(opts.Out)
			}
			menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "public-port" {
			menuPublicPortChange(ctx, scanner, opts, displayCfg, data)
			// The task renders its own result page and return shortcut; a second
			// generic pause would duplicate the Back affordance and append a raw
			// command exit code after that page.
			menuWaitForUserResultReturn(ctx, scanner, opts, displayCfg)
			continue
		}
		args, ok := menuArgs(ctx, scanner, opts, displayCfg, selected)
		if !ok || ctx.Err() != nil {
			if ctx.Err() != nil {
				fmt.Fprintln(opts.Out)
				return 130
			}
			continue
		}
		if selected.mode == "share" && inboundIndex != nil {
			args = append(args, "--inbound", strconv.Itoa(*inboundIndex))
			args = append(args, "--user", shareUser)
			// Reality links still need the address clients dial; the SNI is the
			// camouflage identity, so the menu asks for it instead of inventing it.
			host, ok := menuShareHost(ctx, scanner, opts, displayCfg)
			if !ok {
				continue
			}
			args = append(args, "--host", host)
		}
		cmd, commandArgs, _ := strings.Cut(selected.cmd, " ")
		var rest []string
		if commandArgs != "" {
			rest = strings.Split(commandArgs, " ")
		}
		rest = append(rest, args...)
		fmt.Fprintln(opts.Out)
		if selected.mode == "speedtest" {
			menuSpeedtest(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "traffic-sample" {
			menuTrafficSample(ctx, scanner, opts, displayCfg, rest)
			continue
		}
		dispatchMenuCommand(ctx, opts, cfg, cmd, rest)
		fmt.Fprintln(opts.Out)
		menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
	}
}

func menuReadLine(ctx context.Context, scanner *bufio.Scanner, opts Options, caps menuTerminalCaps) (string, bool) {
	type scanResult struct {
		text string
		ok   bool
	}
	read := make(chan scanResult, 1)
	go func() {
		ok := scanner.Scan()
		read <- scanResult{text: scanner.Text(), ok: ok}
	}()
	var result scanResult
	select {
	case result = <-read:
	case <-ctx.Done():
		// Closing a real input file interrupts a blocking terminal read. The
		// scanner goroutine only reports input; it can never dispatch a command.
		if file, ok := opts.In.(*os.File); ok {
			_ = file.Close()
		}
		fmt.Fprintln(opts.Out)
		return "", false
	}
	if !result.ok {
		fmt.Fprintln(opts.Out)
		return "", false
	}
	if !caps.TTY {
		fmt.Fprintln(opts.Out)
	}
	return result.text, true
}

func renderTerminalMenuPage(out io.Writer, caps menuTerminalCaps, page menuPage) menuRenderInfo {
	if caps.ASCII {
		ascii := func(value string) string {
			replacer := strings.NewReplacer("·", "-", "›", ">", "…", "...", "–", "-", "—", "-", "×", "x", "→", "->", "←", "<-", "●", "[OK]", "○", "[ ]", "✓", "[OK]", "✔", "[OK]", "✗", "x", "▸", ">", "•", "-", "─", "-", "│", "|")
			value = replacer.Replace(value)
			var b strings.Builder
			for _, r := range value {
				if r > 0x7e {
					b.WriteByte('?')
				} else {
					b.WriteRune(r)
				}
			}
			return b.String()
		}
		page.Title = ascii(page.Title)
		page.Breadcrumb = ascii(page.Breadcrumb)
		page.OverflowNotice = ascii(page.OverflowNotice)
		page.Prompt = ascii(page.Prompt)
		for i := range page.Summary {
			page.Summary[i].ASCIIText = ascii(page.Summary[i].Text)
		}
		for i := range page.Sections {
			for j := range page.Sections[i].Rows {
				page.Sections[i].Rows[j].ASCIIText = ascii(page.Sections[i].Rows[j].Text)
			}
		}
		for i := range page.Footer {
			page.Footer[i].ASCIIText = ascii(page.Footer[i].Text)
		}
	}
	return renderMenuPage(out, caps, page)
}

func menuPromptCursor(opts Options) string {
	return menuPromptCursorForCaps(detectMenuTerminalCaps(opts.In, opts.Out))
}

func menuPromptCursorForCaps(caps menuTerminalCaps) string {
	if caps.ASCII {
		return ">"
	}
	return "›"
}

func writeMenuPrompt(out io.Writer, caps menuTerminalCaps, label string) {
	cursor := menuPromptCursorForCaps(caps)
	prefix := ""
	if label != "" {
		prefix = label + " "
	}
	prefix += cursor + " "
	if caps.Color {
		_, _ = io.WriteString(out, styleMenuCard(menuToneInput, prefix, displayColumns(prefix)))
		return
	}
	_, _ = io.WriteString(out, prefix)
}

func menuRenderCancelled(opts Options, cfg config) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	page := menuPage{
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.cancelled"), Tone: menuToneMuted, Card: true},
			{Text: i18n.T(cfg.lang, "menu.result.cancelBody"), Tone: menuToneMuted, Wrap: true, Card: true},
		},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuShortcutRows(lang string, caps menuTerminalCaps, navigationKey, navigationMessage string) []menuRow {
	items := []string{
		navigationKey + "  " + i18n.T(lang, navigationMessage),
		"?  " + i18n.T(lang, "menu.help"),
		"L  " + i18n.T(lang, "menu.language"),
	}
	combined := strings.Join(items, "   ·   ")
	// Shortcut rows render as a card with two padding columns on each side;
	// budget those columns so a 40-column terminal never exceeds its width.
	limit := max(1, caps.Columns-4)
	if displayColumns(combined) <= limit {
		return []menuRow{{Text: combined, Tone: menuToneShortcut}}
	}
	first := items[0] + "   ·   " + items[1]
	if displayColumns(first) <= limit {
		return []menuRow{{Text: first, Tone: menuToneShortcut}, {Text: items[2], Tone: menuToneShortcut}}
	}
	return []menuRow{{Text: items[0], Tone: menuToneShortcut}, {Text: items[1], Tone: menuToneShortcut}, {Text: items[2], Tone: menuToneShortcut}}
}

// menuCertStatus renders the shared certificate/scheduler status JSON as
// localized menu copy. It is read-only and leaves CLI machine output unchanged.
func menuCertStatus(ctx context.Context, opts Options, cfg config) {
	var raw bytes.Buffer
	readOpts := opts
	readOpts.Out, readOpts.Err = &raw, &bytes.Buffer{}
	readCfg := cfg
	readCfg.json = true
	if code := dispatch(ctx, readOpts, readCfg, "xray", []string{"cert", "status", "--json"}); code != 0 {
		fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
		return
	}
	var status certStatusReport
	if err := json.Unmarshal(raw.Bytes(), &status); err != nil {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	inspection := status.Certificate
	stateKey := "menu.certStatus.state.valid"
	switch {
	case inspection.Missing:
		stateKey = "menu.certStatus.state.missing"
	case inspection.Expired:
		stateKey = "menu.certStatus.state.expired"
	case inspection.UserManaged:
		stateKey = "menu.certStatus.state.userManaged"
	case inspection.Due:
		stateKey = "menu.certStatus.state.due"
	}
	yesNo := func(value bool) string {
		if value {
			return i18n.T(cfg.lang, "menu.certStatus.yes")
		}
		return i18n.T(cfg.lang, "menu.certStatus.no")
	}
	writeWrapped(opts.Out, fmt.Sprintf(i18n.T(cfg.lang, "menu.certStatus.statusLine"),
		i18n.T(cfg.lang, stateKey), yesNo(status.KeyPresent)), terminalColumns(opts))
	if !inspection.Missing {
		notBefore, notAfter, renewAt := inspection.NotBefore, inspection.NotAfter, inspection.RenewAt
		if notBefore == "" {
			notBefore = i18n.T(cfg.lang, "menu.certStatus.notRecorded")
		}
		if notAfter == "" {
			notAfter = i18n.T(cfg.lang, "menu.certStatus.notRecorded")
		}
		if renewAt == "" {
			renewAt = i18n.T(cfg.lang, "menu.certStatus.notRecorded")
		}
		window := i18n.T(cfg.lang, "menu.certStatus.notRecorded")
		if duration, err := time.ParseDuration(inspection.RenewBefore); err == nil && duration > 0 {
			key, count := "menu.certStatus.durationMinutes", int(duration/time.Minute)
			switch {
			case duration%(24*time.Hour) == 0:
				key, count = "menu.certStatus.durationDays", int(duration/(24*time.Hour))
			case duration%time.Hour == 0:
				key, count = "menu.certStatus.durationHours", int(duration/time.Hour)
			}
			window = fmt.Sprintf(i18n.T(cfg.lang, key), count)
		}
		writeWrapped(opts.Out, fmt.Sprintf(i18n.T(cfg.lang, "menu.certStatus.validityLine"),
			notBefore, notAfter, inspection.ElapsedDays, inspection.RemainingDays,
			renewAt, window), terminalColumns(opts))
	}
	renewal := status.Renewal
	timer := renewal.Timer
	if timer == "" {
		timer = i18n.T(cfg.lang, "menu.certStatus.notRecorded")
	} else if timer == "not-installed" {
		timer = i18n.T(cfg.lang, "menu.certStatus.timerNotInstalled")
	} else if timer == "installed" {
		timer = i18n.T(cfg.lang, "menu.certStatus.timerInstalled")
	} else {
		switch strings.ToLower(timer) {
		case "active":
			timer = i18n.T(cfg.lang, "menu.certStatus.timerActive")
		case "inactive":
			timer = i18n.T(cfg.lang, "menu.certStatus.timerInactive")
		case "failed":
			timer = i18n.T(cfg.lang, "menu.certStatus.timerFailed")
		}
	}
	lastRun, lastResult := renewal.LastRun, renewal.LastResult
	if lastRun == "" {
		lastRun = i18n.T(cfg.lang, "menu.certStatus.notRecorded")
	}
	if lastResult == "" {
		lastResult = i18n.T(cfg.lang, "menu.certStatus.notRecorded")
	} else {
		switch strings.ToLower(lastResult) {
		case "ok", "success":
			lastResult = i18n.T(cfg.lang, "menu.certStatus.resultOK")
		case "failed", "failure":
			lastResult = i18n.T(cfg.lang, "menu.certStatus.resultFailed")
		case "skipped":
			lastResult = i18n.T(cfg.lang, "menu.certStatus.resultSkipped")
		}
	}
	writeWrapped(opts.Out, fmt.Sprintf(i18n.T(cfg.lang, "menu.certStatus.renewalLine"),
		yesNo(renewal.Configured), yesNo(renewal.JobEnabled), stripTerminalControls(timer),
		stripTerminalControls(lastRun), stripTerminalControls(lastResult), yesNo(renewal.Alert)), terminalColumns(opts))
}

type menuUpdateStatusReport struct {
	SchemaVersion  int    `json:"schemaVersion"`
	Configured     bool   `json:"configured"`
	CurrentVersion string `json:"currentVersion"`
}

type menuUpdateCheckReport struct {
	SchemaVersion  int    `json:"schemaVersion"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	State          string `json:"state"`
	Verified       bool   `json:"verified"`
}

type menuUpdateApplyReport struct {
	SchemaVersion   int    `json:"schemaVersion"`
	Action          string `json:"action"`
	PreviousVersion string `json:"previousVersion"`
	NewVersion      string `json:"newVersion"`
}

type menuScheduleStatusReport struct {
	SchemaVersion int      `json:"schemaVersion"`
	Installed     bool     `json:"installed"`
	Jobs          []string `json:"jobs"`
}

func menuGeodataStatus(ctx context.Context, opts Options, cfg config) {
	code, raw := menuDispatchJSON(ctx, opts, cfg, "schedule", []string{"status", "--json"})
	rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.action.geodataScheduleStatus"), Tone: menuToneNormal, Card: true}}
	var report menuScheduleStatusReport
	if code != 0 || json.Unmarshal(raw, &report) != nil || report.SchemaVersion == 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.unavailable"), Tone: menuToneWarning, Wrap: true, Card: true})
	} else if !report.Installed {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.geodata.schedule.notInstalled"), Tone: menuToneMuted, Wrap: true, Card: true})
	} else if !menuHasChangedField(report.Jobs, "geodata-refresh") {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.geodata.schedule.noRefresh"), Tone: menuToneMuted, Wrap: true, Card: true})
	} else {
		// A one-shot GeoData run downloads assets and may restart Xray. The menu
		// deliberately exposes only the read-only schedule status until a
		// dedicated confirmation contract exists.
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.geodata.schedule.configured"), Tone: menuToneNormal, Wrap: true, Card: true})
	}
	menuRenderMaintenanceResult(opts, cfg, "menu.group.componentsGeoData", rows)
}

func menuRenderMaintenanceResult(opts Options, cfg config, titleKey string, rows []menuRow) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	page := menuPage{
		Title:          i18n.T(cfg.lang, titleKey),
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuUpdateStatus(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	code, raw := menuDispatchJSON(ctx, opts, cfg, "update", []string{"status", "--json"})
	var report menuUpdateStatusReport
	if code != 0 || json.Unmarshal(raw, &report) != nil || report.SchemaVersion == 0 {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateStatus", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.error"), Tone: menuToneError, Card: true}})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	if !report.Configured {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateStatus", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.status.notConfigured"), Tone: menuToneWarning, Wrap: true, Card: true}})
	} else {
		version := strings.TrimSpace(stripTerminalControls(report.CurrentVersion))
		if version == "" {
			version = i18n.T(cfg.lang, "menu.unknown")
		}
		menuRenderUpdateResult(opts, cfg, "menu.action.updateStatus", []menuRow{
			{Text: i18n.T(cfg.lang, "menu.update.status.configured"), Tone: menuToneNormal, Wrap: true, Card: true},
			{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.update.status.summary"), version), Tone: menuToneMuted, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.update.status.nextStep"), Tone: menuToneMuted, Wrap: true, Card: true},
		})
	}
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuUpdateCheck(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	code, report, valid := menuReadUpdateCheck(ctx, opts, cfg)
	if code != 0 || !valid {
		menuRenderUpdateResult(opts, cfg, "menu.action.updates", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.error"), Tone: menuToneError, Wrap: true, Card: true}})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	stateKey := ""
	switch report.State {
	case "available":
		stateKey = "menu.update.check.available"
	case "up-to-date":
		stateKey = "menu.update.check.upToDate"
	}
	current, latest := strings.TrimSpace(report.CurrentVersion), strings.TrimSpace(report.LatestVersion)
	if stateKey == "" || latest == "" || (report.State == "up-to-date" && current == "") {
		menuRenderUpdateResult(opts, cfg, "menu.action.updates", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.error"), Tone: menuToneError, Card: true}})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	if current == "" {
		current = i18n.T(cfg.lang, "menu.update.check.noVersion")
	}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, stateKey), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.update.check.summary"), sanitizeMenuText(current), sanitizeMenuText(latest)), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.update.check.verified"), Tone: menuToneSuccess, Wrap: true, Card: true},
	}
	menuRenderUpdateResult(opts, cfg, "menu.action.updates", rows)
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuReadUpdateCheck(ctx context.Context, opts Options, cfg config) (int, menuUpdateCheckReport, bool) {
	code, raw := menuDispatchJSON(ctx, opts, cfg, "update", []string{"check", "--json"})
	var report menuUpdateCheckReport
	if code != 0 || json.Unmarshal(raw, &report) != nil || report.SchemaVersion == 0 || !report.Verified {
		return code, report, false
	}
	return code, report, true
}

func menuUpdateApply(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	code, check, valid := menuReadUpdateCheck(ctx, opts, cfg)
	if code != 0 || !valid {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.error"), Tone: menuToneError, Card: true}})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	current, latest := strings.TrimSpace(check.CurrentVersion), strings.TrimSpace(check.LatestVersion)
	if latest == "" || (check.State != "available" && check.State != "up-to-date") || (check.State == "up-to-date" && current == "") {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.error"), Tone: menuToneError, Card: true}})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	if current == "" {
		current = i18n.T(cfg.lang, "menu.update.check.noVersion")
	}
	versionRow := menuRow{
		Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.update.check.summary"), sanitizeMenuText(current), sanitizeMenuText(latest)),
		Tone: menuToneMuted, Wrap: true, Card: true,
	}
	if check.State == "up-to-date" {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{
			{Text: i18n.T(cfg.lang, "menu.update.check.upToDate"), Tone: menuToneNormal, Wrap: true, Card: true},
			versionRow,
			{Text: i18n.T(cfg.lang, "menu.update.check.verified"), Tone: menuToneSuccess, Wrap: true, Card: true},
		})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{
		{Text: i18n.T(cfg.lang, "menu.update.check.available"), Tone: menuToneWarning, Wrap: true, Card: true},
		versionRow,
		{Text: i18n.T(cfg.lang, "menu.update.check.verified"), Tone: menuToneSuccess, Wrap: true, Card: true},
	})
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.update.apply.confirm") {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.apply.cancelled"), Tone: menuToneMuted, Wrap: true, Card: true}})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	if ctx.Err() != nil {
		return
	}
	args := []string{"apply", "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	applyCode, raw := menuDispatchJSON(ctx, opts, cfg, "update", args)
	var report menuUpdateApplyReport
	if json.Unmarshal(raw, &report) != nil || report.SchemaVersion == 0 {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.error"), Tone: menuToneError, Card: true}})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	if report.Action == "recovery-required" {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.apply.recovery"), Tone: menuToneError, Wrap: true, Card: true}})
	} else if report.Action == "rolled-back" {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.apply.rollback"), Tone: menuToneWarning, Wrap: true, Card: true}})
	} else if applyCode != 0 || (report.Action != "applied" && report.Action != "up-to-date") {
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{{Text: i18n.T(cfg.lang, "menu.update.error"), Tone: menuToneError, Card: true}})
	} else {
		previous, currentVersion := strings.TrimSpace(report.PreviousVersion), strings.TrimSpace(report.NewVersion)
		if previous == "" {
			previous = i18n.T(cfg.lang, "menu.update.check.noVersion")
		}
		if currentVersion == "" {
			currentVersion = i18n.T(cfg.lang, "menu.unknown")
		}
		stateKey, tone := "menu.update.apply.upToDate", menuToneMuted
		if report.Action == "applied" {
			stateKey, tone = "menu.update.apply.applied", menuToneSuccess
		}
		menuRenderUpdateResult(opts, cfg, "menu.action.updateApply", []menuRow{
			{Text: i18n.T(cfg.lang, stateKey), Tone: tone, Wrap: true, Card: true},
			{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.update.apply.result"), sanitizeMenuText(previous), sanitizeMenuText(currentVersion)), Tone: menuToneMuted, Wrap: true, Card: true},
		})
	}
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuRenderUpdateResult(opts Options, cfg config, titleKey string, rows []menuRow) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	page := menuPage{
		Title:          i18n.T(cfg.lang, titleKey),
		Summary:        rows,
		Footer:         []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.back"), Tone: menuToneShortcut}},
		Prompt:         i18n.T(cfg.lang, "menu.prompt"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

// menuCertCleanup previews through the CLI, then requires an explicit default-No
// confirmation before the same CLI/deploy core applies its ownership-aware plan.
func menuCertCleanup(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	previewArgs := []string{"cert", "clear", "--dry-run", "--json", "--include-plan-sha256"}
	if cfg.root != "/" || host.InContainer() {
		previewArgs = append(previewArgs, "--container")
	}
	var previewOut, previewErr bytes.Buffer
	previewOpts := opts
	previewOpts.Out, previewOpts.Err = &previewOut, &previewErr
	previewCfg := cfg
	previewCfg.json = true
	if code := dispatch(ctx, previewOpts, previewCfg, "xray", previewArgs); code != 0 {
		if previewErr.Len() > 0 {
			fmt.Fprint(opts.Err, previewErr.String())
		}
		fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
		return
	}
	var report deploy.ClearCertsReport
	if err := json.Unmarshal(previewOut.Bytes(), &report); err != nil {
		fmt.Fprintf(opts.Err, "%s: %v\n", i18n.T(cfg.lang, "menu.unavailable"), err)
		return
	}
	if report.Missing {
		writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.certCleanup.none"), terminalColumns(opts))
		return
	}
	if report.PlanSHA256 == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	remove, keep := 0, 0
	for _, item := range report.Planned {
		if item.Action == "delete" {
			remove++
			writeWrapped(opts.Out, fmt.Sprintf(i18n.T(cfg.lang, "menu.certCleanup.removePath"), stripTerminalControls(item.Path)), terminalColumns(opts))
		} else {
			keep++
		}
	}
	writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.certCleanup.impact"), terminalColumns(opts))
	writeWrapped(opts.Out, fmt.Sprintf(i18n.T(cfg.lang, "menu.certCleanup.plan"), remove, keep), terminalColumns(opts))
	if remove == 0 {
		return
	}
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.certCleanup") {
		menuRenderCancelled(opts, cfg)
		return
	}
	if ctx.Err() != nil {
		fmt.Fprintln(opts.Out)
		return
	}
	applyArgs := []string{"cert", "clear", "--yes", "--json", "--expected-plan-sha256", report.PlanSHA256}
	if cfg.root != "/" || host.InContainer() {
		applyArgs = append(applyArgs, "--container")
	}
	var applyOut, applyErr bytes.Buffer
	applyOpts := opts
	applyOpts.Out, applyOpts.Err = &applyOut, &applyErr
	if code := dispatch(ctx, applyOpts, previewCfg, "xray", applyArgs); code != 0 {
		if applyErr.Len() > 0 {
			fmt.Fprint(opts.Err, applyErr.String())
		}
		fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
		return
	}
	var result deploy.ClearCertsReport
	if err := json.Unmarshal(applyOut.Bytes(), &result); err != nil {
		fmt.Fprintf(opts.Err, "%s: %v\n", i18n.T(cfg.lang, "menu.unavailable"), err)
		return
	}
	writeWrapped(opts.Out, fmt.Sprintf(i18n.T(cfg.lang, "menu.certCleanup.done"), len(result.Removed), len(result.Skipped)), terminalColumns(opts))
}

func menuUninstall(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) ([]string, bool) {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return nil, false
	}
	status, err := (&app.App{Paths: paths, Lang: cfg.lang}).Status(ctx)
	if err != nil {
		var stateErr *store.Error
		if errors.As(err, &stateErr) && stateErr.Kind == store.KindNotFound {
			fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.uninstall.notInstalled"))
		} else if status.Installed {
			fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.uninstall.impactUnavailable"))
			return nil, false
		} else {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		}
		return nil, false
	}
	if !status.Installed {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.uninstall.notInstalled"))
		return nil, false
	}
	impactKey := "menu.uninstall.impactSystem"
	if cfg.root != "/" {
		impactKey = "menu.uninstall.impactSandbox"
	}
	writeWrapped(opts.Out, i18n.T(cfg.lang, impactKey), terminalColumns(opts))
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.uninstall") {
		menuRenderCancelled(opts, cfg)
		return nil, false
	}
	args := []string{"--keep-nginx-conf"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	return args, true
}

func menuChangePort(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) ([]string, bool) {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return nil, false
	}
	view, err := (&app.App{Paths: paths, Lang: cfg.lang}).Inspect("")
	if err != nil || len(view.Inbounds) == 0 {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.port.unavailable"))
		return nil, false
	}
	writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.port.choose"), terminalColumns(opts))
	for choice, inbound := range view.Inbounds {
		fmt.Fprintf(opts.Out, "%s\n", fmt.Sprintf(i18n.T(cfg.lang, "menu.port.item"), choice+1,
			stripTerminalControls(inbound.Tag), stripTerminalControls(inbound.Protocol), stripTerminalControls(inbound.Port)))
	}
	indexRaw, ok := menuRead(ctx, scanner, opts, cfg, "menu.port.index")
	if !ok {
		return nil, false
	}
	choice := 1
	if indexRaw != "" {
		choice, err = strconv.Atoi(indexRaw)
	}
	if err != nil || choice < 1 || choice > len(view.Inbounds) {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return nil, false
	}
	inbound := &view.Inbounds[choice-1]
	portRaw, ok := menuRead(ctx, scanner, opts, cfg, "menu.port.new")
	if !ok {
		return nil, false
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) == inbound.Port {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return nil, false
	}
	validatorDefault := "/usr/local/bin/xray"
	if cfg.root != "/" {
		validatorDefault = cfg.root + "/usr/local/bin/xray"
	}
	validator, ok := readDefault(ctx, scanner, opts, cfg, "menu.prompt.validator", validatorDefault)
	if !ok || validator == "" {
		return nil, false
	}
	service := ""
	if cfg.root == "/" {
		service, ok = menuRead(ctx, scanner, opts, cfg, "menu.prompt.service")
		if !ok || service == "" {
			return nil, false
		}
	}
	impact := fmt.Sprintf(i18n.T(cfg.lang, "menu.port.impact"), choice,
		stripTerminalControls(inbound.Tag), stripTerminalControls(inbound.Protocol), stripTerminalControls(inbound.Port), port)
	writeWrapped(opts.Out, impact, terminalColumns(opts))
	writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.port.transaction"), terminalColumns(opts))
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.port") {
		menuRenderCancelled(opts, cfg)
		return nil, false
	}
	args := []string{"--sandbox", cfg.root, "--inbound", strconv.Itoa(inbound.Index), "--port", strconv.Itoa(port), "--validator", validator}
	if service != "" {
		args = append(args, "--service", service)
	}
	if cfg.root == "/" && host.InContainer() {
		args = append(args, "--container")
	}
	return args, true
}

func menuPublicPortChange(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	if data.PublicPort.State != menuDataKnown {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	portRaw, ok := menuRead(ctx, scanner, opts, cfg, "menu.publicPort.prompt")
	if !ok {
		return
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return
	}
	if strconv.Itoa(port) == data.PublicPort.Value {
		menuRenderPublicPortResult(opts, cfg, data.PublicPort.Value, data.PublicPort.Value, "NO_CHANGE")
		return
	}
	// A direct topology has no Nginx front: the client-facing port is the Xray
	// listener itself, so a public-port-only edit is a metadata no-op and would
	// leave clients pointing at a dead port. In that topology move the inbound
	// port together with the public port; keep them separate behind Nginx.
	direct := data.NginxService.State != menuDataKnown
	args := menuEditPortArgs(port, direct, "--dry-run", "--json")
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "xray", args)
	if code != 0 {
		// A rejected preview is still a result: keep the old port, name the
		// failing validation point when the core reported one, and leave the
		// user on a result page instead of a bare exit-code line.
		menuRenderPublicPortResult(opts, cfg, data.PublicPort.Value, strconv.Itoa(port), menuFailureStateWithStderr(raw, errRaw))
		return
	}
	var preview struct {
		DryRun    bool     `json:"dryRun"`
		NoChanges bool     `json:"noChanges"`
		Changed   []string `json:"changed"`
		Transport string   `json:"transport"`
	}
	if json.Unmarshal(raw, &preview) != nil || !preview.DryRun || (!preview.NoChanges && len(preview.Changed) == 0) {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	// config edit reports noChanges for public-port-only metadata commits even
	// when the public entry point changed. The changed fields are authoritative.
	if len(preview.Changed) == 0 {
		menuRenderPublicPortResult(opts, cfg, data.PublicPort.Value, data.PublicPort.Value, "NO_CHANGE")
		return
	}
	transport := strings.TrimSpace(preview.Transport)
	if transport == "" {
		transport = i18n.T(cfg.lang, "menu.unknown")
	}
	previewKey := "menu.publicPort.preview"
	if direct {
		previewKey = "menu.publicPort.preview.direct"
	}
	previewText := i18n.T(cfg.lang, previewKey, data.PublicPort.Value, strconv.Itoa(port), transport)
	page := menuPublicPortConfirmPage(cfg.lang, previewText, direct)
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return
	}
	if ctx.Err() != nil {
		fmt.Fprintln(opts.Out)
		return
	}
	applyArgs := menuEditPortArgs(port, direct, "--yes", "--json")
	if cfg.root != "/" || host.InContainer() {
		applyArgs = append(applyArgs, "--container")
	}
	code, raw, errRaw = menuDispatchJSONErr(ctx, opts, cfg, "xray", applyArgs)
	if code != 0 {
		menuRenderPublicPortResult(opts, cfg, data.PublicPort.Value, strconv.Itoa(port), menuFailureStateWithStderr(raw, errRaw))
		return
	}
	menuRenderPublicPortResult(opts, cfg, data.PublicPort.Value, strconv.Itoa(port), menuPublicPortApplyState(raw))
}

func menuEditPortArgs(port int, direct bool, extra ...string) []string {
	args := []string{"config", "edit", "--public-port", strconv.Itoa(port)}
	if direct {
		args = append(args, "--port", strconv.Itoa(port))
	}
	return append(args, extra...)
}

func menuPublicPortConfirmPage(lang, previewText string, direct bool) menuPage {
	noteKey := "menu.publicPort.note"
	if direct {
		noteKey = "menu.publicPort.note.direct"
	}
	return menuPage{
		Title: i18n.T(lang, "menu.action.publicPort"),
		Summary: []menuRow{
			{Text: previewText, Wrap: true, Card: true},
			{Text: i18n.T(lang, noteKey), Tone: menuToneMuted, Wrap: true, Card: true},
			{Text: i18n.T(lang, "menu.publicPort.confirm"), Tone: menuToneNormal, Wrap: true, Card: true},
			{Text: i18n.T(lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(lang, "menu.overflow"),
	}
}

// menuFailureState turns a core JSON failure report into the stable state string
// consumed by menuRenderPublicPortResult. Only the core's failurePoint enum is
// surfaced; unknown or non-JSON output falls back to a plain FAILED state.
func menuFailureState(raw []byte) string {
	state := "FAILED"
	var failed struct {
		FailurePoint string `json:"failurePoint"`
	}
	if json.Unmarshal(raw, &failed) == nil && failed.FailurePoint != "" {
		state += " · " + sanitizeMenuText(failed.FailurePoint)
	}
	return state
}

// menuFailureStateWithStderr keeps a failed result page explanatory. The core's
// JSON failurePoint wins; when the command exited before writing JSON - a
// rejected flag or a port the CLI refused to take - the captured stderr is the
// only real reason available, and a page that only says "nothing was committed"
// leaves the operator without a next step.
func menuFailureStateWithStderr(raw, errRaw []byte) string {
	state := menuFailureState(raw)
	if state != "FAILED" {
		return state
	}
	for _, line := range strings.Split(string(errRaw), "\n") {
		detail := strings.TrimSpace(sanitizeMenuText(line))
		if detail == "" {
			continue
		}
		return "FAILED · " + detail
	}
	return state
}

func menuPublicPortApplyState(raw []byte) string {
	var result struct {
		DryRun    bool     `json:"dryRun"`
		NoChanges bool     `json:"noChanges"`
		Changed   []string `json:"changed"`
		NewSHA256 string   `json:"newSha256"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return "UNKNOWN"
	}
	switch {
	case len(result.Changed) == 0 && result.NoChanges:
		return "NO_CHANGE"
	case !result.DryRun && (result.NewSHA256 != "" || menuHasChangedField(result.Changed, "public-port")):
		return "COMMITTED"
	default:
		return "UNKNOWN"
	}
}

func menuHasChangedField(fields []string, wanted string) bool {
	for _, field := range fields {
		if field == wanted {
			return true
		}
	}
	return false
}

func menuDispatchJSON(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte) {
	var stdout, stderr bytes.Buffer
	privateOpts := opts
	privateOpts.Out, privateOpts.Err = &stdout, &stderr
	jsonCfg := cfg
	jsonCfg.json = true
	code := dispatch(ctx, privateOpts, jsonCfg, cmd, args)
	return code, stdout.Bytes()
}

func menuRenderPublicPortResult(opts Options, cfg config, oldPort, newPort, state string) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	upper := strings.ToUpper(state)
	rows := make([]menuRow, 0, 5)
	switch {
	case strings.Contains(upper, "COMMITTED"):
		if oldPort != "" && newPort != "" && oldPort != newPort {
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.change"), oldPort, newPort), Tone: menuToneMuted, Card: true})
		}
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.committed"), Tone: menuToneWarning, Card: true, Wrap: true},
			menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.result.verify.config"), Tone: menuToneSuccess, Card: true, Wrap: true},
			menuRow{Text: "! " + i18n.T(cfg.lang, "menu.result.verify.client"), Tone: menuToneWarning, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.next"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
	case strings.Contains(upper, "ROLLED_BACK"):
		if oldPort != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.summary.publicPort", oldPort), Tone: menuToneMuted, Card: true})
		}
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, "menu.result.state.rolledBack"), Tone: menuToneError, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneMuted, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.failedNext"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
	case strings.Contains(upper, "FAILED"):
		detail := strings.TrimSpace(strings.TrimPrefix(state, "FAILED · "))
		if oldPort != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.summary.publicPort", oldPort), Tone: menuToneMuted, Card: true})
		}
		if detail != "" && detail != "FAILED" {
			rows = append(rows,
				menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.failed"), sanitizeMenuText(detail)), Tone: menuToneError, Card: true, Wrap: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneMuted, Card: true, Wrap: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.failedNext"), Tone: menuToneMuted, Card: true, Wrap: true},
			)
		} else {
			rows = append(rows,
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneError, Card: true, Wrap: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.failedNext"), Tone: menuToneMuted, Card: true, Wrap: true},
			)
		}
	case strings.Contains(upper, "RECOVERY"), strings.Contains(upper, "PARTIAL"):
		if oldPort != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.summary.publicPort", oldPort), Tone: menuToneMuted, Card: true})
		}
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneWarning, Card: true, Wrap: true})
	case strings.Contains(upper, "NO_CHANGE"):
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.result.noChange"), Tone: menuToneMuted, Card: true, Wrap: true})
	default:
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	page := menuPage{
		Title:          i18n.T(cfg.lang, "menu.action.publicPort"),
		Summary:        rows,
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.port.result.return"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func newMenuUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func menuRead(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, key string) (string, bool) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	page := menuPage{
		Summary:        []menuRow{{Text: i18n.T(cfg.lang, key), Tone: menuToneNormal, Wrap: true, Card: true}},
		Footer:         []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
	writeMenuPrompt(opts.Out, caps, "")
	line, ok := menuReadLine(ctx, scanner, opts, caps)
	if !ok {
		return "", false
	}
	value := stripTerminalControls(strings.TrimSpace(line))
	if value == "0" {
		menuRenderCancelled(opts, cfg)
		return "", false
	}
	return value, true
}

func dispatchMenuCommand(ctx context.Context, opts Options, cfg config, cmd string, args []string) {
	if code := dispatch(ctx, opts, cfg, cmd, args); code != 0 {
		fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
	}
}

// menuBackupCreate keeps the CLI backup implementation as the single business
// core while presenting its typed JSON report as a product result page.
func menuBackupCreate(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.backup") {
		menuRenderCancelled(opts, cfg)
		return
	}
	if ctx.Err() != nil {
		return
	}
	args := []string{"create", "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	var out, errOut bytes.Buffer
	commandOpts := opts
	commandOpts.Out, commandOpts.Err = &out, &errOut
	code := dispatch(ctx, commandOpts, cfg, "backup", args)
	if code != 0 {
		message := strings.TrimSpace(errOut.String())
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.backup.result.failed"), Tone: menuToneError, Card: true}}
		if message != "" {
			rows = append(rows, menuRow{Text: sanitizeMenuText(message), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		menuRenderUpdateResult(opts, cfg, "menu.action.backupCreate", rows)
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	var report struct {
		Archive       string `json:"archive"`
		ArchiveSHA256 string `json:"archiveSha256"`
		Bytes         int64  `json:"bytes"`
		Files         int    `json:"files"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		menuRenderUpdateResult(opts, cfg, "menu.action.backupCreate", []menuRow{
			{Text: i18n.T(cfg.lang, "menu.backup.result.failed"), Tone: menuToneError, Card: true},
			{Text: i18n.T(cfg.lang, "menu.backup.result.invalidReport"), Tone: menuToneMuted, Wrap: true, Card: true},
		})
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	menuRenderUpdateResult(opts, cfg, "menu.action.backupCreate", []menuRow{
		{Text: i18n.T(cfg.lang, "menu.backup.result.created"), Tone: menuToneHealthy, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.backup.result.files"), report.Files, report.Bytes), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.backup.result.archive"), sanitizeMenuText(report.Archive)), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.backup.result.sha256"), report.ArchiveSHA256), Tone: menuToneMuted, Wrap: true, Card: true},
	})
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuBackupRestore(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) ([]string, bool) {
	writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.restore.archivePrompt"), terminalColumns(opts))
	fmt.Fprintf(opts.Out, "%s ", menuPromptCursor(opts))
	line, ok := menuReadLine(ctx, scanner, opts, detectMenuTerminalCaps(opts.In, opts.Out))
	if !ok {
		return nil, false
	}
	archive := stripTerminalControls(strings.TrimSpace(line))
	if archive == "0" {
		menuRenderCancelled(opts, cfg)
		return nil, false
	}
	if archive == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return nil, false
	}

	previewArgs := []string{"restore", "--archive", archive, "--dry-run"}
	if cfg.root != "/" || host.InContainer() {
		previewArgs = append(previewArgs, "--container")
	}
	writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.restore.preview"), terminalColumns(opts))
	if code := dispatch(ctx, opts, cfg, "backup", previewArgs); code != 0 {
		fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
		return nil, false
	}
	impactKey := "menu.restore.impactSystem"
	if cfg.root != "/" {
		impactKey = "menu.restore.impactSandbox"
	}
	writeWrapped(opts.Out, i18n.T(cfg.lang, impactKey), terminalColumns(opts))
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.restore") {
		menuRenderCancelled(opts, cfg)
		return nil, false
	}

	args := []string{"--archive", archive}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	return args, true
}

func renderHome(opts Options, cfg config) {
	renderHomeData(opts, cfg, readMenuDailyData(context.Background(), cfg.root, cfg.lang))
}

func renderHomeData(opts Options, cfg config, data menuDailyData) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1) // Leave one visible row for the live prompt.
	switch {
	case data.Legacy.State == menuDataKnown:
		renderHomeLegacy(opts, cfg, caps, data)
	case data.Installation.State == menuDataNotInstalled:
		renderHomeNotInstalled(opts, cfg, caps)
	case menuRoleIsRelay(data):
		renderHomeRelay(opts, cfg, caps, data)
	default:
		renderHomeInstalled(opts, cfg, caps, data)
	}
}

// renderHomeInstalled keeps the established healthy-home summary and adds one
// concrete recovery hint when a managed service is known to be stopped.
func renderHomeInstalled(opts Options, cfg config, caps menuTerminalCaps, data menuDailyData) {
	page := menuPage{
		Title:          menuHomeTitle(cfg.lang, caps.Columns, "menu.title", false),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.exit"),
	}
	statusCard := []menuRow{menuStatusRow(cfg.lang, data)}
	statusCard[0].Card = true
	statusCard[0].Wrap = true
	var serviceRows, summaryRows []menuRow
	if data.Installation.State == menuDataKnown && data.Installation.Value {
		// Keep each service state on its own row so a running and a stopped
		// service keep distinct semantic colors instead of one flattened tone.
		serviceRows = []menuRow{
			menuServiceRow(cfg.lang, "menu.xray", data.XrayService),
			menuServiceRow(cfg.lang, "menu.nginx", data.NginxService),
		}
		hasProtocol := false
		if protocol := menuProtocolText(data); protocol != "" {
			hasProtocol = true
			if data.PublicPort.State == menuDataKnown {
				summaryRows = append(summaryRows, menuSummaryPair(
					menuRow{Text: protocol},
					menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.publicPort"), data.PublicPort.Value)},
					caps.Columns)...)
			} else {
				summaryRows = append(summaryRows, menuRow{Text: protocol})
			}
		}
		if !hasProtocol && data.PublicPort.State == menuDataKnown {
			summaryRows = append(summaryRows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.publicPort"), data.PublicPort.Value)})
		}
		usersRow, hasUsers := menuRow{}, false
		if count, ok := menuKnownUserCount(data); ok {
			usersRow = menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), count)}
			hasUsers = true
		}
		certRow, hasCert := menuCertificateRow(cfg.lang, data)
		switch {
		case hasUsers && hasCert:
			summaryRows = append(summaryRows, menuSummaryPair(usersRow, certRow, caps.Columns)...)
		case hasUsers:
			summaryRows = append(summaryRows, usersRow)
		case hasCert:
			summaryRows = append(summaryRows, certRow)
		}
	}
	page.Summary = append(page.Summary, statusCard...)
	// The layered reference puts live service health next to the connection and
	// account summary on wide terminals, and keeps one dense card when the
	// localized copy cannot fit two aligned columns.
	if columns, ok := menuSummaryColumns(serviceRows, summaryRows, caps.Columns); ok {
		for i := range columns {
			columns[i].Card = true
		}
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: columns})
	} else {
		stacked := append(append([]menuRow{}, serviceRows...), summaryRows...)
		for i := range stacked {
			stacked[i].Card = true
			statusCard = append(statusCard, stacked[i])
		}
		page.Summary = page.Summary[:0]
		page.Summary = append(page.Summary, statusCard...)
	}
	if advice, ok := menuHomeAdvice(cfg.lang, data); ok {
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: advice})
	}
	page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: menuCategoryRows(cfg.lang, nil)})
	page.Prompt = ""
	renderTerminalMenuPage(opts.Out, caps, page)
}

// renderHomeNotInstalled mirrors the design's first-run page: no managed
// installation, I/R/M/D actions that do not reuse the installed numeric routes.
func renderHomeNotInstalled(opts Options, cfg config, caps menuTerminalCaps) {
	page := menuPage{
		Title:          menuHomeLabel(cfg.lang, "menu.home.title.new"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.exit"),
		Summary: []menuRow{
			{Text: "○ " + i18n.T(cfg.lang, "menu.home.status.uninstalled"), Tone: menuToneWarning, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.home.uninstalledHint"), Tone: menuToneMuted, Wrap: true, Card: true},
		},
		Sections: []menuSection{
			{SeparatorBefore: true, Rows: []menuRow{
				{Text: "I  " + i18n.T(cfg.lang, "menu.home.installProxy"), Tone: menuToneAction},
				{Text: "R  " + i18n.T(cfg.lang, "menu.home.installRelay"), Tone: menuToneAction},
				{Text: "M  " + i18n.T(cfg.lang, "menu.home.migrationAudit"), Tone: menuToneAction},
				{Text: "D  " + i18n.T(cfg.lang, "menu.home.doctor"), Tone: menuToneAction},
			}},
		},
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

// renderHomeLegacy is the read-only legacy discovery page. It never takes over
// an existing install; M opens the audit, B creates a backup and D checks the
// current services through their existing commands.
func renderHomeLegacy(opts Options, cfg config, caps menuTerminalCaps, data menuDailyData) {
	summary := []menuRow{
		{Text: "! " + i18n.T(cfg.lang, "menu.home.legacyDetected"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.home.legacyHint"), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	if data.Legacy.State == menuDataKnown {
		if version := strings.TrimSpace(sanitizeMenuText(data.Legacy.Value.Version)); version != "" {
			summary = append(summary, menuRow{Text: "Bash " + version, Tone: menuToneMuted, Card: true})
		}
	}
	page := menuPage{
		Title:          menuHomeLabel(cfg.lang, "menu.home.title.legacy"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.exit"),
		Summary:        summary,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "M  " + i18n.T(cfg.lang, "menu.home.legacyPlan"), Tone: menuToneAction},
			{Text: "B  " + i18n.T(cfg.lang, "menu.home.legacyBackup"), Tone: menuToneAction},
			{Text: "D  " + i18n.T(cfg.lang, "menu.home.legacyCheck"), Tone: menuToneAction},
		}}},
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

// renderHomeRelay states the relay role plainly and keeps stable numbering while
// marking user management as not applicable instead of hiding a whole category.
func renderHomeRelay(opts Options, cfg config, caps menuTerminalCaps, data menuDailyData) {
	page := menuPage{
		Title:          menuHomeTitle(cfg.lang, caps.Columns, "menu.home.title.relay", true),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.exit"),
	}
	card := []menuRow{menuServiceRow(cfg.lang, "menu.nginx", data.NginxService)}
	if data.Relay.State == menuDataKnown {
		card = append(card,
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.home.relayListen"), data.Relay.Value.Listener), Tone: menuToneMuted, Wrap: true},
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.home.relayTarget"), data.Relay.Value.Backend), Tone: menuToneMuted, Wrap: true},
		)
	} else {
		tone := menuToneMuted
		if data.Relay.State == menuDataError {
			tone = menuToneWarning
		}
		card = append(card, menuRow{Text: i18n.T(cfg.lang, "menu.home.relayConfigMissing"), Tone: tone, Wrap: true})
	}
	// Forwarding is only healthy when a real client verified it. A stopped local
	// Nginx is a known outage; everything else stays explicitly unverified.
	if data.Forwarding.State == menuDataKnown && !data.Forwarding.Value {
		card = append(card, menuRow{Text: i18n.T(cfg.lang, "menu.home.relayForwardStopped"), Tone: menuToneError, Wrap: true})
	} else {
		card = append(card, menuRow{Text: i18n.T(cfg.lang, "menu.home.relayForwardUnverified"), Tone: menuToneWarning, Wrap: true})
	}
	port := i18n.T(cfg.lang, "menu.unknown")
	if data.PublicPort.State == menuDataKnown {
		port = data.PublicPort.Value
	}
	card = append(card,
		menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.home.relayPort"), port), Tone: menuToneMuted},
		menuRow{Text: i18n.T(cfg.lang, "menu.home.relayNoXray"), Tone: menuToneMuted, Wrap: true},
	)
	for i := range card {
		card[i].Card = true
	}
	page.Summary = append(page.Summary, card...)
	disabled := map[string]bool{"2": true}
	page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: menuCategoryRows(cfg.lang, disabled)})
	renderTerminalMenuPage(opts.Out, caps, page)
}

// menuHomeTitle keeps the product version in the title region without spending
// a separate status row. At compact widths, use the short product name so the
// title remains within the terminal while status and navigation stay visible.
func menuHomeTitle(lang string, columns int, titleKey string, relay bool) string {
	if columns <= 48 {
		compact := "Idleleo "
		if relay {
			compact += "relay "
		}
		compact += Version
		if displayColumns(compact) <= columns {
			return compact
		}
	}
	return menuHomeLabel(lang, titleKey) + "  " + Version
}

func menuHomeLabel(lang, titleKey string) string {
	label := i18n.T(lang, titleKey)
	if strings.HasPrefix(strings.TrimSpace(label), "Idleleo") {
		return label
	}
	return "Idleleo / " + label
}

// menuCategoryRows renders the stable seven-category navigation. When a
// category is disabled it keeps its number and label with a Not applicable
// marker so the navigation does not change shape between roles.
func menuCategoryRows(lang string, disabled map[string]bool) []menuRow {
	rows := make([]menuRow, 0, len(menuCategories))
	for _, id := range menuCategories {
		label := id + "  " + i18n.T(lang, "menu.category."+id)
		tone := menuToneAction
		if disabled[id] {
			label += " (" + i18n.T(lang, "menu.notApplicable") + ")"
			tone = menuToneMuted
		}
		rows = append(rows, menuRow{Text: label, ASCIIText: label, Tone: tone})
	}
	return rows
}

// menuProtocolText renders the security and transport facts that the design
// home shows as one line (for example "Reality + xhttp"). It returns "" when
// neither fact has been read, so an unknown state is not invented.
func menuProtocolText(data menuDailyData) string {
	tls, transport := "", ""
	if data.TLS.State == menuDataKnown {
		tls = data.TLS.Value
	}
	if data.Transport.State == menuDataKnown {
		transport = data.Transport.Value
	}
	switch {
	case tls != "" && transport != "":
		return tls + " + " + transport
	case tls != "":
		return tls
	case transport != "":
		return transport
	}
	return ""
}

// menuCertificateRow distinguishes applicable lifetime, not-applicable modes,
// and unreadable/unknown states rather than collapsing them into one value.
func menuCertificateRow(lang string, data menuDailyData) (menuRow, bool) {
	switch data.Certificate.State {
	case menuDataKnown:
		info := data.Certificate.Value
		switch {
		case info.Missing:
			return menuRow{Text: i18n.T(lang, "menu.summary.certMissing"), Tone: menuToneWarning}, true
		case info.Expired:
			return menuRow{Text: i18n.T(lang, "menu.summary.certExpired"), Tone: menuToneError}, true
		case info.UserManaged:
			return menuRow{Text: fmt.Sprintf(i18n.T(lang, "menu.summary.certUserManaged"), info.RemainingDays), Tone: menuToneMuted}, true
		case info.Due:
			return menuRow{Text: fmt.Sprintf(i18n.T(lang, "menu.summary.certDays"), info.RemainingDays), Tone: menuToneWarning}, true
		default:
			return menuRow{Text: fmt.Sprintf(i18n.T(lang, "menu.summary.certDays"), info.RemainingDays), Tone: menuToneNormal}, true
		}
	case menuDataNotApplicable:
		return menuRow{Text: i18n.T(lang, "menu.summary.certNotApplicable"), Tone: menuToneMuted}, true
	default:
		return menuRow{Text: i18n.T(lang, "menu.summary.certUnknown"), Tone: menuToneWarning}, true
	}
}

// menuHomeAdvice yields at most one actionable suggestion. Service outage wins
// over a residual transaction, which wins over a certificate that needs
// attention; unknown facts never produce a fabricated fault.
func menuHomeAdvice(lang string, data menuDailyData) ([]menuRow, bool) {
	if data.Installation.State != menuDataKnown || !data.Installation.Value {
		return nil, false
	}
	if menuServiceStopped(data.XrayService) {
		return []menuRow{
			{Text: i18n.T(lang, "menu.home.faultAdvice"), Tone: menuToneWarning, Wrap: true},
			{Text: "D  " + i18n.T(lang, "menu.home.runDiagnostics"), Tone: menuToneAction},
		}, true
	}
	if data.PendingTxn.State == menuDataKnown {
		return []menuRow{
			{Text: i18n.T(lang, "menu.home.txnAdvice"), Tone: menuToneWarning, Wrap: true},
			{Text: "D  " + i18n.T(lang, "menu.home.runDiagnostics"), Tone: menuToneAction},
		}, true
	}
	if data.Certificate.State == menuDataKnown {
		info := data.Certificate.Value
		switch {
		case info.Missing:
			return []menuRow{
				{Text: i18n.T(lang, "menu.home.certMissingAdvice"), Tone: menuToneWarning, Wrap: true},
				{Text: "4  " + i18n.T(lang, "menu.category.4"), Tone: menuToneAction},
			}, true
		case info.Expired || info.Due:
			return []menuRow{
				{Text: i18n.T(lang, "menu.home.certDueAdvice"), Tone: menuToneWarning, Wrap: true},
				{Text: "4  " + i18n.T(lang, "menu.category.4"), Tone: menuToneAction},
			}, true
		}
	}
	return nil, false
}

func menuServiceStopped(value menuDataValue[string]) bool {
	if value.State != menuDataKnown {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(value.Value)) {
	case "failed", "inactive":
		return true
	}
	return false
}

func menuRoleIsRelay(data menuDailyData) bool {
	return data.Role.State == menuDataKnown && strings.EqualFold(data.Role.Value, "relay")
}

// menuRenderInstallGuidance is an explicit, read-only block: the menu does not
// implement a second installer. It points at the controlled CLI entry whose
// preflight, backup and rollback contracts already exist.
func menuRenderInstallGuidance(opts Options, cfg config, role string) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	titleKey, hintKey := "menu.home.installProxy", "menu.home.installHint"
	if role == "relay" {
		titleKey, hintKey = "menu.home.installRelay", "menu.home.relayInstallHint"
	}
	page := menuPage{
		Title: i18n.T(cfg.lang, titleKey),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.home.installBlocked"), Tone: menuToneWarning, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, hintKey), Tone: menuToneMuted, Wrap: true, Card: true},
		},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuSummaryPair(a, b menuRow, width int) []menuRow {
	combined := a.Text + "  ·  " + b.Text
	if displayColumns(combined)+4 <= width {
		return []menuRow{{Text: combined, Card: true}}
	}
	return []menuRow{a, b}
}

// menuSummaryColumns renders live service health and the connection summary as
// two aligned columns inside one local card, which is how the wide reference
// lays the home page out. It reports false when the localized copy cannot fit
// both columns; callers then keep the compact stacked card instead of wrapping
// a column in half.
func menuSummaryColumns(left, right []menuRow, width int) ([]menuRow, bool) {
	if len(left) == 0 || len(right) == 0 {
		return nil, false
	}
	leftWidth := 0
	for _, row := range left {
		leftWidth = max(leftWidth, displayColumns(row.Text))
	}
	rightWidth := 0
	for _, row := range right {
		rightWidth = max(rightWidth, displayColumns(row.Text))
	}
	// " │ " costs three columns and the card style adds two padding columns on
	// each side, so the two columns must fit inside width-7 to stay unstyled
	// on a narrow terminal.
	if leftWidth+rightWidth+7 > width {
		return nil, false
	}
	count := max(len(left), len(right))
	rows := make([]menuRow, 0, count)
	for i := 0; i < count; i++ {
		leftText, rightText := "", ""
		tone := menuToneMuted
		if i < len(left) {
			leftText = left[i].Text
			tone = left[i].Tone
		}
		if i < len(right) {
			rightText = right[i].Text
		}
		pad := strings.Repeat(" ", max(0, leftWidth-displayColumns(leftText)))
		if rightText == "" {
			rows = append(rows, menuRow{Text: leftText, Tone: tone, Card: true})
			continue
		}
		if leftText == "" {
			pad = strings.Repeat(" ", leftWidth)
		}
		rows = append(rows, menuRow{Text: leftText + pad + " │ " + rightText, Tone: tone, Card: true})
	}
	return rows, true
}

func menuStatusRow(lang string, data menuDailyData) menuRow {
	label := i18n.T(lang, "menu.state")
	switch data.Installation.State {
	case menuDataNotInstalled:
		return menuRow{Text: label + ": " + i18n.T(lang, "menu.uninstalled"), Tone: menuToneWarning}
	case menuDataKnown:
		if data.Installation.Value {
			return menuRow{Text: "● " + label + ": " + i18n.T(lang, "menu.installed"), ASCIIText: "* " + label + ": " + i18n.T(lang, "menu.installed"), Tone: menuToneHealthy}
		}
	case menuDataError, menuDataAmbiguous:
		return menuRow{Text: label + ": " + i18n.T(lang, "menu.unavailable"), Tone: menuToneError}
	}
	return menuRow{Text: label + ": " + i18n.T(lang, "menu.unknown"), Tone: menuToneWarning}
}

func menuServiceRow(lang, labelKey string, value menuDataValue[string]) menuRow {
	label := i18n.T(lang, labelKey)
	switch value.State {
	case menuDataKnown:
		state := localizedServiceState(lang, value.Value)
		tone := menuToneWarning
		if strings.EqualFold(value.Value, "running") || strings.EqualFold(value.Value, "active") {
			tone = menuToneHealthy
		}
		text, ascii := label+": "+state, label+": "+state
		if tone == menuToneHealthy {
			text, ascii = "● "+text, "* "+ascii
		}
		return menuRow{Text: text, ASCIIText: ascii, Tone: tone}
	case menuDataNotApplicable:
		return menuRow{Text: label + ": " + i18n.T(lang, "menu.notApplicable"), Tone: menuToneMuted}
	case menuDataError:
		return menuRow{Text: label + ": " + i18n.T(lang, "menu.unavailable"), Tone: menuToneError}
	default:
		return menuRow{Text: label + ": " + i18n.T(lang, "menu.unknown"), Tone: menuToneWarning}
	}
}

func menuKnownUserCount(data menuDailyData) (int, bool) {
	if data.Inbounds.State != menuDataKnown {
		return 0, false
	}
	total := 0
	for _, inbound := range data.Inbounds.Value {
		if inbound.UserCount.State == menuDataNotApplicable {
			continue
		}
		if inbound.UserCount.State != menuDataKnown {
			return 0, false
		}
		total += inbound.UserCount.Value
	}
	return total, true
}

func renderStatusOverview(opts Options, cfg config) {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		fmt.Fprintf(opts.Out, "%s: %s\n", i18n.T(cfg.lang, "menu.state"), i18n.T(cfg.lang, "menu.unknown"))
		return
	}
	status, err := (&app.App{Paths: paths, Lang: cfg.lang}).Status(context.Background())
	if err != nil {
		var stateErr *store.Error
		if errors.As(err, &stateErr) && stateErr.Kind == store.KindNotFound {
			fmt.Fprintf(opts.Out, "%s: %s\n", i18n.T(cfg.lang, "menu.state"), i18n.T(cfg.lang, "menu.uninstalled"))
			renderUninstalledRecommendation(opts, cfg)
		} else {
			fmt.Fprintf(opts.Out, "%s: %s · %s\n", i18n.T(cfg.lang, "menu.state"), i18n.T(cfg.lang, "menu.unknown"), i18n.T(cfg.lang, "menu.unavailable"))
		}
		return
	}
	if !status.Installed {
		fmt.Fprintf(opts.Out, "%s: %s\n", i18n.T(cfg.lang, "menu.state"), i18n.T(cfg.lang, "menu.uninstalled"))
		renderUninstalledRecommendation(opts, cfg)
		return
	}
	writeWrapped(opts.Out, fmt.Sprintf("%s: %s    %s: %s", i18n.T(cfg.lang, "menu.xray"), localizedServiceState(cfg.lang, status.Service.Xray), i18n.T(cfg.lang, "menu.nginx"), localizedServiceState(cfg.lang, status.Service.Nginx)), terminalColumns(opts))
	writeWrapped(opts.Out, fmt.Sprintf("%s: %s    %s: %s", i18n.T(cfg.lang, "menu.role"), status.Role, i18n.T(cfg.lang, "menu.transport"), status.Transport), terminalColumns(opts))
	if len(status.Drift) > 0 || !status.Config.MatchesMetadata {
		fmt.Fprintf(opts.Out, "%s\n", menuStyle(menuColor(opts), "33", i18n.T(cfg.lang, "menu.drift")))
	}
	if len(status.Alerts) > 0 || status.AlertsUnreadable {
		fmt.Fprintf(opts.Out, "%s\n", menuStyle(menuColor(opts), "33", i18n.T(cfg.lang, "menu.alert")))
	}
}

func renderUninstalledRecommendation(opts Options, cfg config) {
	writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.recommend.uninstalled"), terminalColumns(opts))
}

func localizedServiceState(lang, state string) string {
	key := "state." + strings.ToLower(state)
	text := i18n.T(lang, key)
	if text == key {
		return strings.ToLower(state)
	}
	return text
}

func renderCategory(opts Options, cfg config, id string) {
	renderCategoryData(opts, cfg, id, readMenuDailyData(context.Background(), cfg.root, cfg.lang))
}

func renderCategoryData(opts Options, cfg config, id string, data menuDailyData) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1) // Leave one visible row for the live prompt.
	rows := make([]menuRow, 0, len(menuActions[id]))
	anyUnavailable := false
	needsSelection := false
	needsCheck := false
	for i, action := range menuActions[id] {
		line := fmt.Sprintf("%d  %s", i+1, i18n.T(cfg.lang, action.key))
		state := menuActionState(data, action)
		if state == menuDataAmbiguous {
			line += "  [?]"
			needsSelection = true
			rows = append(rows, menuRow{Text: line, Tone: menuToneWarning})
		} else if !menuActionApplicable(data, action) {
			if state == menuDataNotApplicable || state == menuDataNotInstalled {
				line += "  [x]"
				anyUnavailable = true
			} else {
				line += "  [!]"
				needsCheck = true
			}
			rows = append(rows, menuRow{Text: line, Tone: menuToneMuted})
		} else {
			rows = append(rows, menuRow{Text: line, Tone: menuToneAction})
		}
	}
	var footer []menuRow
	if anyUnavailable {
		footer = append([]menuRow{{Text: "[x] " + i18n.T(cfg.lang, "menu.notApplicable"), Tone: menuToneMuted, Wrap: true}}, footer...)
	}
	if needsSelection {
		footer = append([]menuRow{{Text: "[?] " + i18n.T(cfg.lang, "menu.inbound.select"), Tone: menuToneMuted, Wrap: true}}, footer...)
	}
	if needsCheck {
		footer = append([]menuRow{{Text: "[!] " + i18n.T(cfg.lang, "menu.unavailable"), Tone: menuToneMuted, Wrap: true}}, footer...)
	}
	footer = append(footer, menuShortcutRows(cfg.lang, caps, "0", "menu.back")...)
	pageLabel := "menu.category." + id
	breadcrumb := i18n.T(cfg.lang, "menu.breadcrumb") + " › " + i18n.T(cfg.lang, pageLabel)
	if strings.HasPrefix(id, "6-") {
		pageLabel = menuMaintenanceGroupKey(id)
		breadcrumb = i18n.T(cfg.lang, "menu.breadcrumb") + " › " + i18n.T(cfg.lang, "menu.category.6") + " › " + i18n.T(cfg.lang, pageLabel)
	}
	page := menuPage{
		Breadcrumb:     breadcrumb,
		Sections:       []menuSection{{SeparatorBefore: true, Rows: rows}},
		Footer:         footer,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuMaintenanceGroupKey(id string) string {
	switch id {
	case "6-updates":
		return "menu.group.updates"
	case "6-components":
		return "menu.group.componentsGeoData"
	case "6-backups":
		return "menu.group.backupRestore"
	case "6-migration":
		return "menu.group.migrationRepair"
	default:
		return "menu.category.6"
	}
}

func menuActionApplicable(data menuDailyData, action menuChoice) bool {
	state := menuActionState(data, action)
	return state == menuDataKnown || state == menuDataAmbiguous
}

func menuActionState(data menuDailyData, action menuChoice) menuDataState {
	switch action.mode {
	case "submenu", "language", "speedtest", "update-status", "update-check", "update-apply", "backup-restore", "geodata-status", "cert-status", "cert-cleanup":
		return menuDataKnown
	case "logs-follow":
		return menuInstalledManagerState(data)
	case "local-xray-config", "balance", "traffic-sample":
		return menuLocalXrayConfigState(data)
	case "users", "add-user", "remove-user":
		if data.Tasks == nil {
			return menuDataUnknown
		}
		return menuTaskState(data, menuTaskID(action.mode))
	case "share":
		if data.Tasks == nil {
			return menuDataUnknown
		}
		return menuTaskState(data, menuTaskID(action.mode))
	case "public-port":
		if data.Tasks == nil {
			return menuDataUnknown
		}
		return menuTaskState(data, menuTaskPublicPort)
	case "uninstall":
		return menuInstalledManagerState(data)
	case "backup-create":
		return menuInstalledManagerState(data)
	}
	switch strings.TrimSpace(action.cmd) {
	case "status", "ops summary", "doctor", "stats", "service status", "rill status", "help", "version",
		"update status", "update check", "schedule status", "repair --dry-run", "bridge status", "bridge audit",
		"net firewall status", "tcp status", "fail2ban status", "xray cert status", "xray cert clear", "xray logs show":
		// These routes are read-only and can provide useful state before a local
		// Xray installation exists. Their command results remain authoritative.
		return menuDataKnown
	default:
		// Unknown command routes must not be rendered as available. The bounded
		// menu snapshot only authorizes installation-bound entries when it has
		// positively observed managed installation metadata.
		return menuInstalledManagerState(data)
	}
}

func menuInstalledManagerState(data menuDailyData) menuDataState {
	if data.Installation.State != menuDataKnown {
		if data.Installation.State == "" {
			return menuDataUnknown
		}
		return data.Installation.State
	}
	if !data.Installation.Value {
		return menuDataNotInstalled
	}
	return menuDataKnown
}

func menuLocalXrayConfigState(data menuDailyData) menuDataState {
	if data.Installation.State != menuDataKnown {
		return data.Installation.State
	}
	if !data.Installation.Value {
		return menuDataNotInstalled
	}
	if data.Role.State != menuDataKnown {
		return data.Role.State
	}
	if strings.EqualFold(data.Role.Value, "relay") {
		return menuDataNotApplicable
	}
	return data.Inbounds.State
}

func menuTaskID(mode string) string {
	switch mode {
	case "users":
		return menuTaskUsersList
	case "add-user":
		return menuTaskUsersAdd
	case "remove-user":
		return menuTaskUsersRemove
	case "share":
		return menuTaskShare
	default:
		return ""
	}
}

func menuTaskState(data menuDailyData, id string) menuDataState {
	for _, task := range data.Tasks {
		if task.ID == id {
			return task.State
		}
	}
	return menuDataUnknown
}

func menuSelectInbound(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) (int, bool) {
	if data.Inbounds.State != menuDataKnown {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return 0, false
	}
	candidates := make([]menuDailyInbound, 0, len(data.Inbounds.Value))
	for _, inbound := range data.Inbounds.Value {
		if strings.EqualFold(inbound.Protocol, "vless") {
			candidates = append(candidates, inbound)
		}
	}
	if len(candidates) == 0 {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.notApplicable"))
		return 0, false
	}
	if len(candidates) == 1 {
		return candidates[0].Index, true
	}
	choices := make([]menuRow, 0, len(candidates))
	for i, inbound := range candidates {
		label := inbound.Protocol
		if inbound.Network != "" {
			label += " · " + inbound.Network
		}
		if inbound.Port != "" {
			label += " · " + inbound.Port
		}
		choices = append(choices, menuRow{Text: fmt.Sprintf("%d  %s", i+1, label)})
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	title, prompt := i18n.T(cfg.lang, "menu.inbound.select"), i18n.T(cfg.lang, "menu.inbound.prompt")
	menuRenderSelection(opts, cfg, caps, title, prompt, choices)
	for {
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return 0, false
		}
		choice := strings.TrimSpace(line)
		if choice == "0" {
			menuRenderCancelled(opts, cfg)
			return 0, false
		}
		selected, err := strconv.Atoi(choice)
		if err == nil && selected >= 1 && selected <= len(candidates) {
			return candidates[selected-1].Index, true
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		writeMenuPrompt(opts.Out, caps, prompt)
	}
}

func menuRenderSelection(opts Options, cfg config, caps menuTerminalCaps, title, prompt string, choices []menuRow) {
	page := menuPage{
		Title:          title,
		Sections:       []menuSection{{SeparatorBefore: true, Rows: choices}},
		Footer:         []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
	writeMenuPrompt(opts.Out, caps, prompt)
}

// menuInboundUsers returns the users of one inbound snapshot, or ok=false when
// the snapshot does not prove a readable user list.
func menuInboundUsers(data menuDailyData, inboundIndex int) ([]menuDailyUser, bool) {
	if data.Inbounds.State != menuDataKnown {
		return nil, false
	}
	for i := range data.Inbounds.Value {
		inbound := data.Inbounds.Value[i]
		if inbound.Index == inboundIndex {
			if inbound.Users.State != menuDataKnown {
				return nil, false
			}
			return inbound.Users.Value, true
		}
	}
	return nil, false
}

// menuUsersPage is the interactive users task page. It keeps the object list,
// the A/S/U/R task bar and a single 0 Back footer on one screen, and it never
// writes unless an explicit action and confirmation both succeed.
func menuUsersPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData, inboundIndex int) {
	selected := -1
	for ctx.Err() == nil {
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		caps.Rows = max(1, caps.Rows-1)
		users, known := menuInboundUsers(data, inboundIndex)
		page := menuPage{
			Breadcrumb:     i18n.T(cfg.lang, "menu.category.2"),
			OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
			Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.back"),
		}
		if !known {
			page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.unavailable"), Tone: menuToneWarning, Card: true})
		} else {
			if selected >= len(users) {
				selected = -1
			}
			page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.users.hiddenCredentials"), Tone: menuToneMuted, Wrap: true, Card: true})
			page.Summary = append(page.Summary, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), len(users)), Tone: menuToneMuted, Card: true})
			if selected >= 0 && selected < len(users) {
				page.Summary = append(page.Summary, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.users.selected"), sanitizeMenuText(users[selected].DisplayName)), Tone: menuToneMuted, Card: true})
			}
			rows := make([]menuRow, 0, len(users))
			for i, user := range users {
				label := strings.TrimSpace(user.DisplayName)
				if label == "" {
					label = "—"
				}
				if user.Primary {
					label += " · " + i18n.T(cfg.lang, "menu.users.primary")
				}
				if i == selected {
					label = "▸ " + label
				}
				rows = append(rows, menuRow{Text: fmt.Sprintf("%d  %s", i+1, sanitizeMenuText(label)), Card: true})
			}
			if len(rows) == 0 {
				rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), 0), Tone: menuToneMuted, Card: true})
			}
			page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: rows})
			page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: []menuRow{
				{Text: "A  " + i18n.T(cfg.lang, "menu.action.addUser"), Tone: menuToneAction},
				{Text: "S  " + i18n.T(cfg.lang, "menu.users.action.share"), Tone: menuToneAction},
				{Text: "U  " + i18n.T(cfg.lang, "menu.users.action.uuid"), Tone: menuToneAction},
				{Text: "R  " + i18n.T(cfg.lang, "menu.action.removeUser"), Tone: menuToneAction},
			}})
		}
		renderTerminalMenuPage(opts.Out, caps, page)
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		choice := strings.TrimSpace(line)
		switch strings.ToLower(choice) {
		case "0", "q", "b", "back":
			return
		case "a":
			if !known {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
				continue
			}
			if cmd, rest, ok := menuUserChange(ctx, scanner, opts, cfg, data, "add-user", inboundIndex, ""); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuUserMutation(ctx, scanner, opts, cfg, cmd, rest, flagValue(rest, "--email"))
				fmt.Fprintln(opts.Out)
			} else {
				menuPauseAfterOutput(ctx, scanner, opts, cfg)
			}
			data = readMenuDailyData(ctx, cfg.root, cfg.lang)
			selected = -1
			continue
		case "s":
			if !known {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
				continue
			}
			if selected < 0 {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.users.selectFirst"))
				continue
			}
			menuUsersShare(ctx, scanner, opts, cfg, users[selected].DisplayName, inboundIndex)
			continue
		case "r":
			if !known {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
				continue
			}
			if selected < 0 {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.users.selectFirst"))
				continue
			}
			user := users[selected].DisplayName
			if cmd, rest, ok := menuUserChange(ctx, scanner, opts, cfg, data, "remove-user", inboundIndex, user); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuUserMutation(ctx, scanner, opts, cfg, cmd, rest, user)
				fmt.Fprintln(opts.Out)
			} else {
				menuPauseAfterOutput(ctx, scanner, opts, cfg)
			}
			data = readMenuDailyData(ctx, cfg.root, cfg.lang)
			selected = -1
			continue
		case "u":
			if !known {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
				continue
			}
			if selected < 0 {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.users.selectFirst"))
				continue
			}
			user := users[selected].DisplayName
			if cmd, rest, ok := menuUserChange(ctx, scanner, opts, cfg, data, "uuid-user", inboundIndex, user); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuUserMutation(ctx, scanner, opts, cfg, cmd, rest, user)
				fmt.Fprintln(opts.Out)
			} else {
				menuPauseAfterOutput(ctx, scanner, opts, cfg)
			}
			data = readMenuDailyData(ctx, cfg.root, cfg.lang)
			selected = -1
			continue
		}
		if n, err := strconv.Atoi(choice); err == nil && known && n >= 1 && n <= len(users) {
			selected = n - 1
			continue
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
}

// menuUsersShare renders one user's connection details only after an explicit
// request; credentials are never listed by default.
func menuUsersShare(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, user string, inboundIndex int) {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	path, err := store.ResolveRuntimePath(paths, "")
	if err != nil {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	hostValue, ok := menuShareHost(ctx, scanner, opts, cfg)
	if !ok {
		return
	}
	args := []string{"share", "--path", path, "--inbound", strconv.Itoa(inboundIndex), "--user", user, "--host", hostValue}
	fmt.Fprintln(opts.Out)
	dispatchMenuCommand(ctx, opts, cfg, "xray", args)
	fmt.Fprintln(opts.Out)
	menuPauseAfterOutput(ctx, scanner, opts, cfg)
}

// menuShareHost collects the address clients dial. A Reality share cannot use
// the SNI as the dial host, so the value is a task input rather than a hidden
// default; 0/EOF cancels without dispatching anything.
func menuShareHost(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (string, bool) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	for {
		writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.share.hostPrompt"), terminalColumns(opts))
		writeMenuPrompt(opts.Out, caps, "")
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return "", false
		}
		value := stripTerminalControls(strings.TrimSpace(line))
		if value == "0" {
			menuRenderCancelled(opts, cfg)
			return "", false
		}
		if value != "" {
			return value, true
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
}

// menuRenderUsers is the non-interactive variant used by tests and by
// append-only streams: list plus task bar, without reading further input.
func menuRenderUsers(opts Options, cfg config, data menuDailyData, inboundIndex int) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	users, known := menuInboundUsers(data, inboundIndex)
	page := menuPage{
		Breadcrumb:     i18n.T(cfg.lang, "menu.category.2"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.back"),
	}
	if !known {
		page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.unavailable"), Tone: menuToneWarning, Card: true})
	} else {
		page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.users.hiddenCredentials"), Tone: menuToneMuted, Wrap: true, Card: true})
		page.Summary = append(page.Summary, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), len(users)), Tone: menuToneMuted, Card: true})
		rows := make([]menuRow, 0, len(users))
		for i, user := range users {
			label := strings.TrimSpace(user.DisplayName)
			if label == "" {
				label = "—"
			}
			if user.Primary {
				label += " · " + i18n.T(cfg.lang, "menu.users.primary")
			}
			rows = append(rows, menuRow{Text: fmt.Sprintf("%d  %s", i+1, sanitizeMenuText(label)), Card: true})
		}
		if len(rows) == 0 {
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), 0), Tone: menuToneMuted, Card: true})
		}
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: rows})
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: []menuRow{
			{Text: "A  " + i18n.T(cfg.lang, "menu.action.addUser"), Tone: menuToneAction},
			{Text: "S  " + i18n.T(cfg.lang, "menu.users.action.share"), Tone: menuToneAction},
			{Text: "U  " + i18n.T(cfg.lang, "menu.users.action.uuid"), Tone: menuToneAction},
			{Text: "R  " + i18n.T(cfg.lang, "menu.action.removeUser"), Tone: menuToneAction},
		}})
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuSelectUser(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData, inboundIndex int, remove bool) (string, bool) {
	var selected *menuDailyInbound
	for i := range data.Inbounds.Value {
		if data.Inbounds.Value[i].Index == inboundIndex {
			selected = &data.Inbounds.Value[i]
			break
		}
	}
	if selected == nil || selected.Users.State != menuDataKnown {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return "", false
	}
	users := selected.Users.Value
	if remove {
		removable := make([]menuDailyUser, 0, len(users))
		for _, user := range users {
			if !user.Primary {
				removable = append(removable, user)
			}
		}
		users = removable
	}
	if len(users) == 0 {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.notApplicable"))
		return "", false
	}
	seen := map[string]bool{}
	for _, user := range users {
		label := strings.TrimSpace(user.DisplayName)
		if label == "" || label == fmt.Sprintf("User %d", user.Index+1) || seen[label] {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
			return "", false
		}
		seen[label] = true
	}
	if len(users) == 1 && !remove {
		return strings.TrimSpace(users[0].DisplayName), true
	}
	choices := make([]menuRow, 0, len(users))
	for i, user := range users {
		choices = append(choices, menuRow{Text: fmt.Sprintf("%d  %s", i+1, sanitizeMenuText(user.DisplayName))})
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	prompt := i18n.T(cfg.lang, "menu.users.prompt")
	menuRenderSelection(opts, cfg, caps, i18n.T(cfg.lang, "menu.users.select"), prompt, choices)
	for {
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return "", false
		}
		choice := strings.TrimSpace(line)
		if choice == "0" {
			menuRenderCancelled(opts, cfg)
			return "", false
		}
		index, err := strconv.Atoi(choice)
		if err == nil && index >= 1 && index <= len(users) {
			return strings.TrimSpace(users[index-1].DisplayName), true
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		writeMenuPrompt(opts.Out, caps, prompt)
	}
}

func menuUserActionKey(args []string) string {
	if len(args) > 1 {
		switch args[1] {
		case "remove":
			return "menu.action.removeUser"
		case "uuid":
			return "menu.action.userUUID"
		}
	}
	return "menu.action.addUser"
}

func dispatchMenuUserMutation(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, cmd string, args []string, userLabel string) {
	var raw bytes.Buffer
	jsonCfg := cfg
	jsonCfg.json = true
	privateOpts := opts
	privateOpts.Out = &raw
	privateOpts.Err = io.Discard
	code := dispatch(ctx, privateOpts, jsonCfg, cmd, args)
	if code != 0 {
		state := menuUserMutationFailureState(raw.Bytes())
		actionKey := menuUserActionKey(args)
		menuRenderUserMutationResult(opts, cfg, actionKey, state, userLabel)
		fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
		menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
		return
	}
	var report struct {
		Entry struct {
			State string `json:"state"`
		} `json:"entry"`
		User struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	if err := json.Unmarshal(raw.Bytes(), &report); err != nil || report.Entry.State == "" {
		var noChange struct {
			NoChanges bool `json:"noChanges"`
		}
		if json.Unmarshal(raw.Bytes(), &noChange) == nil && noChange.NoChanges {
			menuRenderUserMutationResult(opts, cfg, menuUserActionKey(args), "NO_CHANGE", userLabel)
			menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
			return
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	if report.User.Email != "" {
		userLabel = report.User.Email
	}
	actionKey := menuUserActionKey(args)
	menuRenderUserMutationResult(opts, cfg, actionKey, report.Entry.State, userLabel)
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuUserMutationFailureState(raw []byte) string {
	var result struct {
		State string `json:"state"`
		Entry struct {
			State string `json:"state"`
		} `json:"entry"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return "FAILED"
	}
	state := result.Entry.State
	if state == "" {
		state = result.State
	}
	switch state {
	case "ROLLED_BACK", "RECOVERY_REQUIRED":
		return state
	default:
		return "FAILED"
	}
}

func menuRenderUserMutationResult(opts Options, cfg config, actionKey, state, userLabel string) {
	upper := strings.ToUpper(state)
	tone := menuToneMuted
	stateKey := "menu.result.state.committed"
	switch upper {
	case "COMMITTED":
		tone = menuToneSuccess
		stateKey = "menu.result.state.committed"
	case "ROLLED_BACK":
		tone = menuToneError
		stateKey = "menu.result.state.rolledBack"
	case "RECOVERY_REQUIRED", "FAILED":
		tone = menuToneError
		stateKey = "menu.result.state.failed"
	case "PREPARED", "APPLYING", "ROLLBACK_REQUIRED":
		tone = menuToneWarning
		stateKey = "menu.result.state.pending"
	case "NO_CHANGE":
		tone = menuToneMuted
		stateKey = "menu.result.noChange"
	}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, stateKey), Tone: tone, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.userChange.transaction", sanitizeMenuText(state)), Tone: menuToneMuted, Card: true},
		{Text: fmt.Sprintf("%s: %s", i18n.T(cfg.lang, "menu.confirm.target"), sanitizeMenuText(userLabel)), Card: true},
	}
	if upper == "COMMITTED" {
		// A committed transaction is not a proven client connection; keep the
		// two facts visibly separate so the UI never implies more than it knows.
		rows = append(rows,
			menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.result.verify.config"), Tone: menuToneSuccess, Wrap: true, Card: true},
			menuRow{Text: "! " + i18n.T(cfg.lang, "menu.result.verify.client"), Tone: menuToneWarning, Wrap: true, Card: true},
		)
		if actionKey == "menu.action.userUUID" {
			rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.result.verify.credentials"), Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.result.nextStep"), Tone: menuToneMuted, Wrap: true, Card: true})
	page := menuPage{
		Title:          i18n.T(cfg.lang, actionKey),
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.result.return"), Tone: menuToneShortcut}},
		Prompt:         i18n.T(cfg.lang, "menu.prompt"),
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuWaitForUserResultReturn(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	for ctx.Err() == nil {
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		if strings.TrimSpace(line) == "0" {
			return
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
	}
}

// menuPauseAfterOutput keeps raw command output or a result page visible until
// the user returns. It is deliberately TTY-only so non-interactive invocations
// retain their historical input contract.
func menuPauseAfterOutput(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	if !caps.TTY || ctx.Err() != nil {
		return
	}
	fmt.Fprintf(opts.Out, "\n0  %s\n", i18n.T(cfg.lang, "menu.back"))
	writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuArgs(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) ([]string, bool) {
	switch selected.mode {
	case "users":
		paths, err := host.NewPaths(cfg.root)
		if err != nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
			return nil, false
		}
		path, err := store.ResolveRuntimePath(paths, "")
		if err != nil {
			return nil, false
		}
		return []string{"--path", path}, true
	case "share":
		paths, err := host.NewPaths(cfg.root)
		if err != nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
			return nil, false
		}
		path, err := store.ResolveRuntimePath(paths, "")
		if err != nil {
			return nil, false
		}
		return []string{"--path", path}, true
	case "balance":
		prompt := i18n.T(cfg.lang, "menu.upstream.prompt")
		fmt.Fprintf(opts.Out, "%s\n", prompt)
		for i, key := range []string{"reality", "ws", "grpc", "xhttp"} {
			fmt.Fprintf(opts.Out, "%d  %s\n", i+1, i18n.T(cfg.lang, "menu.upstream."+key))
		}
		fmt.Fprintf(opts.Out, "0  %s\n", i18n.T(cfg.lang, "menu.back"))
		upstream, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, map[string]string{"1": "reality", "2": "ws", "3": "grpc", "4": "xhttp"})
		if !ok {
			return nil, false
		}
		return []string{"--upstream", upstream}, true
	case "logs":
		prompt := i18n.T(cfg.lang, "menu.logs.prompt")
		fmt.Fprintf(opts.Out, "%s\n1  %s\n2  %s\n0  %s\n",
			prompt,
			i18n.T(cfg.lang, "menu.logs.access"),
			i18n.T(cfg.lang, "menu.logs.error"),
			i18n.T(cfg.lang, "menu.back"))
		kind, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, map[string]string{"1": "access", "2": "error"})
		if !ok {
			return nil, false
		}
		return []string{"--kind", kind}, true
	case "logs-follow":
		prompt := i18n.T(cfg.lang, "menu.logs.prompt")
		fmt.Fprintf(opts.Out, "%s\n1  %s\n2  %s\n0  %s\n",
			prompt,
			i18n.T(cfg.lang, "menu.logs.access"),
			i18n.T(cfg.lang, "menu.logs.error"),
			i18n.T(cfg.lang, "menu.back"))
		kind, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, map[string]string{"1": "access", "2": "error"})
		if !ok {
			return nil, false
		}
		return []string{"--kind", kind, "--follow"}, true
	case "guard-policy":
		prompt := i18n.T(cfg.lang, "menu.prompt.policy")
		fmt.Fprintf(opts.Out, "%s\n1  %s\n2  %s\n3  %s\n0  %s\n",
			prompt,
			i18n.T(cfg.lang, "menu.policy.isolate"),
			i18n.T(cfg.lang, "menu.policy.reject"),
			i18n.T(cfg.lang, "menu.policy.decoy"),
			i18n.T(cfg.lang, "menu.cancel"))
		policy, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, map[string]string{"1": "isolate", "2": "reject", "3": "decoy"})
		if !ok {
			return nil, false
		}
		if !menuConfirmText(ctx, scanner, opts, cfg, fmt.Sprintf("%s: %s", i18n.T(cfg.lang, "menu.prompt.policy"), i18n.T(cfg.lang, "menu.policy."+policy))) {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		args := []string{"--policy", policy}
		if host.InContainer() {
			args = append(args, "--container")
		}
		return args, true
	case "confirm-net":
		key := "menu.confirm.firewallApply"
		if strings.Contains(selected.cmd, "revert") {
			key = "menu.confirm.firewallRevert"
		}
		if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, key)) {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		var args []string
		if host.InContainer() {
			args = append(args, "--container")
		}
		return args, true
	case "tcp-confirm":
		if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.confirm.tcpApply")) {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		var args []string
		if strings.Contains(selected.cmd, "apply") {
			args = append(args, "--confirm")
		}
		return args, true
	case "confirm-system":
		if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.confirm.fail2banInstall")) {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		var args []string
		if host.InContainer() {
			args = append(args, "--container")
		}
		return args, true
	case "geodata-refresh", "cert-renew-now":
		key := "menu.confirm.geodataRefresh"
		if selected.mode == "cert-renew-now" {
			key = "menu.confirm.certRenewNow"
		}
		if !menuConfirm(ctx, scanner, opts, cfg, key) {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		return nil, true
	case "service-start", "service-stop", "service-restart":
		prompt := i18n.T(cfg.lang, "menu.prompt.serviceUnit")
		fmt.Fprintf(opts.Out, "%s\n1  %s\n2  %s\n0  %s\n",
			prompt,
			i18n.T(cfg.lang, "menu.xray"),
			i18n.T(cfg.lang, "menu.nginx"),
			i18n.T(cfg.lang, "menu.cancel"))
		unit, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, map[string]string{"1": "xray", "2": "nginx"})
		if !ok {
			return nil, false
		}
		key := "menu.confirm.serviceStart"
		switch selected.mode {
		case "service-stop":
			key = "menu.confirm.serviceStop"
		case "service-restart":
			key = "menu.confirm.serviceRestart"
		}
		if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, key)) {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		args := []string{"--unit", unit}
		if host.InContainer() {
			args = append(args, "--container")
		}
		return args, true
	case "backup-verify":
		archive, ok := readDefault(ctx, scanner, opts, cfg, "menu.prompt.archive", "")
		if !ok {
			return nil, false
		}
		if strings.TrimSpace(archive) == "" {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			return nil, false
		}
		return []string{"--archive", archive}, true
	case "cert-renew-check", "cert-issue":
		domain, ok := readDefault(ctx, scanner, opts, cfg, "menu.prompt.certDomain", "")
		if !ok {
			return nil, false
		}
		if strings.TrimSpace(domain) == "" {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			return nil, false
		}
		webroot, ok := readDefault(ctx, scanner, opts, cfg, "menu.prompt.webroot", "/etc/idleleo/conf")
		if !ok {
			return nil, false
		}
		args := []string{
			"--domain", domain, "--webroot", webroot,
			"--cert-out", "/etc/idleleo/cert/xray.crt", "--key-out", "/etc/idleleo/cert/xray.key",
		}
		if selected.mode == "cert-renew-check" {
			args = append(args, "--dry-run")
			return args, true
		}
		if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.confirm.certIssue")) {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		return args, true
	case "backup-create":
		if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.backup") {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		if cfg.root != "/" || host.InContainer() {
			return []string{"--container"}, true
		}
		return nil, true
	}
	return nil, true
}

// menuReadMappedOption retries an invalid selection without leaving the
// current task. The caller has already rendered the available choices; after
// an invalid value we show only the contextual prompt again.
func menuReadMappedOption(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, prompt string, choices map[string]string) (string, bool) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	for {
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return "", false
		}
		choice := strings.TrimSpace(line)
		if choice == "0" {
			menuRenderCancelled(opts, cfg)
			return "", false
		}
		if selected, exists := choices[choice]; exists {
			return selected, true
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		writeWrapped(opts.Out, prompt, terminalColumns(opts))
		writeMenuPrompt(opts.Out, caps, "")
	}
}

func menuUserChange(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData, mode string, inboundIndex int, selectedUser string) (string, []string, bool) {
	read := func(prompt string) (string, bool) {
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		for {
			writeWrapped(opts.Out, i18n.T(cfg.lang, prompt)+":", terminalColumns(opts))
			writeMenuPrompt(opts.Out, caps, "")
			line, ok := menuReadLine(ctx, scanner, opts, caps)
			if !ok {
				return "", false
			}
			value := strings.TrimSpace(line)
			if value == "0" {
				menuRenderCancelled(opts, cfg)
				return "", false
			}
			if value != "" {
				return stripTerminalControls(value), true
			}
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
	identKey := "menu.prompt.email"
	identFlag := "--email"
	if mode == "remove-user" {
		identKey, identFlag = "menu.prompt.userIdentity", "--email"
	}
	ident, ok := selectedUser, selectedUser != ""
	if mode == "add-user" {
		ident, ok = read(identKey)
	}
	if !ok || strings.TrimSpace(ident) == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return "", nil, false
	}
	var args []string
	switch mode {
	case "add-user":
		args = []string{identFlag, ident}
	case "uuid-user":
		newUUID, ok := readDefault(ctx, scanner, opts, cfg, "menu.prompt.newUUID", newMenuUUID())
		if !ok || newUUID == "" {
			return "", nil, false
		}
		args = []string{"--email", ident, "--new-uuid", newUUID}
	}
	args = append(args, "--inbound", strconv.Itoa(inboundIndex))
	validatorDefault := "/usr/local/bin/xray"
	if cfg.root != "/" {
		validatorDefault = cfg.root + "/usr/local/bin/xray"
	}
	validator := validatorDefault
	if cfg.root != "/" {
		args = append(args, "--sandbox", cfg.root)
	} else {
		args = append(args, "--managed-systemd", "--sandbox", cfg.root)
	}
	if host.InContainer() {
		args = append(args, "--container")
	}
	args = append(args, "--validator", validator)
	if mode == "remove-user" {
		args = append(args, identFlag, ident)
	}
	inboundSummary := ""
	for _, inbound := range data.Inbounds.Value {
		if inbound.Index == inboundIndex {
			inboundLabel := strings.TrimSpace(inbound.Tag)
			if inboundLabel == "" {
				inboundLabel = i18n.T(cfg.lang, "menu.unknown")
			}
			inboundSummary = inboundLabel
			if inbound.Port != "" {
				inboundSummary += " · " + inbound.Port
			}
			break
		}
	}
	page := menuUserChangeConfirmPage(cfg.lang, mode, ident, inboundSummary, cfg.root == "/")
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return "", nil, false
	}
	return "xray", append([]string{"user", strings.TrimSuffix(mode, "-user")}, args...), true
}

func menuUserChangeConfirmPage(lang, mode, ident, inboundSummary string, realRoot bool) menuPage {
	verbKey, impactKey := "menu.action.addUser", "menu.confirm.addUser"
	if mode == "remove-user" {
		verbKey, impactKey = "menu.action.removeUser", "menu.confirm.removeUser"
	}
	rows := []menuRow{
		{Text: fmt.Sprintf("%s: %s", i18n.T(lang, "menu.confirm.target"), sanitizeMenuText(ident)), Tone: menuToneTitle, Card: true, Wrap: true},
	}
	if inboundSummary != "" {
		rows = append(rows, menuRow{Text: fmt.Sprintf("%s: %s", i18n.T(lang, "menu.userChange.inbound"), sanitizeMenuText(inboundSummary)), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if mode == "remove-user" {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.confirm.removeUser.impact"), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if mode == "uuid-user" {
		verbKey = "menu.action.userUUID"
		impactKey = "menu.userChange.uuidImpact"
	}
	if realRoot {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.confirm.rootUserChange"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	rows = append(rows,
		menuRow{Text: i18n.T(lang, impactKey), Tone: menuToneNormal, Card: true, Wrap: true},
		menuRow{Text: i18n.T(lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
	)
	return menuPage{
		Title:   i18n.T(lang, verbKey),
		Summary: rows,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(lang, "menu.overflow"),
	}
}

func readDefault(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, prompt, defaultValue string) (string, bool) {
	writeWrapped(opts.Out, fmt.Sprintf("%s [%s]:", i18n.T(cfg.lang, prompt), defaultValue), terminalColumns(opts))
	fmt.Fprintf(opts.Out, "%s ", menuPromptCursor(opts))
	line, ok := menuReadLine(ctx, scanner, opts, detectMenuTerminalCaps(opts.In, opts.Out))
	if !ok {
		return "", false
	}
	value := strings.TrimSpace(line)
	if value == "0" {
		return "", false
	}
	if value == "" {
		return defaultValue, true
	}
	return stripTerminalControls(value), true
}

// menuConfirmText asks a single explicit yes/no question with the same default
// No semantics as menuConfirm, using an already-localized message.
func menuConfirmText(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, message string) bool {
	page := menuPage{
		Summary: []menuRow{
			{Text: message, Tone: menuToneNormal, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	return menuConfirmPage(ctx, scanner, opts, cfg, page)
}

func menuConfirm(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, messageKey string) bool {
	page := menuPage{
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, messageKey), Tone: menuToneNormal, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	return menuConfirmPage(ctx, scanner, opts, cfg, page)
}

func menuConfirmPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, page menuPage) bool {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	renderTerminalMenuPage(opts.Out, caps, page)
	writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.confirm.heading"))
	line, ok := menuReadLine(ctx, scanner, opts, caps)
	if !ok {
		return false
	}
	return strings.TrimSpace(line) == "1"
}

func chooseMenuLanguage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) string {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	displayLang := cfg.lang
	if caps.ASCII {
		displayLang = "en"
	}
	languages := []string{"zh", "en", "fr", "fa", "ru", "ko"}
	asciiNames := []string{"Chinese", "English", "French", "Persian", "Russian", "Korean"}
	rows := make([]menuRow, 0, len(languages))
	for i, language := range languages {
		name := nativeLanguageName(language)
		if caps.ASCII {
			name = asciiNames[i]
		}
		label := fmt.Sprintf("%d  %s", i+1, name)
		if language == cfg.lang {
			mark := "✓"
			if caps.ASCII {
				mark = "*"
			}
			label += "   " + mark + " " + i18n.T(displayLang, "menu.language.current")
		}
		rows = append(rows, menuRow{Text: label})
	}
	page := menuPage{
		Title:          i18n.T(displayLang, "menu.language"),
		Sections:       []menuSection{{SeparatorBefore: true, Rows: rows}},
		Footer:         []menuRow{{Text: "0  " + i18n.T(displayLang, "menu.cancel"), Tone: menuToneShortcut}},
		OverflowNotice: i18n.T(displayLang, "menu.overflow"),
	}
	caps.Rows = max(1, caps.Rows-1)
	renderTerminalMenuPage(opts.Out, caps, page)
	writeMenuPrompt(opts.Out, caps, i18n.T(displayLang, "menu.prompt"))
	line, ok := menuReadLine(ctx, scanner, opts, caps)
	if !ok {
		return cfg.lang
	}
	choice, _ := strconv.Atoi(strings.TrimSpace(line))
	if choice < 1 || choice > 6 {
		return cfg.lang
	}
	lang := []string{"zh", "en", "fr", "fa", "ru", "ko"}[choice-1]
	if !i18n.Complete(lang) {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.catalog.missing"))
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return cfg.lang
	}
	if cfg.langExplicit {
		writeWrapped(opts.Out, i18n.T(lang, "menu.language.temporary"), terminalColumns(opts))
		menuPauseAfterOutput(ctx, scanner, opts, configWithLanguage(cfg, lang))
		return lang
	}
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		writeWrapped(opts.Err, i18n.T(lang, "menu.language.temporary"), terminalColumns(opts))
		menuPauseAfterOutput(ctx, scanner, opts, configWithLanguage(cfg, lang))
		return lang
	}
	args := []string{"set", lang}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	var output, errorsOut strings.Builder
	code := languageCommand(Options{In: strings.NewReader(""), Out: &output, Err: &errorsOut}, cfg, paths, args)
	if code == 0 {
		writeWrapped(opts.Out, i18n.T(lang, "menu.language.saved"), terminalColumns(opts))
	} else {
		fmt.Fprintln(opts.Err, strings.TrimSpace(errorsOut.String()))
		writeWrapped(opts.Out, i18n.T(lang, "menu.language.temporary"), terminalColumns(opts))
	}
	menuPauseAfterOutput(ctx, scanner, opts, configWithLanguage(cfg, lang))
	return lang
}

func configWithLanguage(cfg config, lang string) config {
	cfg.lang = lang
	return cfg
}

func nativeLanguageName(lang string) string {
	return map[string]string{"zh": "简体中文", "en": "English", "fr": "Français", "fa": "فارسی", "ru": "Русский", "ko": "한국어"}[lang]
}

func terminalColumns(opts Options) int {
	if value := os.Getenv("COLUMNS"); value != "" {
		if columns, err := strconv.Atoi(value); err == nil && columns >= 20 && columns <= 1000 {
			return columns
		}
	}
	if opts.TTY && opts.Out == os.Stdout {
		if ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	return 80
}

func menuColor(opts Options) bool {
	if !opts.TTY || os.Getenv("TERM") == "dumb" {
		return false
	}
	_, disabled := os.LookupEnv("NO_COLOR")
	return !disabled
}

func menuStyle(enabled bool, code, value string) string {
	if !enabled {
		return value
	}
	escape := string(rune(27))
	return escape + "[" + code + "m" + value + escape + "[0m"
}

func displayColumns(s string) int {
	width := 0
	ansi := false
	for _, r := range s {
		if r == rune(27) {
			ansi = true
			continue
		}
		if ansi {
			if r == 'm' {
				ansi = false
			}
			continue
		}
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || r == '\u200d' || r == '\u200c' {
			continue
		}
		if isWideRune(r) {
			width += 2
		} else {
			width++
		}
	}
	return width
}

func writeWrapped(out io.Writer, value string, columns int) {
	if columns < 20 {
		columns = 80
	}
	words := strings.Fields(value)
	line := ""
	used := 0
	for _, word := range words {
		wordWidth := displayColumns(word)
		if wordWidth > columns {
			if line != "" {
				fmt.Fprintln(out, line)
				line, used = "", 0
			}
			chunks := splitDisplayWord(word, columns)
			for _, chunk := range chunks[:len(chunks)-1] {
				fmt.Fprintln(out, chunk)
			}
			line = chunks[len(chunks)-1]
			used = displayColumns(line)
			continue
		}
		space := 0
		if line != "" {
			space = 1
		}
		if used+space+wordWidth > columns && line != "" {
			fmt.Fprintln(out, line)
			line, used = word, wordWidth
			continue
		}
		if line != "" {
			line += " "
		}
		line += word
		used += space + wordWidth
	}
	if line != "" {
		fmt.Fprintln(out, line)
	}
}

func splitDisplayWord(word string, columns int) []string {
	var chunks []string
	var chunk strings.Builder
	used := 0
	for i := 0; i < len(word); {
		if word[i] == byte(27) && i+1 < len(word) && word[i+1] == '[' {
			end := i + 2
			for end < len(word) && (word[end] < '@' || word[end] > '~') {
				end++
			}
			if end < len(word) {
				chunk.WriteString(word[i : end+1])
				i = end + 1
				continue
			}
		}
		r, size := utf8.DecodeRuneInString(word[i:])
		runeWidth := displayColumns(string(r))
		if used+runeWidth > columns && chunk.Len() > 0 {
			chunks = append(chunks, chunk.String())
			chunk.Reset()
			used = 0
		}
		chunk.WriteString(word[i : i+size])
		used += runeWidth
		i += size
	}
	if chunk.Len() > 0 || len(chunks) == 0 {
		chunks = append(chunks, chunk.String())
	}
	return chunks
}

func stripTerminalControls(value string) string {
	var b strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
func isWideRune(r rune) bool {
	return r >= 0x1100 && (r <= 0x115f || r == 0x2329 || r == 0x232a ||
		r >= 0x2e80 && r <= 0xa4cf || r >= 0xac00 && r <= 0xd7a3 ||
		r >= 0xf900 && r <= 0xfaff || r >= 0xfe10 && r <= 0xfe6f ||
		r >= 0xff00 && r <= 0xff60 || r >= 0x1f300 && r <= 0x1faff ||
		r >= 0x20000 && r <= 0x3fffd)
}
