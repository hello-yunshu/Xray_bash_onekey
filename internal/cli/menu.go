package cli

import (
	"bufio"
	"bytes"
	"context"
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
	key  string
	cmd  string
	args []string
	mode string
}

var menuActions = map[string][]menuChoice{
	"1": {
		{key: "menu.action.show", cmd: "show"},
		{key: "menu.action.share", cmd: "xray share", mode: "share"},
		{key: "menu.action.inspect", cmd: "config inspect"},
		{key: "menu.action.publicPort", cmd: "xray config edit", mode: "public-port"},
	},
	"2": {
		{key: "menu.action.users", cmd: "xray user list", mode: "users"},
		{key: "menu.action.addUser", cmd: "xray user add", mode: "add-user"},
		{key: "menu.action.removeUser", cmd: "xray user remove", mode: "remove-user"},
	},
	"3": {
		{key: "menu.action.guard", cmd: "xray guard show"},
		{key: "menu.action.firewall", cmd: "net firewall status"},
		{key: "menu.action.tcp", cmd: "tcp status"},
		{key: "menu.action.fail2ban", cmd: "fail2ban status"},
		{key: "menu.action.balance", cmd: "xray balance list", mode: "balance"},
	},
	"4": {
		{key: "menu.action.certs", cmd: "xray cert status", mode: "cert-status"},
		{key: "menu.action.schedule", cmd: "schedule status"},
		{key: "menu.action.certCleanup", cmd: "xray cert clear", mode: "cert-cleanup"},
	},
	"5": {
		{key: "menu.action.status", cmd: "status"},
		{key: "menu.action.ops", cmd: "ops summary"},
		{key: "menu.action.doctor", cmd: "doctor"},
		{key: "menu.action.stats", cmd: "stats"},
		{key: "menu.action.logs", cmd: "xray logs show", mode: "logs"},
		{key: "menu.action.services", cmd: "service status"},
		{key: "menu.action.rill", cmd: "rill status"},
	},
	"6": {
		{key: "menu.action.updates", cmd: "update check"},
		{key: "menu.action.backupCreate", cmd: "backup create", mode: "backup-create"},
		{key: "menu.action.backupRestore", cmd: "backup restore", mode: "backup-restore"},
		{key: "menu.action.repairPreview", cmd: "repair --dry-run"},
		{key: "menu.action.bridge", cmd: "bridge status"},
		{key: "menu.action.migrationAudit", cmd: "bridge audit"},
		{key: "menu.action.uninstall", cmd: "xray uninstall", mode: "uninstall"},
	},
	"7": {
		{key: "menu.action.language", mode: "language"},
		{key: "menu.action.help", cmd: "help"},
		{key: "menu.action.version", cmd: "version"},
	},
}

var menuCategories = []string{"1", "2", "3", "4", "5", "6", "7"}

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
				page = ""
				continue
			}
			return 0
		case "?":
			printHelp(opts, displayCfg.lang)
			continue
		case "l":
			cfg.lang = chooseMenuLanguage(ctx, scanner, opts, cfg)
			continue
		}
		if page == "" {
			switch strings.ToLower(choice) {
			case "d":
				dispatchMenuCommand(ctx, opts, displayCfg, "doctor", nil)
				continue
			case "m":
				dispatchMenuCommand(ctx, opts, displayCfg, "bridge", []string{"audit"})
				continue
			}
			if _, ok := menuActions[choice]; ok {
				page = choice
				continue
			}
			fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
			continue
		}
		if choice == "b" || choice == "back" {
			page = ""
			continue
		}
		choices := menuActions[page]
		index, err := strconv.Atoi(choice)
		if err != nil || index < 1 || index > len(choices) {
			fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
			continue
		}
		selected := choices[index-1]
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
			menuRenderUsers(opts, displayCfg, data, *inboundIndex)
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
			}
			continue
		}
		if selected.mode == "backup-restore" {
			if args, ok := menuBackupRestore(ctx, scanner, opts, displayCfg); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, displayCfg, "backup", append([]string{"restore"}, args...))
				fmt.Fprintln(opts.Out)
			}
			continue
		}
		if selected.mode == "uninstall" {
			if args, ok := menuUninstall(ctx, scanner, opts, displayCfg); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, displayCfg, "xray", append([]string{"uninstall"}, args...))
				fmt.Fprintln(opts.Out)
			}
			continue
		}
		if selected.mode == "cert-cleanup" {
			menuCertCleanup(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "cert-status" {
			menuCertStatus(ctx, opts, displayCfg)
			continue
		}
		if selected.mode == "change-port" {
			if args, ok := menuChangePort(ctx, scanner, opts, displayCfg); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, displayCfg, "change", append([]string{"set-inbound-port"}, args...))
				fmt.Fprintln(opts.Out)
			}
			continue
		}
		if selected.mode == "public-port" {
			menuPublicPortChange(ctx, scanner, opts, displayCfg, data)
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
		}
		cmd, commandArgs, _ := strings.Cut(selected.cmd, " ")
		var rest []string
		if commandArgs != "" {
			rest = strings.Split(commandArgs, " ")
		}
		rest = append(rest, args...)
		fmt.Fprintln(opts.Out)
		dispatchMenuCommand(ctx, opts, cfg, cmd, rest)
		fmt.Fprintln(opts.Out)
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
			replacer := strings.NewReplacer("·", "-", "›", ">", "…", "...", "–", "-", "—", "-", "×", "x", "→", "->", "←", "<-", "●", "[OK]", "○", "[ ]", "─", "-")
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
	page := menuPage{Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.cancelled"), Tone: menuToneMuted, Card: true}}}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuShortcutRows(lang string, caps menuTerminalCaps, exitKey string) []menuRow {
	items := []string{
		exitKey + "  " + i18n.T(lang, "menu.exit"),
		"?  " + i18n.T(lang, "menu.help"),
		"L  " + i18n.T(lang, "menu.language"),
	}
	combined := strings.Join(items, "   ·   ")
	if displayColumns(combined) <= caps.Columns {
		return []menuRow{{Text: combined, Tone: menuToneShortcut}}
	}
	first := items[0] + "   ·   " + items[1]
	if displayColumns(first) <= caps.Columns {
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
		menuRenderPublicPortResult(opts, cfg, data.PublicPort.Value, "NO_CHANGE")
		return
	}
	args := []string{"config", "edit", "--public-port", strconv.Itoa(port), "--dry-run", "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw := menuDispatchJSON(ctx, opts, cfg, "xray", args)
	if code != 0 {
		fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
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
		menuRenderPublicPortResult(opts, cfg, data.PublicPort.Value, "NO_CHANGE")
		return
	}
	transport := strings.TrimSpace(preview.Transport)
	if transport == "" {
		transport = i18n.T(cfg.lang, "menu.unknown")
	}
	previewText := i18n.T(cfg.lang, "menu.publicPort.preview", data.PublicPort.Value, strconv.Itoa(port), transport)
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.action.publicPort"),
		Summary: []menuRow{
			{Text: previewText, Wrap: true, Card: true, Tone: menuToneTitle},
			{Text: i18n.T(cfg.lang, "menu.publicPort.note"), Tone: menuToneMuted, Wrap: true, Card: true},
		},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-2)
	renderTerminalMenuPage(opts.Out, caps, page)
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.publicPort.confirm") {
		menuRenderCancelled(opts, cfg)
		return
	}
	if ctx.Err() != nil {
		fmt.Fprintln(opts.Out)
		return
	}
	applyArgs := []string{"config", "edit", "--public-port", strconv.Itoa(port), "--yes", "--json"}
	if cfg.root != "/" || host.InContainer() {
		applyArgs = append(applyArgs, "--container")
	}
	code, raw = menuDispatchJSON(ctx, opts, cfg, "xray", applyArgs)
	if code != 0 {
		var failed struct {
			FailurePoint string `json:"failurePoint"`
		}
		state := "FAILED"
		if json.Unmarshal(raw, &failed) == nil && failed.FailurePoint != "" {
			state += " · " + sanitizeMenuText(failed.FailurePoint)
		}
		menuRenderPublicPortResult(opts, cfg, strconv.Itoa(port), state)
		fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "menu.command.failed"), code)
		return
	}
	menuRenderPublicPortResult(opts, cfg, strconv.Itoa(port), menuPublicPortApplyState(raw))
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

func menuRenderPublicPortResult(opts Options, cfg config, port, state string) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	stateTone := menuToneMuted
	stateKey := "menu.publicPort.result"
	switch {
	case strings.Contains(strings.ToUpper(state), "COMMITTED"):
		stateTone = menuToneWarning // Files were committed; a client connection was not verified.
		stateKey = "menu.publicPort.result.unverified"
	case strings.Contains(strings.ToUpper(state), "FAILED"), strings.Contains(strings.ToUpper(state), "ROLLED_BACK"):
		stateTone = menuToneError
	case strings.Contains(strings.ToUpper(state), "RECOVERY"), strings.Contains(strings.ToUpper(state), "PARTIAL"):
		stateTone = menuToneWarning
	}
	stateText := i18n.T(cfg.lang, stateKey)
	if stateKey == "menu.publicPort.result" {
		stateText = fmt.Sprintf(stateText, sanitizeMenuText(state))
	}
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.action.publicPort"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.summary.publicPort", port), Tone: menuToneMuted, Card: true},
			{Text: stateText, Tone: stateTone, Card: true},
		},
		Footer:         menuShortcutRows(cfg.lang, caps, "0"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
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
	if cfg.root != "/" {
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
	if cfg.root != "/" {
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
	page := menuPage{
		Title:          i18n.T(cfg.lang, "menu.title"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         menuShortcutRows(cfg.lang, caps, "0"),
	}
	page.Summary = append(page.Summary, menuRow{Text: Version, Tone: menuToneMuted})
	statusCard := []menuRow{menuStatusRow(cfg.lang, data)}
	statusCard[0].Card = true
	statusCard[0].Wrap = true
	if data.Installation.State == menuDataKnown && data.Installation.Value {
		xrayRow := menuServiceRow(cfg.lang, "menu.xray", data.XrayService)
		nginxRow := menuServiceRow(cfg.lang, "menu.nginx", data.NginxService)
		if caps.Columns >= 80 {
			statusCard = append(statusCard, menuSummaryPair(xrayRow, nginxRow, caps.Columns)...)
		} else {
			statusCard = append(statusCard, xrayRow, nginxRow)
		}
		var roleRow, transportRow menuRow
		hasRole, hasTransport := false, false
		if data.Role.State == menuDataKnown && data.Role.Value != "" {
			role := i18n.T(cfg.lang, "menu.role."+data.Role.Value)
			roleRow = menuRow{Text: i18n.T(cfg.lang, "menu.role") + ": " + role}
			hasRole = true
		}
		if data.Inbounds.State == menuDataKnown && len(data.Inbounds.Value) == 1 && data.Inbounds.Value[0].Network != "" {
			transportRow = menuRow{Text: i18n.T(cfg.lang, "menu.transport") + ": " + data.Inbounds.Value[0].Network}
			hasTransport = true
		}
		if hasRole && hasTransport && caps.Columns >= 80 {
			statusCard = append(statusCard, menuSummaryPair(roleRow, transportRow, caps.Columns)...)
		} else {
			if hasRole {
				statusCard = append(statusCard, roleRow)
			}
			if hasTransport {
				statusCard = append(statusCard, transportRow)
			}
		}
		var portRow, usersRow menuRow
		hasPort, hasUsers := false, false
		if data.PublicPort.State == menuDataKnown {
			portRow = menuRow{Text: i18n.T(cfg.lang, "menu.summary.publicPort", data.PublicPort.Value)}
			hasPort = true
		}
		if count, ok := menuKnownUserCount(data); ok {
			usersRow = menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), count)}
			hasUsers = true
		}
		if hasPort && hasUsers && caps.Columns >= 80 {
			statusCard = append(statusCard, menuSummaryPair(portRow, usersRow, caps.Columns)...)
		} else {
			if hasPort {
				statusCard = append(statusCard, portRow)
			}
			if hasUsers {
				statusCard = append(statusCard, usersRow)
			}
		}
	}
	for i := range statusCard {
		statusCard[i].Card = true
	}
	page.Summary = append(page.Summary, statusCard...)
	if data.Installation.State == menuDataNotInstalled {
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: []menuRow{
			{Text: "D  " + i18n.T(cfg.lang, "menu.home.doctor"), Tone: menuToneAction},
			{Text: "M  " + i18n.T(cfg.lang, "menu.home.migrationAudit"), Tone: menuToneAction},
		}})
	}
	rows := make([]menuRow, 0, len(menuCategories))
	for _, id := range menuCategories {
		rows = append(rows, menuRow{Text: id + "  " + i18n.T(cfg.lang, "menu.category."+id), ASCIIText: id + "  " + i18n.T(cfg.lang, "menu.category."+id), Tone: menuToneAction})
	}
	page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: rows})
	page.Prompt = ""
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuSummaryPair(a, b menuRow, width int) []menuRow {
	combined := a.Text + "  ·  " + b.Text
	if displayColumns(combined)+4 <= width {
		return []menuRow{{Text: combined, Card: true}}
	}
	return []menuRow{a, b}
}

func menuStatusRow(lang string, data menuDailyData) menuRow {
	label := i18n.T(lang, "menu.state")
	switch data.Installation.State {
	case menuDataNotInstalled:
		return menuRow{Text: label + ": " + i18n.T(lang, "menu.uninstalled"), Tone: menuToneWarning}
	case menuDataKnown:
		if data.Installation.Value {
			return menuRow{Text: label + ": " + i18n.T(lang, "menu.installed"), Tone: menuToneSuccess}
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
			tone = menuToneSuccess
		}
		return menuRow{Text: label + ": " + state, Tone: tone}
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
	footer = append(footer, menuShortcutRows(cfg.lang, caps, "0")...)
	page := menuPage{
		Breadcrumb:     i18n.T(cfg.lang, "menu.breadcrumb") + " › " + i18n.T(cfg.lang, "menu.category."+id),
		Sections:       []menuSection{{SeparatorBefore: true, Rows: rows}},
		Footer:         footer,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuActionApplicable(data menuDailyData, action menuChoice) bool {
	state := menuActionState(data, action)
	return state == menuDataKnown || state == menuDataAmbiguous
}

func menuActionState(data menuDailyData, action menuChoice) menuDataState {
	switch action.mode {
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
	default:
		return menuDataKnown
	}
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
	menuRenderSelection(opts, cfg, caps, i18n.T(cfg.lang, "menu.inbound.select"), i18n.T(cfg.lang, "menu.inbound.prompt"), choices)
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
	if err != nil || selected < 1 || selected > len(candidates) {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return 0, false
	}
	return candidates[selected-1].Index, true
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

func menuRenderUsers(opts Options, cfg config, data menuDailyData, inboundIndex int) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	var selected *menuDailyInbound
	for i := range data.Inbounds.Value {
		if data.Inbounds.Value[i].Index == inboundIndex {
			selected = &data.Inbounds.Value[i]
			break
		}
	}
	page := menuPage{
		Breadcrumb:     i18n.T(cfg.lang, "menu.category.2"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         menuShortcutRows(cfg.lang, caps, "0"),
	}
	if selected == nil || selected.Users.State != menuDataKnown {
		page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.unavailable"), Tone: menuToneWarning, Card: true})
	} else {
		page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.users.hiddenCredentials"), Tone: menuToneMuted, Wrap: true, Card: true})
		page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.summary.users", len(selected.Users.Value)), Tone: menuToneMuted, Card: true})
		rows := make([]menuRow, 0, len(selected.Users.Value))
		for i, user := range selected.Users.Value {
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
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.summary.users", 0), Tone: menuToneMuted, Card: true})
		}
		page.Sections = []menuSection{{SeparatorBefore: true, Rows: rows}}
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
	menuRenderSelection(opts, cfg, caps, i18n.T(cfg.lang, "menu.users.select"), i18n.T(cfg.lang, "menu.users.prompt"), choices)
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
	if err != nil || index < 1 || index > len(users) {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return "", false
	}
	return strings.TrimSpace(users[index-1].DisplayName), true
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
		var failed struct {
			Entry struct {
				State string `json:"state"`
			} `json:"entry"`
		}
		state := "FAILED"
		if json.Unmarshal(raw.Bytes(), &failed) == nil && failed.Entry.State == "RECOVERY_REQUIRED" {
			state = failed.Entry.State
		}
		actionKey := "menu.action.addUser"
		if len(args) > 1 && args[1] == "remove" {
			actionKey = "menu.action.removeUser"
		}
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
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	if report.User.Email != "" {
		userLabel = report.User.Email
	}
	actionKey := "menu.action.addUser"
	if len(args) > 1 && args[1] == "remove" {
		actionKey = "menu.action.removeUser"
	}
	menuRenderUserMutationResult(opts, cfg, actionKey, report.Entry.State, userLabel)
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuRenderUserMutationResult(opts Options, cfg config, actionKey, state, userLabel string) {
	tone := menuToneMuted
	switch strings.ToUpper(state) {
	case "COMMITTED":
		tone = menuToneMuted
	case "RECOVERY_REQUIRED", "FAILED", "ROLLED_BACK":
		tone = menuToneError
	case "PREPARED", "APPLYING", "ROLLBACK_REQUIRED":
		tone = menuToneWarning
	}
	page := menuPage{
		Title: i18n.T(cfg.lang, actionKey),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.userChange.transaction", sanitizeMenuText(state)), Tone: tone, Card: true},
			{Text: fmt.Sprintf("%s: %s", i18n.T(cfg.lang, "menu.confirm.target"), sanitizeMenuText(userLabel)), Card: true},
		},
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
		fmt.Fprintf(opts.Out, "%s\n", i18n.T(cfg.lang, "menu.upstream.prompt"))
		for i, key := range []string{"reality", "ws", "grpc", "xhttp"} {
			fmt.Fprintf(opts.Out, "%d  %s\n", i+1, i18n.T(cfg.lang, "menu.upstream."+key))
		}
		fmt.Fprintf(opts.Out, "0  %s\n", i18n.T(cfg.lang, "menu.back"))
		line, ok := menuReadLine(ctx, scanner, opts, detectMenuTerminalCaps(opts.In, opts.Out))
		if !ok {
			return nil, false
		}
		upstreams := map[string]string{"1": "reality", "2": "ws", "3": "grpc", "4": "xhttp"}
		upstream, ok := upstreams[strings.TrimSpace(line)]
		if !ok {
			return nil, false
		}
		return []string{"--upstream", upstream}, true
	case "logs":
		fmt.Fprintf(opts.Out, "%s\n1  %s\n2  %s\n0  %s\n",
			i18n.T(cfg.lang, "menu.logs.prompt"),
			i18n.T(cfg.lang, "menu.logs.access"),
			i18n.T(cfg.lang, "menu.logs.error"),
			i18n.T(cfg.lang, "menu.back"))
		line, ok := menuReadLine(ctx, scanner, opts, detectMenuTerminalCaps(opts.In, opts.Out))
		if !ok {
			return nil, false
		}
		kind := map[string]string{"1": "access", "2": "error"}[strings.TrimSpace(line)]
		if kind == "" {
			return nil, false
		}
		return []string{"--kind", kind}, true
	case "backup-create":
		if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.backup") {
			menuRenderCancelled(opts, cfg)
			return nil, false
		}
		if cfg.root != "/" {
			return []string{"--container"}, true
		}
		return nil, true
	}
	return nil, true
}

func menuUserChange(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData, mode string, inboundIndex int, selectedUser string) (string, []string, bool) {
	read := func(prompt string) (string, bool) {
		writeWrapped(opts.Out, i18n.T(cfg.lang, prompt)+":", terminalColumns(opts))
		fmt.Fprintf(opts.Out, "%s ", menuPromptCursor(opts))
		line, ok := menuReadLine(ctx, scanner, opts, detectMenuTerminalCaps(opts.In, opts.Out))
		if !ok {
			return "", false
		}
		value := strings.TrimSpace(line)
		if value == "0" {
			menuRenderCancelled(opts, cfg)
			return "", false
		}
		return stripTerminalControls(value), true
	}
	identKey := "menu.prompt.email"
	identFlag := "--email"
	if mode == "remove-user" {
		identKey, identFlag = "menu.prompt.userIdentity", "--email"
	}
	ident, ok := selectedUser, selectedUser != ""
	if mode != "remove-user" {
		ident, ok = read(identKey)
	}
	if !ok || ident == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return "", nil, false
	}
	var args []string
	if mode == "add-user" {
		args = []string{identFlag, ident}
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
	verbKey := "menu.action.addUser"
	if mode == "remove-user" {
		verbKey = "menu.action.removeUser"
	}
	writeWrapped(opts.Out, fmt.Sprintf("%s · %s", i18n.T(cfg.lang, "menu.confirm.heading"), i18n.T(cfg.lang, verbKey)), terminalColumns(opts))
	writeWrapped(opts.Out, fmt.Sprintf("%s: %s", i18n.T(cfg.lang, "menu.confirm.target"), stripTerminalControls(ident)), terminalColumns(opts))
	for _, inbound := range data.Inbounds.Value {
		if inbound.Index == inboundIndex {
			inboundLabel := strings.TrimSpace(inbound.Tag)
			if inboundLabel == "" {
				inboundLabel = i18n.T(cfg.lang, "menu.unknown")
			}
			details := strings.TrimSpace(strings.Join([]string{inbound.Protocol, inbound.Network, inbound.Security}, " · "))
			if inbound.Port != "" {
				details = strings.TrimSpace(details + " · " + inbound.Port)
			}
			writeWrapped(opts.Out, fmt.Sprintf("%s: %s · %s", i18n.T(cfg.lang, "menu.userChange.inbound"), inboundLabel, details), terminalColumns(opts))
			break
		}
	}
	if cfg.root == "/" {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.confirm.rootUserChange"))
	}
	if mode == "remove-user" {
		if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.removeUser") {
			menuRenderCancelled(opts, cfg)
			return "", nil, false
		}
	} else if !menuConfirm(ctx, scanner, opts, cfg, "menu.confirm.addUser") {
		menuRenderCancelled(opts, cfg)
		return "", nil, false
	}
	return "xray", append([]string{"user", strings.TrimSuffix(mode, "-user")}, args...), true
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

func menuConfirm(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, messageKey string) bool {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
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
	languages := []string{"zh", "en", "fr", "fa", "ru", "ko"}
	asciiNames := []string{"Chinese", "English", "French", "Persian", "Russian", "Korean"}
	rows := make([]menuRow, 0, len(languages))
	for i, language := range languages {
		name := nativeLanguageName(language)
		if caps.ASCII {
			name = asciiNames[i]
		}
		marker := " "
		if language == cfg.lang {
			marker = "*"
		}
		rows = append(rows, menuRow{Text: fmt.Sprintf("%d%s  %s", i+1, marker, name)})
	}
	displayLang := cfg.lang
	if caps.ASCII {
		displayLang = "en"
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
		return cfg.lang
	}
	if cfg.langExplicit {
		writeWrapped(opts.Out, i18n.T(lang, "menu.language.temporary"), terminalColumns(opts))
		return lang
	}
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		writeWrapped(opts.Err, i18n.T(lang, "menu.language.temporary"), terminalColumns(opts))
		return lang
	}
	args := []string{"set", lang}
	if cfg.root != "/" {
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
	return lang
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
