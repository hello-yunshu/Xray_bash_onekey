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
		{key: "menu.action.changePort", cmd: "change set-inbound-port", mode: "change-port"},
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
		{key: "menu.action.updates", cmd: "update status"},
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
		if page == "" {
			renderHome(opts, cfg)
		} else {
			renderCategory(opts, cfg, page)
		}
		fmt.Fprintf(opts.Out, "%s › ", i18n.T(cfg.lang, "menu.prompt"))
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.inputTooLong"))
				return 2
			}
			return 0
		}
		// Do not rely on terminal input echo to terminate the prompt line. This
		// also keeps page redraws readable when stdin is piped or echo is disabled.
		fmt.Fprintln(opts.Out)
		choice := strings.TrimSpace(scanner.Text())
		switch strings.ToLower(choice) {
		case "0", "q", "quit", "exit":
			if page != "" {
				page = ""
				continue
			}
			return 0
		case "?":
			printHelp(opts, cfg.lang)
			continue
		case "l":
			cfg.lang = chooseMenuLanguage(scanner, opts, cfg)
			continue
		}
		if page == "" {
			if _, ok := menuActions[choice]; ok {
				page = choice
				continue
			}
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			continue
		}
		if choice == "b" || choice == "back" {
			page = ""
			continue
		}
		choices := menuActions[page]
		index, err := strconv.Atoi(choice)
		if err != nil || index < 1 || index > len(choices) {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			continue
		}
		selected := choices[index-1]
		if selected.mode == "language" {
			cfg.lang = chooseMenuLanguage(scanner, opts, cfg)
			continue
		}
		if selected.mode == "add-user" || selected.mode == "remove-user" {
			if cmd, rest, ok := menuUserChange(ctx, scanner, opts, cfg, selected.mode); ok {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, cfg, cmd, rest)
				fmt.Fprintln(opts.Out)
			}
			continue
		}
		if selected.mode == "backup-restore" {
			if args, ok := menuBackupRestore(ctx, scanner, opts, cfg); ok {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, cfg, "backup", append([]string{"restore"}, args...))
				fmt.Fprintln(opts.Out)
			}
			continue
		}
		if selected.mode == "uninstall" {
			if args, ok := menuUninstall(ctx, scanner, opts, cfg); ok {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, cfg, "xray", append([]string{"uninstall"}, args...))
				fmt.Fprintln(opts.Out)
			}
			continue
		}
		if selected.mode == "cert-cleanup" {
			menuCertCleanup(ctx, scanner, opts, cfg)
			continue
		}
		if selected.mode == "cert-status" {
			menuCertStatus(ctx, opts, cfg)
			continue
		}
		if selected.mode == "change-port" {
			if args, ok := menuChangePort(ctx, scanner, opts, cfg); ok {
				fmt.Fprintln(opts.Out)
				dispatchMenuCommand(ctx, opts, cfg, "change", append([]string{"set-inbound-port"}, args...))
				fmt.Fprintln(opts.Out)
			}
			continue
		}
		args, ok := menuArgs(scanner, opts, cfg, selected)
		if !ok {
			continue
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
	if !menuConfirm(scanner, opts, cfg, "menu.confirm.certCleanup") {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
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
	if !menuConfirm(scanner, opts, cfg, "menu.confirm.uninstall") {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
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
	indexRaw, ok := menuRead(scanner, opts, cfg, "menu.port.index")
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
	portRaw, ok := menuRead(scanner, opts, cfg, "menu.port.new")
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
	validator, ok := readDefault(scanner, opts, cfg, "menu.prompt.validator", validatorDefault)
	if !ok || validator == "" {
		return nil, false
	}
	service := ""
	if cfg.root == "/" {
		service, ok = menuRead(scanner, opts, cfg, "menu.prompt.service")
		if !ok || service == "" {
			return nil, false
		}
	}
	impact := fmt.Sprintf(i18n.T(cfg.lang, "menu.port.impact"), choice,
		stripTerminalControls(inbound.Tag), stripTerminalControls(inbound.Protocol), stripTerminalControls(inbound.Port), port)
	writeWrapped(opts.Out, impact, terminalColumns(opts))
	writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.port.transaction"), terminalColumns(opts))
	if !menuConfirm(scanner, opts, cfg, "menu.confirm.port") {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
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

func menuRead(scanner *bufio.Scanner, opts Options, cfg config, key string) (string, bool) {
	writeWrapped(opts.Out, i18n.T(cfg.lang, key), terminalColumns(opts))
	fmt.Fprint(opts.Out, "› ")
	if !scanner.Scan() {
		return "", false
	}
	value := stripTerminalControls(strings.TrimSpace(scanner.Text()))
	if value == "0" {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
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
	fmt.Fprint(opts.Out, "› ")
	if !scanner.Scan() {
		return nil, false
	}
	archive := stripTerminalControls(strings.TrimSpace(scanner.Text()))
	if archive == "0" {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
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
	if !menuConfirm(scanner, opts, cfg, "menu.confirm.restore") {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
		return nil, false
	}

	args := []string{"--archive", archive}
	if cfg.root != "/" {
		args = append(args, "--container")
	}
	return args, true
}

func renderHome(opts Options, cfg config) {
	width := terminalColumns(opts)
	color := menuColor(opts)
	title := i18n.T(cfg.lang, "menu.title")
	if width < 64 {
		writeWrapped(opts.Out, menuStyle(color, "1;36", title), width)
		fmt.Fprintf(opts.Out, "%s\n", Version)
	} else {
		writeWrapped(opts.Out, fmt.Sprintf("%s  %s", menuStyle(color, "1;36", title), Version), width)
	}
	renderStatusOverview(opts, cfg)
	if width >= 60 {
		fmt.Fprintln(opts.Out, strings.Repeat("-", min(width, 78)))
	}
	for _, id := range menuCategories {
		line := fmt.Sprintf("%s  %s", id, i18n.T(cfg.lang, "menu.category."+id))
		if width >= 68 {
			line += "  ·  " + i18n.T(cfg.lang, "menu.desc."+id)
		}
		writeWrapped(opts.Out, menuStyle(color, "1", line), width)
	}
	if width < 56 {
		fmt.Fprintf(opts.Out, "0  %s\n?  %s\nL  %s\n", i18n.T(cfg.lang, "menu.exit"), i18n.T(cfg.lang, "menu.help"), i18n.T(cfg.lang, "menu.language"))
	} else {
		fmt.Fprintf(opts.Out, "0  %s    ?  %s    L  %s\n", i18n.T(cfg.lang, "menu.exit"), i18n.T(cfg.lang, "menu.help"), i18n.T(cfg.lang, "menu.language"))
	}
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
	width := terminalColumns(opts)
	color := menuColor(opts)
	writeWrapped(opts.Out, fmt.Sprintf("%s › %s", menuStyle(color, "1;36", i18n.T(cfg.lang, "menu.breadcrumb")), i18n.T(cfg.lang, "menu.category."+id)), width)
	for i, action := range menuActions[id] {
		writeWrapped(opts.Out, fmt.Sprintf("%d  %s", i+1, menuStyle(color, "1", i18n.T(cfg.lang, action.key))), width)
	}
	if width < 48 {
		fmt.Fprintln(opts.Out, "────────────────────────")
	}
	if width < 56 {
		fmt.Fprintf(opts.Out, "0  %s\n?  %s\nL  %s\n", i18n.T(cfg.lang, "menu.back"), i18n.T(cfg.lang, "menu.help"), i18n.T(cfg.lang, "menu.language"))
	} else {
		fmt.Fprintf(opts.Out, "0  %s    ?  %s    L  %s\n", i18n.T(cfg.lang, "menu.back"), i18n.T(cfg.lang, "menu.help"), i18n.T(cfg.lang, "menu.language"))
	}
}

func menuArgs(scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) ([]string, bool) {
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
		if !scanner.Scan() {
			return nil, false
		}
		upstreams := map[string]string{"1": "reality", "2": "ws", "3": "grpc", "4": "xhttp"}
		upstream, ok := upstreams[strings.TrimSpace(scanner.Text())]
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
		if !scanner.Scan() {
			return nil, false
		}
		kind := map[string]string{"1": "access", "2": "error"}[strings.TrimSpace(scanner.Text())]
		if kind == "" {
			return nil, false
		}
		return []string{"--kind", kind}, true
	case "backup-create":
		if !menuConfirm(scanner, opts, cfg, "menu.confirm.backup") {
			fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
			return nil, false
		}
		if cfg.root != "/" {
			return []string{"--container"}, true
		}
		return nil, true
	}
	return nil, true
}

func menuUserChange(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, mode string) (string, []string, bool) {
	read := func(prompt string) (string, bool) {
		writeWrapped(opts.Out, i18n.T(cfg.lang, prompt)+":", terminalColumns(opts))
		fmt.Fprint(opts.Out, "› ")
		if !scanner.Scan() {
			return "", false
		}
		value := strings.TrimSpace(scanner.Text())
		if value == "0" {
			fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
			return "", false
		}
		return stripTerminalControls(value), true
	}
	identKey := "menu.prompt.email"
	identFlag := "--email"
	if mode == "remove-user" {
		identKey, identFlag = "menu.prompt.userIdentity", "--email"
	}
	ident, ok := read(identKey)
	if !ok || ident == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return "", nil, false
	}
	var args []string
	if mode == "add-user" {
		args = []string{identFlag, ident}
		if uuid, ok := read("menu.prompt.uuidOptional"); ok && uuid != "" {
			args = append(args, "--uuid", uuid)
		}
	}
	validatorDefault := "/usr/local/bin/xray"
	if cfg.root != "/" {
		validatorDefault = cfg.root + "/usr/local/bin/xray"
	}
	validator, ok := readDefault(scanner, opts, cfg, "menu.prompt.validator", validatorDefault)
	if !ok || validator == "" {
		return "", nil, false
	}
	args = append(args, "--validator", validator, "--sandbox", cfg.root)
	if cfg.root == "/" {
		service, ok := read("menu.prompt.service")
		if !ok || service == "" {
			return "", nil, false
		}
		args = append(args, "--service", service)
		if host.InContainer() {
			args = append(args, "--container")
		}
	}
	if mode == "remove-user" {
		args = append(args, identFlag, ident)
	}
	verbKey := "menu.action.addUser"
	if mode == "remove-user" {
		verbKey = "menu.action.removeUser"
	}
	writeWrapped(opts.Out, fmt.Sprintf("%s · %s", i18n.T(cfg.lang, "menu.confirm.heading"), i18n.T(cfg.lang, verbKey)), terminalColumns(opts))
	writeWrapped(opts.Out, fmt.Sprintf("%s: %s", i18n.T(cfg.lang, "menu.confirm.target"), stripTerminalControls(ident)), terminalColumns(opts))
	if cfg.root == "/" {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.confirm.rootUserChange"))
	}
	if mode == "remove-user" {
		if !menuConfirm(scanner, opts, cfg, "menu.confirm.removeUser") {
			fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
			return "", nil, false
		}
	} else if !menuConfirm(scanner, opts, cfg, "menu.confirm.addUser") {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.cancelled"))
		return "", nil, false
	}
	return "xray", append([]string{"user", strings.TrimSuffix(mode, "-user")}, args...), true
}

func readDefault(scanner *bufio.Scanner, opts Options, cfg config, prompt, defaultValue string) (string, bool) {
	writeWrapped(opts.Out, fmt.Sprintf("%s [%s]:", i18n.T(cfg.lang, prompt), defaultValue), terminalColumns(opts))
	fmt.Fprint(opts.Out, "› ")
	if !scanner.Scan() {
		return "", false
	}
	value := strings.TrimSpace(scanner.Text())
	if value == "0" {
		return "", false
	}
	if value == "" {
		return defaultValue, true
	}
	return stripTerminalControls(value), true
}

func menuConfirm(scanner *bufio.Scanner, opts Options, cfg config, messageKey string) bool {
	writeWrapped(opts.Out, i18n.T(cfg.lang, messageKey), terminalColumns(opts))
	writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.confirm.defaultNo"), terminalColumns(opts))
	writeWrapped(opts.Out, fmt.Sprintf("1  %s    0  %s", i18n.T(cfg.lang, "menu.confirm.yes"), i18n.T(cfg.lang, "menu.cancel")), terminalColumns(opts))
	fmt.Fprint(opts.Out, "› ")
	if !scanner.Scan() {
		return false
	}
	return strings.TrimSpace(scanner.Text()) == "1"
}

func chooseMenuLanguage(scanner *bufio.Scanner, opts Options, cfg config) string {
	for i, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		fmt.Fprintf(opts.Out, "%d  %s\n", i+1, nativeLanguageName(language))
	}
	fmt.Fprintf(opts.Out, "0  %s\n%s › ", i18n.T(cfg.lang, "menu.cancel"), i18n.T(cfg.lang, "menu.prompt"))
	if !scanner.Scan() {
		return cfg.lang
	}
	choice, _ := strconv.Atoi(strings.TrimSpace(scanner.Text()))
	fmt.Fprintln(opts.Out)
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
