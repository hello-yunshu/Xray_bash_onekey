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
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/compat"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

type menuChoice struct {
	// ID is an optional stable route identity for IA references and legacy
	// numeric shortcuts. When empty, mode+cmd uniquely identify the action.
	ID     string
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
		{key: "menu.action.editConfig", cmd: "xray config edit", mode: "config-edit"},
		{ID: "nginx-files", key: "menu.action.nginxFiles", cmd: "xray nginx-files list", mode: "nginx-files"},
	},
	"2": {
		{key: "menu.action.users", cmd: "xray user list", mode: "users"},
		{key: "menu.action.addUser", cmd: "xray user add", mode: "add-user"},
		{key: "menu.action.removeUser", cmd: "xray user remove", mode: "remove-user"},
	},
	"3": {
		{ID: "guard-status", key: "menu.action.guardStatus", cmd: "xray guard show", mode: "guard-status"},
		{key: "menu.action.guardPolicy", cmd: "xray guard set", mode: "guard-policy"},
		{ID: "net-firewall-status", key: "menu.action.firewall", cmd: "net firewall status", mode: "firewall-status"},
		{ID: "firewall-apply", key: "menu.action.firewallApply", cmd: "net firewall apply", mode: "confirm-net"},
		{ID: "firewall-revert", key: "menu.action.firewallRevert", cmd: "net firewall revert", mode: "confirm-net"},
		{ID: "tcp-status", key: "menu.action.tcp", cmd: "tcp status", mode: "tcp-status"},
		{ID: "tcp-plan", key: "menu.action.tcpPlan", cmd: "tcp plan"},
		{ID: "tcp-apply", key: "menu.action.tcpApply", cmd: "tcp apply", mode: "tcp-confirm"},
		{ID: "tcp-rollback", key: "menu.action.tcpRollback", cmd: "tcp rollback", mode: "tcp-confirm"},
		{ID: "fail2ban-status", key: "menu.action.fail2ban", cmd: "fail2ban status", mode: "fail2ban-status"},
		{key: "menu.action.fail2banInstall", cmd: "fail2ban install", mode: "confirm-system"},
		{key: "menu.action.balance", cmd: "xray balance list", mode: "balance"},
		{key: "menu.action.blockStatus", cmd: "xray block status", mode: "xray-block-status"},
		{key: "menu.action.blockApply", cmd: "xray block apply", mode: "xray-block-apply"},
		{key: "menu.action.blockOff", cmd: "xray block off", mode: "xray-block-remove"},
		{key: "menu.action.balanceAdd", cmd: "xray balance add", mode: "balance-add"},
		{key: "menu.action.balanceRemove", cmd: "xray balance remove", mode: "balance-remove"},
		{key: "menu.action.relayEdit", cmd: "xray config edit", mode: "relay-edit"},
		{ID: "fail2ban-uninstall", key: "menu.action.fail2banUninstall", cmd: "fail2ban uninstall", mode: "fail2ban-uninstall"},
	},
	"4": {
		{key: "menu.action.certs", cmd: "xray cert status", mode: "cert-status"},
		{key: "menu.action.certRenewCheck", cmd: "xray cert renew", mode: "cert-renew-check"},
		{key: "menu.action.certIssue", cmd: "xray cert issue", mode: "cert-issue"},
		{key: "menu.action.schedule", cmd: "schedule status", mode: "schedule-status"},
		{key: "menu.action.certCleanup", cmd: "xray cert clear", mode: "cert-cleanup"},
		{key: "menu.action.certRenewNow", cmd: "schedule run --jobs cert-renew", mode: "cert-renew-now"},
		{key: "menu.action.scheduleInstall", cmd: "schedule install", mode: "cert-schedule-install"},
		{key: "menu.action.scheduleRemove", cmd: "schedule remove", mode: "cert-schedule-remove"},
	},
	"5": {
		{ID: "status", key: "menu.action.status", cmd: "status"},
		{ID: "ops", key: "menu.action.ops", cmd: "ops summary"},
		{ID: "doctor", key: "menu.action.doctor", cmd: "doctor"},
		{ID: "stats", key: "menu.action.stats", cmd: "stats"},
		{key: "menu.action.logs", cmd: "xray logs show", mode: "logs"},
		{key: "menu.action.logsFollow", cmd: "xray logs show", mode: "logs-follow"},
		{ID: "service-status", key: "menu.action.services", cmd: "service status"},
		{ID: "service-start", key: "menu.action.serviceStart", cmd: "service start", mode: "service-start"},
		{ID: "service-stop", key: "menu.action.serviceStop", cmd: "service stop", mode: "service-stop"},
		{ID: "service-restart", key: "menu.action.serviceRestart", cmd: "service restart", mode: "service-restart"},
		{ID: "rill", key: "menu.action.rill", cmd: "rill status", mode: "rill-status"},
		{key: "menu.action.statsSample", cmd: "stats --watch --samples 3", mode: "traffic-sample"},
		{ID: "speedtest", key: "menu.action.speedtest", cmd: "speedtest", mode: "speedtest"},
		// New numeric routes are appended so legacy positions 1..13 never change.
		{ID: "logs-clean", key: "menu.action.logsClean", cmd: "xray logs clean", mode: "logs-clean"},
		{ID: "service-reload", key: "menu.action.serviceReload", cmd: "service reload", mode: "service-reload"},
		{ID: "service-logs", key: "menu.action.serviceLogs", cmd: "service logs", mode: "service-logs"},
		{ID: "logs-rotate", key: "menu.action.logsRotate", cmd: "xray logs rotate", mode: "logs-rotate"},
		{ID: "traffic-iftop", key: "menu.action.trafficIftop", cmd: "xray traffic", mode: "traffic-iftop"},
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
		{key: "menu.action.updateScript", cmd: "update apply --script", mode: "update-script"},
		{key: "menu.action.updateApply", cmd: "update apply", mode: "update-apply"},
		{key: "menu.action.scheduleAutoUpdate", cmd: "schedule install --auto-update", mode: "schedule-auto-update"},
		{ID: "update-channel-configure", key: "menu.action.updateChannelConfigure", cmd: "update configure", mode: "update-channel-configure"},
	},
	"6-components": {
		{key: "menu.action.componentChannelConfigure", mode: "component-channel-configure"},
		{key: "menu.action.componentXray", cmd: "update xray", mode: "component-xray"},
		{key: "menu.action.componentNginx", cmd: "update nginx", mode: "component-nginx"},
		{key: "menu.action.geodataUpdate", cmd: "schedule run --jobs geodata-refresh", mode: "geodata-update"},
		{key: "menu.action.geodataScheduleStatus", cmd: "schedule status", mode: "geodata-status"},
		{key: "menu.action.geodataScheduleInstall", cmd: "schedule install", mode: "geodata-schedule-install"},
		{key: "menu.action.geodataScheduleRemove", cmd: "schedule remove", mode: "geodata-schedule-remove"},
	},
	"6-backups": {
		{key: "menu.action.backupCreate", cmd: "backup create", mode: "backup-create"},
		{key: "menu.action.backupVerify", cmd: "backup verify", mode: "backup-verify"},
		{key: "menu.action.backupRestore", cmd: "backup restore", mode: "backup-restore"},
		{key: "menu.action.backupRecover", cmd: "backup recover", mode: "backup-recover"},
	},
	"6-migration": {
		{key: "menu.action.migrationLadder", mode: "migration"},
		{key: "menu.action.repairPreview", cmd: "repair --dry-run", mode: "repair-preview"},
		{key: "menu.action.migrationAudit", cmd: "bridge audit", mode: "bridge-audit"},
	},
	"7": {
		{key: "menu.action.language", mode: "language"},
		{key: "menu.action.help", cmd: "help"},
		{key: "menu.action.version", cmd: "version"},
		{key: "menu.settings.terminal.title", mode: "settings-terminal"},
		{key: "menu.settings.cli.title", mode: "settings-cli"},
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
	shareHost := ""
	menuSessionLang = ""
	for {
		if err := ctx.Err(); err != nil {
			fmt.Fprintln(opts.Out)
			return 130
		}
		// A task page can change the language through its own "L" key but does
		// not own this loop's config, so the choice is taken from the session
		// record. Without it the operator is told the change applies to this
		// session and then sees the old language on the very next frame.
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		if menuSessionLang != "" && !caps.ASCII {
			cfg.lang = menuSessionLang
		} else if !cfg.langExplicit && !caps.ASCII {
			if paths, err := host.NewPaths(cfg.root); err == nil {
				cfg.lang = readLanguagePreference(paths)
			}
		}
		displayCfg := menuSessionConfig(cfg)
		data := readMenuDailyData(ctx, cfg.root, displayCfg.lang)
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
		choice := menuASCIIDecimalDigits(strings.TrimSpace(line))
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
			// A group page may reserve L for "all tasks". Other pages keep the
			// global language shortcut.
			if _, handled := menuIAHandleChoice(page, choice); !handled {
				cfg.lang = chooseMenuLanguage(ctx, scanner, opts, cfg)
				continue
			}
		}
		if page == "" {
			if data.Legacy.State == menuDataKnown {
				switch strings.ToLower(choice) {
				case "d":
					menuDoctorTask(ctx, scanner, opts, displayCfg)
					continue
				case "m":
					// The legacy page reviews the migration plan, so it opens the
					// ladder that owns preflight, validation, activation and the
					// rollback instead of a bare read-only audit.
					menuMigrationTask(ctx, scanner, opts, displayCfg, data)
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
			if menuRoleIsRelay(data) {
				switch strings.ToLower(choice) {
				case "1":
					menuRelayInfoTask(ctx, scanner, opts, displayCfg, data)
					continue
				case "2":
					menuRelayEditTask(ctx, scanner, opts, displayCfg, data)
					continue
				case "3":
					menuServiceStatusPage(ctx, scanner, opts, displayCfg)
					continue
				case "4":
					menuUpdateCheck(ctx, scanner, opts, displayCfg)
					continue
				case "5", "d":
					menuDoctorTask(ctx, scanner, opts, displayCfg)
					continue
				case "6":
					menuServiceLogsTask(ctx, scanner, opts, displayCfg)
					continue
				case "7", "l":
					cfg.lang = chooseMenuLanguage(ctx, scanner, opts, cfg)
					continue
				case "8":
					menuUninstallTask(ctx, scanner, opts, displayCfg)
					continue
				default:
					fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
					continue
				}
			}
			switch strings.ToLower(choice) {
			case "d":
				menuDoctorTask(ctx, scanner, opts, displayCfg)
				continue
			case "m":
				menuBridgeAuditTask(ctx, scanner, opts, displayCfg, data)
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
				// G-05: an unknown top-level key must read as "invalid choice".
				// notApplicable is reserved for actions that exist but are disabled
				// in this state; the only legacy numeric category is "2".
				if _, known := menuActions[choice]; !known && choice != "2" {
					fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
					continue
				}
				fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.notApplicable"))
				continue
			}
			if choice == "2" {
				if menuRoleIsRelay(data) {
					fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.notApplicable"))
					continue
				}
				// Users is an object workspace, not a launcher for three
				// separate commands. Select an inbound only when necessary;
				// the workspace owns A/S/C/U/R and explicit object selection.
				// It shares the legacy category page's core transactions.
				if inboundIndex, ok := menuSelectInbound(ctx, scanner, opts, displayCfg, data); ok {
					menuUsersPage(ctx, scanner, opts, displayCfg, data, inboundIndex)
				}
				continue
			}
			if _, ok := menuActions[choice]; ok {
				page = choice
				continue
			}
			fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
			continue
		}
		if target, ok := menuIAHandleChoice(page, choice); ok {
			// Group letters such as B for Balancing are contextual shortcuts on
			// the group page. 0 remains the stable Back key; on task pages with no
			// matching group letter, b/back retains its historical behaviour.
			page = target
			continue
		}
		if choice == "b" || choice == "back" {
			page = menuPageParents[page]
			continue
		}
		choices := menuActions[page]
		index, err := menuAtoi(choice)
		if err != nil || index < 1 || index > len(choices) {
			fmt.Fprintln(opts.Err, i18n.T(displayCfg.lang, "menu.invalid"))
			continue
		}
		selected := choices[index-1]
		if legacy, ok := menuIALegacyChoice(page, choice); ok {
			selected = legacy
		}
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
		if runMenuSettingsTask(ctx, scanner, opts, displayCfg, selected) {
			continue
		}
		if selected.mode == "add-user" || selected.mode == "remove-user" {
			if cmd, rest, ok := menuUserChange(ctx, scanner, opts, displayCfg, data, selected.mode, *inboundIndex, shareUser); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuUserMutation(ctx, scanner, opts, displayCfg, cmd, rest, flagValue(rest, "--email"), func(ctx context.Context, resultCfg config, newUser string) {
					hostValue, hostOK := menuShareHostForUser(ctx, scanner, opts, resultCfg, newUser, menuInboundNodeLabel(data, *inboundIndex), shareHost)
					if hostOK {
						shareHost = hostValue
						menuUsersShareWithHost(ctx, scanner, opts, resultCfg, newUser, *inboundIndex, hostValue, false)
					}
				})
				fmt.Fprintln(opts.Out)
			} else {
				menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			}
			continue
		}
		if selected.mode == "relay-edit" {
			menuRelayEditTask(ctx, scanner, opts, displayCfg, data)
			continue
		}
		if runMenuMaintenanceTask(ctx, scanner, opts, displayCfg, selected, data) {
			continue
		}
		if runMenuNetworkTask(ctx, scanner, opts, displayCfg, selected, data) {
			continue
		}
		if runMenuTCPStatusTask(ctx, scanner, opts, displayCfg, selected) {
			continue
		}
		if runMenuRillStatusTask(ctx, scanner, opts, displayCfg, selected) {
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
			menuUninstallTask(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "cert-cleanup" {
			menuCertCleanup(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "doctor" || selected.cmd == "doctor" {
			menuDoctorTask(ctx, scanner, opts, displayCfg)
			continue
		}
		if routeID := menuRouteID(selected); routeID == "service-status" || routeID == "service-start" ||
			routeID == "service-stop" || routeID == "service-restart" || routeID == "service-reload" || routeID == "service-logs" {
			menuServiceTask(ctx, scanner, opts, displayCfg, routeID)
			continue
		}
		if selected.mode == "logs-clean" {
			menuLogsCleanTask(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "logs-rotate" {
			menuLogsRotateTask(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "logs" || selected.mode == "logs-follow" {
			menuLogsTask(ctx, scanner, opts, displayCfg, selected.mode == "logs-follow")
			continue
		}
		if menuRouteID(selected) == "stats" {
			menuStatsTask(ctx, scanner, opts, displayCfg)
			continue
		}
		if menuRouteID(selected) == "ops" {
			menuOpsTask(ctx, scanner, opts, displayCfg)
			continue
		}
		if menuRouteID(selected) == "status" {
			menuStatusTask(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "bridge-audit" {
			menuBridgeAuditTask(ctx, scanner, opts, displayCfg, data)
			continue
		}
		if selected.cmd == "show" || selected.cmd == "config inspect" {
			menuNodeTask(ctx, scanner, opts, displayCfg, data, selected.cmd == "config inspect")
			continue
		}
		if selected.mode == "cert-status" {
			menuCertStatus(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "update-channel-configure" {
			menuConfigureReleaseChannel(ctx, scanner, opts, displayCfg)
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
		if selected.mode == "update-apply" || selected.mode == "update-script" {
			menuUpdateApply(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "schedule-auto-update" {
			menuMaintenanceScheduleInstall(ctx, scanner, opts, displayCfg, "auto-update")
			continue
		}
		if selected.mode == "geodata-status" {
			menuGeodataStatus(ctx, opts, displayCfg)
			menuPauseAfterOutput(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "public-port" {
			// The task owns its result page, retry and return shortcut; a generic
			// pause here would duplicate the Back affordance and append a raw
			// command exit code after the page.
			menuPublicPortTask(ctx, scanner, opts, displayCfg, data)
			continue
		}
		if selected.mode == "config-edit" {
			menuConfigEditTask(ctx, scanner, opts, displayCfg, data)
			continue
		}
		if selected.mode == "migration" {
			menuMigrationTask(ctx, scanner, opts, displayCfg, data)
			continue
		}
		if selected.mode == "component-xray" || selected.mode == "component-nginx" {
			component := "xray"
			if selected.mode == "component-nginx" {
				component = "nginx"
			}
			menuComponentUpdateTask(ctx, scanner, opts, displayCfg, component)
			continue
		}
		if selected.mode == "component-channel-configure" {
			menuConfigureComponentChannel(ctx, scanner, opts, displayCfg)
			continue
		}
		if selected.mode == "schedule-status" || selected.mode == "geodata-status" {
			menuScheduleStatusPage(ctx, scanner, opts, displayCfg, selected.mode == "geodata-status")
			continue
		}
		if selected.mode == "geodata-update" {
			menuGeoDataTask(ctx, scanner, opts, displayCfg, data)
			continue
		}
		if selected.mode == "cert-renew-now" {
			menuCertRenewTask(ctx, scanner, opts, displayCfg, data)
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
			hostValue, ok := menuShareHostForUser(ctx, scanner, opts, displayCfg, shareUser, menuInboundNodeLabel(data, *inboundIndex), shareHost)
			if ok {
				shareHost = hostValue
				menuUsersShareWithHost(ctx, scanner, opts, displayCfg, shareUser, *inboundIndex, hostValue, false)
			}
			continue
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
		if selected.mode == "traffic-iftop" {
			menuTrafficIftop(ctx, scanner, opts, displayCfg)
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
	prefix := "  "
	if label != "" {
		prefix += label + " "
	}
	prefix += cursor + " "
	if caps.Color {
		_, _ = io.WriteString(out, styleMenuCard(menuToneInput, prefix))
		return
	}
	_, _ = io.WriteString(out, prefix)
}

// menuRenderCancelled is the "nothing was written" notice for a declined
// confirmation inside a menu list. It deliberately renders only the notice: the
// caller re-renders its own page right after this returns, so a title, footer or
// prompt here would stack a second action bar under the page's own one (the
// remove-user screen showed "0 Return to Users" directly above "0 Back"). Task
// flows that end on the cancel page itself use menuRenderTaskCancelled, which
// owns a complete frame.
func menuRenderCancelled(opts Options, cfg config) {
	cfg = menuSessionConfig(cfg)
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	renderTerminalMenuPage(opts.Out, caps, menuPage{
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.cancelled"), Tone: menuToneMuted, Wrap: true, Card: true},
		},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	})
}

// menuRenderTaskCancelled keeps the task's own frame, so the cancel page reads
// "Users / Add a user" and returns to that task instead of a generic back. It is
// read-only, so it advertises and honours the same ?/L keys as every other
// navigation-level page. build receives the live config so the title and
// breadcrumb follow a language change as well; they were translated by the
// caller when this took a finished page.
func menuRenderTaskCancelled(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, build func(config) menuPage, returnKey string) {
	menuReadonlyPage(ctx, scanner, opts, cfg, func(c config) menuPage {
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		page := build(c)
		page.Summary = []menuRow{
			{Text: i18n.T(c.lang, "menu.cancelled"), Tone: menuToneMuted, Card: true, Wrap: true},
		}
		page.Sections = nil
		page.Footer = menuShortcutRows(c.lang, caps, "0", returnKey)
		page.OverflowNotice = i18n.T(c.lang, "menu.overflow")
		page.Prompt = ""
		return page
	})
}

func menuShortcutRows(lang string, caps menuTerminalCaps, navigationKey, navigationMessage string) []menuRow {
	shortcut := func(key, message string) string {
		label := i18n.T(lang, message)
		if lang == "fa" && !caps.ASCII {
			// Start with the localized label so a native RTL terminal keeps a
			// wrapped shortcut row aligned with the other Persian toolbar rows.
			return label + "  " + key
		}
		return key + "  " + label
	}
	languageMessage := "menu.language.short"
	if caps.Columns > 60 {
		languageMessage = "menu.language"
	}
	items := []string{
		shortcut(navigationKey, navigationMessage),
		shortcut("?", "menu.help"),
		shortcut("L", languageMessage),
	}
	separator := "   ·   "
	if caps.Columns <= 60 {
		// The reference narrow footer uses two spaces, not a wide dotted
		// separator. Reclaiming those columns keeps L on the same line.
		separator = "  "
	}
	combined := strings.Join(items, separator)
	// The renderer adds the shared two-column gutter; budget it so a 40-column
	// terminal never wraps the shortcut toolbar unintentionally.
	limit := max(1, caps.Columns-2)
	if displayColumns(combined) <= limit {
		return []menuRow{{Text: combined, Tone: menuToneShortcut}}
	}
	first := items[0] + separator + items[1]
	if displayColumns(first) <= limit {
		return []menuRow{{Text: first, Tone: menuToneShortcut}, {Text: items[2], Tone: menuToneShortcut}}
	}
	return []menuRow{{Text: items[0], Tone: menuToneShortcut}, {Text: items[1], Tone: menuToneShortcut}, {Text: items[2], Tone: menuToneShortcut}}
}

// menuCertStatus renders the shared certificate/scheduler status JSON as
// localized menu copy. It is read-only and leaves CLI machine output unchanged.
func menuCertStatus(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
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
	// The certificate page is read-only prose: build it from the language the
	// page is currently showing so "L" repaints every row, not only the footer.
	buildRows := func(c config) []menuRow {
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
				return i18n.T(c.lang, "menu.certStatus.yes")
			}
			return i18n.T(c.lang, "menu.certStatus.no")
		}
		rows := []menuRow{{
			Text: fmt.Sprintf(i18n.T(c.lang, "menu.certStatus.statusLine"),
				i18n.T(c.lang, stateKey), yesNo(status.KeyPresent)),
			Tone: menuToneNormal, Card: true, Wrap: true,
		}}
		if !inspection.Missing {
			notBefore, notAfter, renewAt := inspection.NotBefore, inspection.NotAfter, inspection.RenewAt
			if notBefore == "" {
				notBefore = i18n.T(c.lang, "menu.certStatus.notRecorded")
			}
			if notAfter == "" {
				notAfter = i18n.T(c.lang, "menu.certStatus.notRecorded")
			}
			if renewAt == "" {
				renewAt = i18n.T(c.lang, "menu.certStatus.notRecorded")
			}
			window := i18n.T(c.lang, "menu.certStatus.notRecorded")
			if duration, err := time.ParseDuration(inspection.RenewBefore); err == nil && duration > 0 {
				key, count := "menu.certStatus.durationMinutes", int(duration/time.Minute)
				switch {
				case duration%(24*time.Hour) == 0:
					key, count = "menu.certStatus.durationDays", int(duration/(24*time.Hour))
				case duration%time.Hour == 0:
					key, count = "menu.certStatus.durationHours", int(duration/time.Hour)
				}
				window = fmt.Sprintf(i18n.T(c.lang, key), count)
			}
			rows = append(rows, menuRow{
				Text: fmt.Sprintf(i18n.T(c.lang, "menu.certStatus.validityLine"),
					notBefore, notAfter, inspection.ElapsedDays, inspection.RemainingDays,
					renewAt, window),
				Tone: menuToneMuted, Card: true, Wrap: true,
			})
		}
		renewal := status.Renewal
		timer := renewal.Timer
		if timer == "" {
			timer = i18n.T(c.lang, "menu.certStatus.notRecorded")
		} else if timer == "not-installed" {
			timer = i18n.T(c.lang, "menu.certStatus.timerNotInstalled")
		} else if timer == "installed" {
			timer = i18n.T(c.lang, "menu.certStatus.timerInstalled")
		} else {
			switch strings.ToLower(timer) {
			case "active":
				timer = i18n.T(c.lang, "menu.certStatus.timerActive")
			case "inactive":
				timer = i18n.T(c.lang, "menu.certStatus.timerInactive")
			case "failed":
				timer = i18n.T(c.lang, "menu.certStatus.timerFailed")
			}
		}
		lastRun, lastResult := renewal.LastRun, renewal.LastResult
		if lastRun == "" {
			lastRun = i18n.T(c.lang, "menu.certStatus.notRecorded")
		}
		if lastResult == "" {
			lastResult = i18n.T(c.lang, "menu.certStatus.notRecorded")
		} else {
			switch strings.ToLower(lastResult) {
			case "ok", "success":
				lastResult = i18n.T(c.lang, "menu.certStatus.resultOK")
			case "failed", "failure":
				lastResult = i18n.T(c.lang, "menu.certStatus.resultFailed")
			case "skipped":
				lastResult = i18n.T(c.lang, "menu.certStatus.resultSkipped")
			}
		}
		rows = append(rows, menuRow{
			Text: fmt.Sprintf(i18n.T(c.lang, "menu.certStatus.renewalLine"),
				yesNo(renewal.Configured), yesNo(renewal.JobEnabled), stripTerminalControls(timer),
				stripTerminalControls(lastRun), stripTerminalControls(lastResult), yesNo(renewal.Alert)),
			Tone: menuToneMuted, Card: true, Wrap: true,
		})
		// One frame, one footer: the status is the page body, not a trailing block
		// printed after the menu, and the caller no longer appends a second prompt.
		return rows
	}
	helpKeys := []string{"menu.action.certRenewCheck"}
	switch {
	case status.Certificate.UserManaged:
		helpKeys = append(helpKeys, "menu.certRenew.state.userManaged")
	case status.Certificate.Missing:
		helpKeys = append(helpKeys, "menu.certRenew.state.missing")
	case status.Certificate.Due || status.Certificate.Expired:
		helpKeys = append(helpKeys, "menu.home.certDueAdvice")
	}
	menuDetailPageRows(ctx, scanner, opts, cfg, "menu.certStatus.heading", "menu.back", buildRows, helpKeys...)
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
	SchemaVersion            int      `json:"schemaVersion"`
	Installed                bool     `json:"installed"`
	IntervalSeconds          int      `json:"intervalSeconds"`
	Jobs                     []string `json:"jobs"`
	DegradedJobs             []string `json:"degradedJobs"`
	Timer                    string   `json:"timer"`
	ReleaseChannelConfigured bool     `json:"releaseChannelConfigured"`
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

func menuConfigureReleaseChannel(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	manifestURL, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title:      i18n.T(c.lang, "menu.action.updateChannelConfigure"),
			Breadcrumb: i18n.T(c.lang, "menu.group.updates"),
			Summary: []menuRow{
				{Text: i18n.T(c.lang, "menu.update.channel.explainer"), Tone: menuToneNormal, Card: true, Wrap: true},
				{Text: i18n.T(c.lang, "menu.component.channel.signatureOnly"), Tone: menuToneWarning, Card: true, Wrap: true},
			},
			Prompt:    i18n.T(c.lang, "menu.component.channel.prompt"),
			Help:      []menuRow{{Text: i18n.T(c.lang, "menu.component.channel.help"), Tone: menuToneMuted, Card: true, Wrap: true}},
			Sensitive: true,
			Validate: func(value string) string {
				if release.ValidateManifestURL(value) != nil {
					return i18n.T(c.lang, "menu.component.channel.invalid")
				}
				return ""
			},
		}
	})
	if !ok || ctx.Err() != nil {
		return
	}
	page := menuPage{
		Title:      i18n.T(cfg.lang, "menu.action.updateChannelConfigure"),
		Breadcrumb: i18n.T(cfg.lang, "menu.group.updates"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.update.channel.confirmImpact"), Tone: menuToneNormal, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) || ctx.Err() != nil {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"configure", "--manifest-url", manifestURL, "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, _ := menuDispatchJSONErr(ctx, opts, cfg, "update", args)
	var saved release.Channel
	if code != 0 || json.Unmarshal(raw, &saved) != nil || saved.SchemaVersion == 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:   i18n.T(cfg.lang, "menu.action.updateChannelConfigure"),
			Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.component.channel.saveFailed"), Tone: menuToneError, Card: true, Wrap: true}},
		}, nil, "menu.back")
		return
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:   i18n.T(cfg.lang, "menu.action.updateChannelConfigure"),
		Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.update.channel.saved"), Tone: menuToneSuccess, Card: true, Wrap: true}},
	}, nil, "menu.back")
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
		menuRenderUpdateResultPage(opts, cfg, menuUpdateStatusMissingChannelPage(cfg.lang))
		if menuWaitForUpdateStatusAction(ctx, scanner, opts, cfg) == "configure" {
			menuConfigureReleaseChannel(ctx, scanner, opts, cfg)
		}
		return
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
	report, err := release.Check(ctx, cfg.root, "")
	if err != nil || !report.Verified {
		menuRenderUpdateResult(opts, cfg, "menu.action.updates", []menuRow{
			{Text: i18n.T(cfg.lang, "menu.update.error"), Tone: menuToneError, Wrap: true, Card: true},
			{Text: menuUpdateCheckReason(cfg.lang, report, err), Tone: menuToneWarning, Wrap: true, Card: true},
		})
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

// menuUpdateCheckReason uses the completed phases of the core check to give
// actionable guidance without exposing a manifest URL or the raw transport error.
func menuUpdateCheckReason(lang string, report release.CheckReport, err error) string {
	switch {
	case errors.Is(err, release.ErrNotConfigured):
		return i18n.T(lang, "menu.update.status.notConfigured")
	case errors.Is(err, release.ErrDowngrade):
		return i18n.T(lang, "menu.update.check.refusedDowngrade")
	case report.LatestVersion == "":
		return i18n.T(lang, "menu.update.check.manifestUnverified")
	case report.State == "":
		return i18n.T(lang, "menu.update.check.noCompatibleAsset")
	default:
		return i18n.T(lang, "menu.update.check.assetUnverified")
	}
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

func menuUpdateStatusMissingChannelPage(lang string) menuPage {
	return menuPage{
		Title: i18n.T(lang, "menu.action.updateStatus"),
		Summary: []menuRow{
			{Text: i18n.T(lang, "menu.update.status.notConfigured"), Tone: menuToneWarning, Wrap: true, Card: true},
			{Text: "C  " + i18n.T(lang, "menu.action.updateChannelConfigure"), Tone: menuToneAction},
		},
		Footer: []menuRow{{Text: "0  " + i18n.T(lang, "menu.back"), Tone: menuToneShortcut}},
	}
}

func menuRenderUpdateResultPage(opts Options, cfg config, page menuPage) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	if page.Prompt == "" {
		page.Prompt = i18n.T(cfg.lang, "menu.prompt")
	}
	if page.OverflowNotice == "" {
		page.OverflowNotice = i18n.T(cfg.lang, "menu.overflow")
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuRenderUpdateResult(opts Options, cfg config, titleKey string, rows []menuRow) {
	menuRenderUpdateResultPage(opts, cfg, menuPage{
		Title:   i18n.T(cfg.lang, titleKey),
		Summary: rows,
		Footer:  []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.back"), Tone: menuToneShortcut}},
	})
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

func menuEditPortArgs(port int, direct bool, extra ...string) []string {
	args := []string{"config", "edit", "--public-port", strconv.Itoa(port)}
	if direct {
		args = append(args, "--port", strconv.Itoa(port))
	}
	return append(args, extra...)
}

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

var menuBackupCreateDispatch = menuDispatchJSONErr

// menuBackupCreate keeps the CLI backup implementation as the single business
// core while presenting its typed JSON report as a product result page.
func menuBackupCreate(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	confirmed := menuConfirmPage(ctx, scanner, opts, cfg, menuPage{
		Title: i18n.T(cfg.lang, "menu.action.backupCreate"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.confirm.backup"), Tone: menuToneNormal, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	})
	if !confirmed {
		menuRenderTaskCancelled(ctx, scanner, opts, cfg, func(c config) menuPage {
			return menuPage{Title: i18n.T(c.lang, "menu.action.backupCreate")}
		}, "menu.back")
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
	code, outRaw, errRaw := menuBackupCreateDispatch(ctx, opts, cfg, "backup", args)
	out.Write(outRaw)
	errOut.Write(errRaw)
	if code != 0 {
		message := strings.TrimSpace(errOut.String())
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.backup.result.failed"), Tone: menuToneError, Card: true}}
		lockReason := "another update holds the lock; retry after it finishes"
		for _, prefixLang := range []string{cfg.lang, "en"} {
			prefix := strings.TrimSpace(i18n.T(prefixLang, "operation_failed", ""))
			if prefix != "" && strings.HasPrefix(message, prefix) {
				if strings.TrimSpace(strings.TrimPrefix(message, prefix)) == lockReason {
					message = i18n.T(cfg.lang, "menu.backup.error.updateLockedRetry")
				}
				break
			}
		}
		if message == lockReason {
			message = i18n.T(cfg.lang, "menu.backup.error.updateLockedRetry")
		}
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
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.action.backupCreate"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.backup.result.created"), Tone: menuToneHealthy, Wrap: true, Card: true},
			{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.backup.result.files"), report.Files, report.Bytes), Tone: menuToneMuted, Wrap: true, Card: true},
			{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.backup.result.archive"), sanitizeMenuText(report.Archive)), Tone: menuToneMuted, Wrap: true, Card: true},
			{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.backup.result.sha256"), report.ArchiveSHA256), Tone: menuToneMuted, Wrap: true, Card: true},
		},
	}
	action := menuShowResult(ctx, scanner, opts, cfg, page, []menuResultOption{{Key: "1", LabelKey: "menu.action.backupVerify"}}, "menu.back")
	if action == "1" {
		menuMaintenanceVerifyArchive(ctx, scanner, opts, cfg, report.Archive)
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
	renderTerminalMenuPage(opts.Out, caps, menuHomeInstalledPage(cfg, caps, data))
}

func menuHomeInstalledPage(cfg config, caps menuTerminalCaps, data menuDailyData) menuPage {
	page := menuPage{
		Title:          menuHomeTitle(cfg.lang, caps.Columns, "menu.title", false),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.exit"),
	}
	var statusCard []menuRow
	if data.Installation.State != menuDataKnown || !data.Installation.Value {
		status := menuStatusRow(cfg.lang, data)
		status.Card, status.Wrap = true, true
		statusCard = append(statusCard, status)
	}
	var serviceRows, summaryRows []menuRow
	wideFacts := caps.Columns > 60
	if data.Installation.State == menuDataKnown && data.Installation.Value {
		// Show only services relevant to this node role. Pair both states in one
		// row when they fit; if a translation cannot fit, retain separate rows so
		// each state stays readable and its warning tone remains attached.
		if data.XrayService.State != menuDataNotApplicable {
			serviceRows = append(serviceRows, menuServiceRow(cfg.lang, "menu.xray", data.XrayService))
		}
		// Nginx may be unmanaged in a direct Reality node, but "not shown" was
		// ambiguous between stopped, unknown and not applicable. Always render
		// its actual state; the value itself carries N/A or unknown.
		serviceRows = append(serviceRows, menuServiceRow(cfg.lang, "menu.nginx", data.NginxService))
		servicesHealthy := len(serviceRows) == 2 && serviceRows[0].Tone == menuToneHealthy && serviceRows[1].Tone == menuToneHealthy
		if len(serviceRows) == 2 {
			left, right := serviceRows[0], serviceRows[1]
			if caps.Columns <= 80 {
				// The design keeps both service states on one line. Use the
				// short labels at every supported width; when a translation
				// still cannot fit, menuSummaryPair retains two honest rows.
				left.Text = menuCompactServiceRow(cfg.lang, "menu.xray", data.XrayService)
				right.Text = menuCompactServiceRow(cfg.lang, "menu.nginx", data.NginxService)
				if data.NginxService.State == menuDataNotApplicable {
					right.Text = i18n.T(cfg.lang, "menu.home.compact.serviceNA", i18n.T(cfg.lang, "menu.nginx"))
				}
				if data.XrayService.State == menuDataNotApplicable {
					left.Text = i18n.T(cfg.lang, "menu.home.compact.serviceNA", i18n.T(cfg.lang, "menu.xray"))
				}
			}
			paired := menuHomeFactPair(left, right, caps.Columns, wideFacts)
			if len(paired) == 1 {
				if servicesHealthy {
					paired[0].Tone = menuToneNormal
					paired[0].AccentMarker = true
				} else if left.Tone == right.Tone {
					paired[0].Tone = left.Tone
				} else {
					// Do not paint a combined row healthy merely because one
					// service is active; only the leading status marker is green.
					paired[0].Tone = menuToneNormal
					paired[0].AccentMarker = left.AccentMarker || right.AccentMarker
				}
				serviceRows = paired
			} else if caps.Columns <= 80 {
				serviceRows[0].Text, serviceRows[1].Text = left.Text, right.Text
			}
		}
		for i := range serviceRows {
			if serviceRows[i].Tone == menuToneHealthy {
				serviceRows[i].Tone = menuToneNormal
				serviceRows[i].AccentMarker = true
			}
		}
		summaryRows = append(summaryRows, menuHomeConnectionFacts(cfg.lang, caps.Columns, wideFacts, data)...)
		summaryRows = append(summaryRows, menuHomeStatusExtras(cfg, data)...)
	}
	// Keep health rows and connection facts in one aligned panel without
	// applying a service's health color to an unrelated port or protocol.
	page.Summary = append(statusCard, serviceRows...)
	page.Summary = append(page.Summary, summaryRows...)
	for i := range page.Summary {
		page.Summary[i].Card = true
		// Aligned wide facts already passed per-column width checks. Preserve
		// their significant gutter; wrapping them with strings.Fields would
		// collapse the columns back into a dot-joined sentence.
		if !page.Summary[i].Aligned {
			page.Summary[i].Wrap = true
		}
	}
	if advice, ok := menuHomeAdvice(cfg.lang, data); ok {
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: advice})
	}
	// A staged migration means metadata exists while the entry may still be the
	// Bash script: two entries, one product. Never present that as a finished
	// install; point at the ladder that finishes or rolls it back.
	if state, ok := menuStagedBridgeState(data); ok {
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: []menuRow{
			{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.home.dualEntry"), sanitizeMenuText(state)), Tone: menuToneWarning, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.home.dualEntryHint"), Tone: menuToneMuted, Wrap: true},
		}})
	}
	page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: menuCategoryRows(cfg.lang, nil)})
	page.Prompt = ""
	return page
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
	nginx := menuServiceRow(cfg.lang, "menu.nginx", data.NginxService)
	if nginx.Tone == menuToneHealthy {
		nginx.Tone = menuToneNormal
		nginx.AccentMarker = true
	}
	card := []menuRow{nginx}
	if data.Relay.State == menuDataKnown {
		port := menuRelayListenerPort(data.Relay)
		if port == "" {
			port = i18n.T(cfg.lang, "menu.unknown")
		}
		card = append(card,
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.home.relaySummary"), port, sanitizeMenuText(data.Relay.Value.Backend)), Tone: menuToneMuted, Wrap: true},
		)
	} else {
		tone := menuToneMuted
		if data.Relay.State == menuDataError {
			tone = menuToneWarning
		}
		card = append(card, menuRow{Text: i18n.T(cfg.lang, "menu.home.relayConfigMissing"), Tone: tone, Wrap: true})
	}
	card = append(card, menuRow{Text: i18n.T(cfg.lang, "menu.home.relayLocalNA"), Tone: menuToneMuted, Wrap: true})
	// Forwarding is only healthy when a real client verified it. A stopped local
	// Nginx is a known outage; everything else stays explicitly unverified.
	if data.Forwarding.State == menuDataKnown && !data.Forwarding.Value {
		card = append(card, menuRow{Text: i18n.T(cfg.lang, "menu.home.relayForwardStopped"), Tone: menuToneError, Wrap: true})
	} else {
		card = append(card, menuRow{Text: i18n.T(cfg.lang, "menu.home.relayForwardUnverified"), Tone: menuToneWarning, Wrap: true})
	}
	for i := range card {
		card[i].Card = true
	}
	page.Summary = append(page.Summary, card...)
	// Relay nodes get a compact main menu instead of the seven general
	// categories: only operations that apply to an Nginx stream forwarder are
	// listed, numbered the same way as the Bash relay menu.
	keys := []string{
		"menu.relay.menu.info",
		"menu.action.relayEdit",
		"menu.action.services",
		"menu.action.updates",
		"menu.relay.menu.test",
		"menu.action.serviceLogs",
		"menu.action.language",
		"menu.action.uninstall",
	}
	actions := make([]menuRow, 0, len(keys))
	for i, key := range keys {
		actions = append(actions, menuRow{Text: fmt.Sprintf("%d  %s", i+1, i18n.T(cfg.lang, key)), Tone: menuToneAction})
	}
	page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: actions})
	renderTerminalMenuPage(opts.Out, caps, page)
}

// menuHomeConnectionFacts builds the protocol/port and users/certificate rows.
// Short labels keep the design's compact summary; menuSummaryPair still falls
// back to separate rows when a locale cannot fit both facts at the current
// width. Unknown or unreadable values are never replaced with healthy facts.
func menuHomeConnectionFacts(lang string, columns int, wideFacts bool, data menuDailyData) []menuRow {
	var rows []menuRow
	protocol := menuProtocolText(data)
	if protocol != "" && columns > 80 {
		protocol = menuLabel(lang, "menu.summary.protocol", protocol)
	}
	if protocol != "" {
		if data.PublicPort.State == menuDataKnown {
			port := fmt.Sprintf(i18n.T(lang, "menu.home.compact.port"), data.PublicPort.Value)
			rows = append(rows, menuHomeFactPair(menuRow{Text: protocol}, menuRow{Text: port}, columns, wideFacts)...)
		} else {
			rows = append(rows, menuRow{Text: protocol})
		}
	} else if data.PublicPort.State == menuDataKnown {
		port := fmt.Sprintf(i18n.T(lang, "menu.home.compact.port"), data.PublicPort.Value)
		rows = append(rows, menuRow{Text: port})
	}
	usersRow, hasUsers := menuRow{}, false
	if count, ok := menuKnownUserCount(data); ok {
		usersRow = menuRow{Text: fmt.Sprintf(i18n.T(lang, "menu.home.compact.users"), count)}
		hasUsers = true
	}
	certRow, hasCert := menuCertificateRow(lang, data, true)
	switch {
	case hasUsers && hasCert:
		rows = append(rows, menuHomeFactPair(usersRow, certRow, columns, wideFacts)...)
	case hasUsers:
		rows = append(rows, usersRow)
	case hasCert:
		rows = append(rows, certRow)
	}
	return rows
}

// menuHomeStatusExtras summarizes Rill health, RillML presence and whether the
// local public port accepts a TCP connection. The probe is bounded and local;
// an unknown port is reported as unverified rather than healthy.
func menuHomeStatusExtras(cfg config, data menuDailyData) []menuRow {
	rows := make([]menuRow, 0, 3)
	rillKey, rillTone := "menu.home.rillMissing", menuToneMuted
	if info := menuRillStatus(cfg.root); info.Installed {
		if info.Status == "active" {
			rillKey, rillTone = "menu.home.rillHealthy", menuToneNormal
		} else {
			rillKey, rillTone = "menu.home.rillDegraded", menuToneWarning
		}
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, rillKey), Tone: rillTone})
	rillMLKey, rillMLTone := "menu.home.rillMLMissing", menuToneMuted
	if info, err := os.Stat(filepath.Join(cfg.root, "var/lib/rill-xray-agent-rillml")); err == nil && info.IsDir() {
		rillMLKey, rillMLTone = "menu.home.rillMLInstalled", menuToneNormal
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, rillMLKey), Tone: rillMLTone})
	connKey, connTone := "menu.home.localConnUnverified", menuToneMuted
	if data.PublicPort.State == menuDataKnown {
		if port, err := strconv.Atoi(strings.TrimSpace(data.PublicPort.Value)); err == nil && port > 0 && port <= 65535 {
			connKey, connTone = "menu.home.localConnDown", menuToneWarning
			if conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 250*time.Millisecond); err == nil {
				_ = conn.Close()
				connKey, connTone = "menu.home.localConnUp", menuToneNormal
			}
		}
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, connKey), Tone: connTone})
	return rows
}

// menuHomeTitle keeps the product version in the title region without spending
// a separate status row. At compact widths, use the short product name so the
// title remains within the terminal while status and navigation stay visible.
func menuHomeTitle(lang string, columns int, titleKey string, relay bool) string {
	if columns <= 48 {
		compact := "Idleleo / Xray  " + CurrentVersion()
		if relay {
			compact = "Idleleo / " + i18n.T(lang, "menu.home.title.relay") + "  " + CurrentVersion()
		}
		if displayColumns(compact) <= columns {
			return compact
		}
		compact = "Idleleo  " + CurrentVersion()
		if displayColumns(compact) <= columns {
			return compact
		}
	}
	return menuHomeLabel(lang, titleKey) + "  " + CurrentVersion()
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
	if data.TLS.State == menuDataKnown && !strings.EqualFold(strings.TrimSpace(data.TLS.Value), "none") {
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
func menuCertificateRow(lang string, data menuDailyData, compact ...bool) (menuRow, bool) {
	short := len(compact) > 0 && compact[0]
	key := func(base string) string {
		if short {
			return strings.Replace(base, "menu.summary.cert", "menu.home.compact.cert", 1)
		}
		return base
	}
	switch data.Certificate.State {
	case menuDataKnown:
		info := data.Certificate.Value
		daysKey := "menu.summary.certDays"
		if info.RemainingDays == 1 {
			daysKey = "menu.summary.certDay"
		}
		switch {
		case info.Missing:
			return menuRow{Text: i18n.T(lang, key("menu.summary.certMissing")), Tone: menuToneWarning}, true
		case info.Expired:
			return menuRow{Text: i18n.T(lang, key("menu.summary.certExpired")), Tone: menuToneError}, true
		case info.UserManaged:
			return menuRow{Text: fmt.Sprintf(i18n.T(lang, key(daysKey)), info.RemainingDays), Tone: menuToneMuted}, true
		case info.Due:
			return menuRow{Text: fmt.Sprintf(i18n.T(lang, key(daysKey)), info.RemainingDays), Tone: menuToneWarning}, true
		default:
			return menuRow{Text: fmt.Sprintf(i18n.T(lang, key(daysKey)), info.RemainingDays), Tone: menuToneNormal}, true
		}
	case menuDataNotApplicable:
		return menuRow{Text: i18n.T(lang, key("menu.summary.certNotApplicable")), Tone: menuToneMuted}, true
	default:
		return menuRow{Text: i18n.T(lang, key("menu.summary.certUnknown")), Tone: menuToneWarning}, true
	}
}

// menuStagedBridgeState reports the bridge journal state only while a migration
// is genuinely unfinished. COMMITTED and ROLLED_BACK are settled outcomes: the
// first is the normal migrated host, the second is back to the Bash entry, and
// neither is a dual-entry condition.
func menuStagedBridgeState(data menuDailyData) (string, bool) {
	if data.BridgeState.State != menuDataKnown {
		return "", false
	}
	state := strings.ToUpper(strings.TrimSpace(data.BridgeState.Value))
	switch state {
	case "", legacybridge.StateCommitted, legacybridge.StateRolledBack, legacybridge.StateDiscovered:
		return "", false
	}
	return state, true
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
	if data.XrayService.State != menuDataKnown {
		return []menuRow{
			{Text: i18n.T(lang, "menu.home.unknownAdvice"), Tone: menuToneWarning, Wrap: true},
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

// menuHomeFactPair aligns two independent facts in fixed columns on wide home
// screens. The gutter is explicit whitespace, not a decorative rule. If either
// localized value cannot fit its column, the caller gets two separate rows so
// text is never truncated or squeezed into an unreadable third line.
func menuHomeFactPair(a, b menuRow, width int, wide bool) []menuRow {
	if wide {
		// pageRowsForCaps adds a two-column gutter only when the source does
		// not already start with whitespace. Reserve that gutter once, then
		// split the remaining content width into two columns with a 2-col gap.
		contentWidth := max(1, width-2)
		leftWidth := (contentWidth - 2) / 2
		rightWidth := contentWidth - 2 - leftWidth
		if displayColumns(a.Text) <= leftWidth && displayColumns(b.Text) <= rightWidth {
			padding := max(2, leftWidth-displayColumns(a.Text)+2)
			return []menuRow{{Text: a.Text + strings.Repeat(" ", padding) + b.Text, Card: true, Aligned: true}}
		}
	}
	return menuSummaryPair(a, b, width)
}

func menuSummaryPair(a, b menuRow, width int) []menuRow {
	combined := a.Text + "  ·  " + b.Text
	if displayColumns(combined)+4 <= width {
		return []menuRow{{Text: combined, Card: true}}
	}
	return []menuRow{a, b}
}

// menuLabel builds "label<separator>value" with the locale's own separator.
// A hardcoded ASCII colon reads wrong next to full-width Chinese punctuation, so
// the separator lives in the catalog with the label.
func menuLabel(lang, labelKey, value string) string {
	return i18n.T(lang, labelKey) + i18n.T(lang, "menu.label.separator") + value
}

func menuStatusRow(lang string, data menuDailyData) menuRow {
	switch data.Installation.State {
	case menuDataNotInstalled:
		return menuRow{Text: menuLabel(lang, "menu.state", i18n.T(lang, "menu.uninstalled")), Tone: menuToneWarning}
	case menuDataKnown:
		if data.Installation.Value {
			value := i18n.T(lang, "menu.installed")
			return menuRow{Text: "● " + menuLabel(lang, "menu.state", value), ASCIIText: "* " + menuLabel(lang, "menu.state", value)}
		}
	case menuDataError, menuDataAmbiguous:
		return menuRow{Text: menuLabel(lang, "menu.state", i18n.T(lang, "menu.unavailable")), Tone: menuToneError}
	}
	return menuRow{Text: menuLabel(lang, "menu.state", i18n.T(lang, "menu.unknown")), Tone: menuToneWarning}
}

func menuServiceRow(lang, labelKey string, value menuDataValue[string]) menuRow {
	switch value.State {
	case menuDataKnown:
		state := localizedServiceState(lang, value.Value)
		tone := menuToneWarning
		if strings.EqualFold(value.Value, "running") || strings.EqualFold(value.Value, "active") {
			tone = menuToneHealthy
		}
		text, ascii := menuLabel(lang, labelKey, state), menuLabel(lang, labelKey, state)
		if tone == menuToneHealthy {
			text, ascii = "● "+text, "* "+ascii
			return menuRow{Text: text, ASCIIText: ascii, Tone: menuToneHealthy, AccentMarker: true}
		}
		return menuRow{Text: text, ASCIIText: ascii, Tone: tone}
	case menuDataNotApplicable:
		return menuRow{Text: menuLabel(lang, labelKey, i18n.T(lang, "menu.notApplicable")), Tone: menuToneMuted}
	case menuDataError:
		return menuRow{Text: menuLabel(lang, labelKey, i18n.T(lang, "menu.unavailable")), Tone: menuToneError}
	default:
		return menuRow{Text: menuLabel(lang, labelKey, i18n.T(lang, "menu.unknown")), Tone: menuToneWarning}
	}
}

// menuCompactServiceRow keeps both service identities but drops the repeated
// label separator on narrow home screens. State text and warning tone survive.
func menuCompactServiceRow(lang, labelKey string, value menuDataValue[string]) string {
	row := menuServiceRow(lang, labelKey, value)
	label := i18n.T(lang, labelKey)
	text := row.Text
	if rest, ok := strings.CutPrefix(text, "● "); ok {
		return "● " + menuCompactServiceValue(lang, label, rest)
	}
	if rest, ok := strings.CutPrefix(text, "* "); ok {
		return "* " + menuCompactServiceValue(lang, label, rest)
	}
	return menuCompactServiceValue(lang, label, text)
}

func menuCompactServiceValue(lang, label, text string) string {
	prefix := label + i18n.T(lang, "menu.label.separator")
	if rest, ok := strings.CutPrefix(text, prefix); ok {
		return label + " " + rest
	}
	return text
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
	if strings.EqualFold(state, "sandbox-not-queried") {
		return i18n.T(lang, "menu.service.sandboxNotQueried")
	}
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
	if id == "6" {
		renderMaintenanceCategory(opts, cfg)
		return
	}
	if renderMenuIACategory(opts, cfg, id, data) {
		return
	}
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
				line += "  N/A"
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
		footer = append([]menuRow{{Text: "N/A  " + i18n.T(cfg.lang, "menu.notApplicable"), Tone: menuToneMuted, Wrap: true}}, footer...)
	}
	if needsSelection {
		footer = append([]menuRow{{Text: "[?] " + i18n.T(cfg.lang, "menu.inbound.select"), Tone: menuToneMuted, Wrap: true}}, footer...)
	}
	if needsCheck {
		footer = append([]menuRow{{Text: "[!] " + i18n.T(cfg.lang, "menu.unavailable"), Tone: menuToneMuted, Wrap: true}}, footer...)
	}
	footer = append(footer, menuShortcutRows(cfg.lang, caps, "0", "menu.back")...)
	pageLabel := "menu.category." + id
	breadcrumb := "Idleleo / " + i18n.T(cfg.lang, pageLabel)
	if strings.HasPrefix(id, "6-") {
		pageLabel = menuMaintenanceGroupKey(id)
		breadcrumb = i18n.T(cfg.lang, "menu.category.6") + " / " + i18n.T(cfg.lang, pageLabel)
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
	case "submenu", "language", "settings-terminal", "settings-cli", "speedtest", "update-channel-configure", "update-status", "update-check", "update-apply", "update-script", "backup-restore", "geodata-status", "schedule-status", "cert-status", "cert-cleanup", "migration":
		return menuDataKnown
	case "config-edit":
		// A transport/domain edit only makes sense where a local managed Xray
		// config exists; a relay manages forwarding instead.
		return menuLocalXrayConfigState(data)
	case "relay-edit":
		if menuRoleIsRelay(data) {
			return menuDataKnown
		}
		return menuDataNotApplicable
	case "cert-renew-now", "component-channel-configure", "component-xray", "component-nginx", "geodata-update",
		"schedule-install", "schedule-remove", "geodata-schedule-install", "geodata-schedule-remove",
		"cert-schedule-install", "cert-schedule-remove", "backup-recover", "schedule-auto-update":
		return menuInstalledManagerState(data)
	case "logs-follow", "logs-clean", "logs-rotate":
		return menuInstalledManagerState(data)
	case "local-xray-config", "guard-status":
		if action.cmd == "show" || action.cmd == "config inspect" {
			if data.Installation.State != menuDataKnown {
				return data.Installation.State
			}
			if !data.Installation.Value {
				return menuDataNotInstalled
			}
			if menuRoleIsRelay(data) {
				return menuDataNotApplicable
			}
			if data.Role.State != menuDataKnown {
				return data.Role.State
			}
			// Read-only inspection remains useful when metadata drift blocks
			// sharing and mutation; the typed report itself states the boundary.
			return menuDataKnown
		}
		return menuLocalXrayConfigState(data)
	case "balance", "balance-add", "balance-remove", "traffic-sample",
		"xray-block-status", "xray-block-apply", "xray-block-remove":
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
		choice = menuASCIIDecimalDigits(choice)
		if choice == "0" {
			menuRenderCancelled(opts, cfg)
			return 0, false
		}
		selected, err := menuAtoi(choice)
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

// menuInboundNodeLabel gives the user task a concise node context using the
// selected inbound's real security/transport and port.
func menuInboundNodeLabel(data menuDailyData, inboundIndex int) string {
	if data.Inbounds.State != menuDataKnown {
		return ""
	}
	for _, inbound := range data.Inbounds.Value {
		if inbound.Index != inboundIndex {
			continue
		}
		security := strings.TrimSpace(inbound.Security)
		if security == "" || strings.EqualFold(security, "none") {
			security = strings.TrimSpace(inbound.Network)
		}
		if security == "" {
			security = strings.TrimSpace(inbound.Tag)
		}
		if security != "" {
			// Protocol/security values are machine enums. Present the common
			// Reality/TLS names with an initial capital without translating them.
			security = strings.ToUpper(security[:1]) + security[1:]
		}
		if port := strings.TrimSpace(inbound.Port); port != "" {
			if security != "" {
				return security + " · " + port
			}
			return port
		}
		return security
	}
	return ""
}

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
	lastSelected := -1
	selectionNotice := false
	shareHost := ""
	userPage, userPageCount := 0, 1
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		caps.Rows = max(1, caps.Rows-1)
		users, known := menuInboundUsers(data, inboundIndex)
		if known && selected < 0 && len(users) == 1 {
			// A sole object is unambiguous. Multi-user nodes keep an explicit
			// selection so S/C/U/R can never target an implicit first account.
			selected = 0
		}
		var actions []menuRow
		page := menuPage{
			Breadcrumb:     "Idleleo / " + i18n.T(cfg.lang, "menu.category.2"),
			OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
			Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.back"),
		}
		if !known {
			page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.unavailable"), Tone: menuToneWarning, Card: true})
		} else {
			if selected >= len(users) {
				selected = -1
			}
			actionKeys := []string{"menu.users.compact.add", "menu.users.action.share", "menu.users.action.qr", "menu.users.action.uuid", "menu.action.removeUser"}
			if caps.Columns <= 60 || caps.Rows < 32 {
				actionKeys = []string{"menu.users.compact.add", "menu.users.compact.share", "menu.users.compact.qr", "menu.users.compact.uuid", "menu.users.compact.remove"}
			}
			actions = []menuRow{{Text: "A  " + i18n.T(cfg.lang, actionKeys[0]), Tone: menuToneAction}}
			actionTone := menuToneMuted
			removeTone := menuToneMuted
			removeLabel := i18n.T(cfg.lang, actionKeys[4])
			if selected >= 0 {
				actionTone = menuToneAction
				removeTone = menuToneAction
				if users[selected].Primary {
					// The core deliberately preserves the first/primary identity. Make
					// that constraint visible before a confirmation can collect input.
					removeTone = menuToneMuted
					removeLabel += " · " + i18n.T(cfg.lang, "menu.users.primaryProtectedShort")
				}
			}
			// Keep the object-action vocabulary visible before selection. Muted
			// rows are not executable implicit defaults: S/C/U/R still require
			// an explicit user number, while A remains directly available.
			actions = append(actions,
				menuRow{Text: "S  " + i18n.T(cfg.lang, actionKeys[1]), Tone: actionTone},
				menuRow{Text: "C  " + i18n.T(cfg.lang, actionKeys[2]), Tone: actionTone},
				menuRow{Text: "U  " + i18n.T(cfg.lang, actionKeys[3]), Tone: actionTone},
				menuRow{Text: "R  " + removeLabel, Tone: removeTone},
			)
			if caps.Rows >= 32 {
				page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.users.hiddenCredentials"), Tone: menuToneMuted, Wrap: true, Card: true})
			}
			if node := menuInboundNodeLabel(data, inboundIndex); node != "" {
				nodeSummaryKey := "menu.users.nodeSummary"
				if caps.Columns <= 60 {
					nodeSummaryKey = "menu.users.nodeSummaryCompact"
				}
				page.Summary = append(page.Summary, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, nodeSummaryKey), sanitizeMenuText(node), len(users)), Tone: menuToneMuted, Wrap: true, Card: true})
			} else {
				page.Summary = append(page.Summary, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), len(users)), Tone: menuToneMuted, Card: true})
			}
			if selected >= 0 && selected < len(users) {
				page.Summary = append(page.Summary, menuRow{
					Text: i18n.T(cfg.lang, "menu.users.selected", sanitizeMenuText(users[selected].DisplayName)),
					Tone: menuToneNormal, Wrap: true, Card: true,
				})
			} else if len(users) > 0 {
				selectionKey := "menu.users.chooseObject"
				if selectionNotice {
					selectionKey = "menu.users.selectFirst"
				}
				page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, selectionKey), Tone: menuToneWarning, Wrap: true, Card: true})
			}
			allRows := make([]menuRow, 0, len(users))
			for i, user := range users {
				label := strings.TrimSpace(user.DisplayName)
				if label == "" {
					label = "—"
				}
				if user.Primary {
					label += " · " + i18n.T(cfg.lang, "menu.users.primary")
				}
				if len(users) > 1 && i == selected {
					// A sole object is already named in the Selected summary; an
					// additional row marker would repeat the same selection.
					label = "▸ " + label
				}
				allRows = append(allRows, menuRow{Text: fmt.Sprintf("%d  %s", i+1, sanitizeMenuText(label)), Card: true, Wrap: true})
			}
			if len(allRows) == 0 {
				allRows = append(allRows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), 0), Tone: menuToneMuted, Card: true})
			}
			requestedPage := userPage
			if selected >= 0 && selected != lastSelected {
				// Only a new object selection reveals that object's page. N/P is
				// an explicit browsing request and survives the next repaint.
				requestedPage = -1
			}
			page, userPage, userPageCount = menuUsersPaginatedPage(cfg, caps, page, allRows, actions, selected, requestedPage)
			lastSelected = selected
		}
		renderTerminalMenuPage(opts.Out, caps, page)
		promptKey := "menu.prompt"
		if known && selected < 0 && len(users) > 0 {
			// S/C/U/R are deliberately visible but inert until an explicit object
			// number. Make the immediate next step visible at the prompt too.
			promptKey = "menu.users.promptShort"
		}
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, promptKey))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		choice := strings.ToLower(menuASCIIDecimalDigits(strings.TrimSpace(line)))
		switch choice {
		case "0", "q", "b", "back":
			return
		case "n", "p", "next", "prev":
			if userPageCount > 1 {
				if next, handled := menuResultPageIndex(choice, userPage, userPageCount); handled {
					userPage = next
					selectionNotice = false
					// Do not leave S/C/U/R bound to an object that is no longer
					// visible on this page. A fresh number selects the new target.
					selected = -1
					lastSelected = -1
				}
			}
			continue
		case "?", "l":
			// The footer above advertises "? Help" and "L Language"; answering
			// them here keeps the page's promise and stays on the same task.
			cfg, _ = menuTaskNavKeys(ctx, scanner, opts, cfg, choice, func() menuPage {
				help := menuPage{Breadcrumb: page.Breadcrumb}
				if !known {
					help.Summary = []menuRow{menuHelpNote(cfg.lang, "menu.unavailable")}
					return help
				}
				help.Summary = []menuRow{
					menuHelpNote(cfg.lang, "menu.users.selectFirst"),
					menuHelpNote(cfg.lang, "menu.users.hiddenCredentials"),
					menuHelpNote(cfg.lang, "menu.users.primaryCannotRemove"),
				}
				help.Sections = []menuSection{{SeparatorBefore: true, Rows: actions}}
				return help
			})
			continue
		case "s", "c", "u", "r":
			if !known {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
				continue
			}
			if selected < 0 {
				// Keep the explanation in the repainted page rather than printing
				// a transient error that the next screen clear would erase.
				selectionNotice = true
				continue
			}
			user := users[selected].DisplayName
			switch choice {
			case "s", "c":
				hostValue, ok := menuShareHostForUser(ctx, scanner, opts, cfg, user, menuInboundNodeLabel(data, inboundIndex), shareHost)
				if ok {
					shareHost = hostValue
					menuUsersShareWithHost(ctx, scanner, opts, cfg, user, inboundIndex, hostValue, choice == "c")
				}
			case "r":
				if users[selected].Primary {
					menuShowResult(ctx, scanner, opts, cfg, menuPage{
						Title:      i18n.T(cfg.lang, "menu.category.2"),
						Breadcrumb: i18n.T(cfg.lang, "menu.action.removeUser"),
						Summary: []menuRow{{
							Text: i18n.T(cfg.lang, "menu.users.primaryCannotRemove"),
							Tone: menuToneWarning, Wrap: true, Card: true,
						}},
					}, nil, "menu.back")
					continue
				}
				if cmd, rest, ok := menuUserChange(ctx, scanner, opts, cfg, data, "remove-user", inboundIndex, user); ok && ctx.Err() == nil {
					fmt.Fprintln(opts.Out)
					dispatchMenuUserMutation(ctx, scanner, opts, cfg, cmd, rest, user, nil)
					fmt.Fprintln(opts.Out)
				} else {
					menuPauseAfterOutput(ctx, scanner, opts, cfg)
				}
				data = readMenuDailyData(ctx, cfg.root, cfg.lang)
				selected = -1
			case "u":
				if cmd, rest, ok := menuUserChange(ctx, scanner, opts, cfg, data, "uuid-user", inboundIndex, user); ok && ctx.Err() == nil {
					fmt.Fprintln(opts.Out)
					dispatchMenuUserMutation(ctx, scanner, opts, cfg, cmd, rest, user, nil)
					fmt.Fprintln(opts.Out)
				} else {
					menuPauseAfterOutput(ctx, scanner, opts, cfg)
				}
				data = readMenuDailyData(ctx, cfg.root, cfg.lang)
				selected = -1
			}
			continue
		case "a":
			if !known {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
				continue
			}
			if cmd, rest, ok := menuUserChange(ctx, scanner, opts, cfg, data, "add-user", inboundIndex, ""); ok && ctx.Err() == nil {
				fmt.Fprintln(opts.Out)
				dispatchMenuUserMutation(ctx, scanner, opts, cfg, cmd, rest, flagValue(rest, "--email"), func(ctx context.Context, resultCfg config, newUser string) {
					hostValue, hostOK := menuShareHostForUser(ctx, scanner, opts, resultCfg, newUser, menuInboundNodeLabel(data, inboundIndex), shareHost)
					if hostOK {
						shareHost = hostValue
						menuUsersShareWithHost(ctx, scanner, opts, resultCfg, newUser, inboundIndex, hostValue, false)
					}
				})
				fmt.Fprintln(opts.Out)
			} else {
				menuPauseAfterOutput(ctx, scanner, opts, cfg)
			}
			data = readMenuDailyData(ctx, cfg.root, cfg.lang)
			selected = -1
			continue
		}
		if n, err := menuAtoi(choice); err == nil && known && n >= 1 && n <= len(users) {
			selected = n - 1
			selectionNotice = false
			continue
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
}

// menuUsersPaginatedPage keeps global object numbers while sizing the visible
// user rows from the real renderer. Actions remain fixed on every page. Pages
// may contain different numbers of users because long names wrap; page boundaries
// are therefore recomputed from each page's own content. Selection uses the
// resulting boundaries, and N/P never change the selected object.
func menuUsersPaginatedPage(cfg config, caps menuTerminalCaps, base menuPage, allRows, actions []menuRow, selected, requestedPage int) (menuPage, int, int) {
	baseSummary := append([]menuRow{}, base.Summary...)
	baseFooter := append([]menuRow{}, base.Footer...)
	build := func(start, end, index, count int) menuPage {
		p := base
		p.Summary = append([]menuRow{}, baseSummary...)
		p.Footer = append([]menuRow{}, baseFooter...)
		if count > 1 {
			// The compact status already explains N/P. Repeating both long
			// labels in the footer spends two rows that could hold users.
			p.Summary = append(p.Summary, menuRow{
				Text: i18n.T(cfg.lang, "menu.result.pageStatus", index+1, count),
				Tone: menuToneMuted, Card: true, Wrap: true,
			})
		}
		p.Sections = []menuSection{
			{Rows: append([]menuRow{}, allRows[start:end]...)},
			{SeparatorBefore: true, Rows: actions},
		}
		return p
	}
	fits := func(start, end, count int) bool {
		return len(pageRowsForCaps(build(start, end, 0, count), caps, false)) <= caps.Rows
	}
	// Count is initially two so the page-status row is included while packing.
	// A single user that cannot fit even alone is intentionally allowed to
	// overflow rather than being silently dropped; it remains fully wrapped.
	pageEnds := []int{}
	for start := 0; start < len(allRows); {
		end := start + 1
		low, high := end, len(allRows)
		if high > low {
			for low < high {
				mid := (low + high + 1) / 2
				if fits(start, mid, 2) {
					low = mid
				} else {
					high = mid - 1
				}
			}
			end = low
		}
		pageEnds = append(pageEnds, end)
		start = end
	}
	if len(pageEnds) == 0 {
		pageEnds = append(pageEnds, 0)
	}
	pageCount := len(pageEnds)
	starts := make([]int, pageCount)
	for i := range pageEnds {
		if i > 0 {
			starts[i] = pageEnds[i-1]
		}
	}
	pageIndex := min(max(0, requestedPage), pageCount-1)
	if selected >= 0 && requestedPage < 0 {
		for i, end := range pageEnds {
			if selected < end {
				pageIndex = i
				break
			}
		}
	}
	start, end := starts[pageIndex], pageEnds[pageIndex]
	return build(start, end, pageIndex, pageCount), pageIndex, pageCount
}

// menuUsersShare renders one user's connection details only after an explicit
// request; credentials are never listed by default.
func menuUsersShare(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, user string, inboundIndex int, qr bool) {
	hostValue, ok := menuShareHostForUser(ctx, scanner, opts, cfg, user, "", "")
	if !ok {
		return
	}
	menuUsersShareWithHost(ctx, scanner, opts, cfg, user, inboundIndex, hostValue, qr)
}

func menuUsersShareWithHost(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, user string, inboundIndex int, hostValue string, qr bool) {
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
	menuUsersShareJSON(ctx, scanner, opts, cfg, user, inboundIndex, hostValue, path, qr)
}

// menuShareHost collects the address clients dial. A Reality share cannot use
// the SNI as the dial host, so the value is a task input rather than a hidden
// default; 0/EOF cancels without dispatching anything.
func menuShareHost(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (string, bool) {
	return menuShareHostForUser(ctx, scanner, opts, cfg, "", "", "")
}

// menuShareHostForUser asks only for the address the client dials. Reality
// serverNames remain camouflage SNI and are never used as a default. A host
// already confirmed in this users-page session is an explicit convenience
// default only; it is not persisted or inferred from the runtime config.
func menuShareHostForUser(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, user, node, previous string) (string, bool) {
	previous = strings.TrimSpace(stripTerminalControls(previous))
	summary := []menuRow{}
	if strings.TrimSpace(user) != "" {
		target := menuLabel(cfg.lang, "menu.confirm.target", sanitizeMenuText(user))
		if strings.TrimSpace(node) != "" {
			target += " · " + sanitizeMenuText(node)
		}
		summary = append(summary, menuRow{Text: target, Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if previous != "" {
		summary = append(summary, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.input.defaultValue"), previous), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	value, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title:           i18n.T(c.lang, "menu.category.2"),
			Breadcrumb:      i18n.T(c.lang, "menu.users.action.share"),
			Summary:         summary,
			Prompt:          i18n.T(c.lang, "menu.share.hostPrompt"),
			AllowEmpty:      previous != "",
			CancelReturnKey: "menu.back",
			Validate: func(raw string) string {
				address := strings.TrimSpace(raw)
				if address == "" {
					if previous != "" {
						address = previous
					} else {
						return i18n.T(c.lang, "menu.invalid")
					}
				}
				if !menuValidShareHost(address) {
					return i18n.T(c.lang, "menu.share.hostInvalid")
				}
				return ""
			},
		}
	})
	if !ok {
		return "", false
	}
	value = strings.TrimSpace(value)
	if value == "" {
		value = previous
	}
	return strings.Trim(value, "[]"), true
}

// menuValidShareHost accepts only the address portion of a client destination.
// Ports, URLs and paths belong to other fields or the generated URI; accepting
// them here would produce an invalid VLESS authority. This is syntax validation
// only: it deliberately does not perform DNS resolution or claim reachability.
func menuValidShareHost(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "/\\@ \t\r\n") {
		return false
	}
	if strings.Count(value, ":") == 1 {
		// A host:port pair is not a dial host. Bare IPv6 has multiple colons;
		// brackets are normalized before the existing URI formatter adds them.
		return false
	}
	host := value
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		if len(host) < 3 || !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return false
		}
		host = host[1 : len(host)-1]
	}
	if !compat.RelayIsValidHost(host) {
		return false
	}
	if net.ParseIP(host) == nil {
		for _, label := range strings.Split(host, ".") {
			if len(label) > 63 {
				return false
			}
		}
	}
	return true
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
		if len(users) == 1 {
			page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.users.selected", sanitizeMenuText(users[0].DisplayName)), Tone: menuToneMuted, Wrap: true, Card: true})
		} else if len(users) > 1 {
			page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.users.chooseObject"), Tone: menuToneWarning, Wrap: true, Card: true})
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
			rows = append(rows, menuRow{Text: fmt.Sprintf("%d  %s", i+1, sanitizeMenuText(label)), Card: true})
		}
		if len(rows) == 0 {
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.summary.users"), 0), Tone: menuToneMuted, Card: true})
		}
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: rows})
		actions := []menuRow{{Text: "A  " + i18n.T(cfg.lang, "menu.action.addUser"), Tone: menuToneAction}}
		if len(users) == 1 {
			removeTone := menuToneAction
			removeLabel := i18n.T(cfg.lang, "menu.action.removeUser")
			if users[0].Primary {
				removeTone = menuToneMuted
				removeLabel += " · " + i18n.T(cfg.lang, "menu.users.primaryProtectedShort")
			}
			actions = append(actions,
				menuRow{Text: "S  " + i18n.T(cfg.lang, "menu.users.action.share"), Tone: menuToneAction},
				menuRow{Text: "C  " + i18n.T(cfg.lang, "menu.users.action.qr"), Tone: menuToneAction},
				menuRow{Text: "U  " + i18n.T(cfg.lang, "menu.users.action.uuid"), Tone: menuToneAction},
				menuRow{Text: "R  " + removeLabel, Tone: removeTone},
			)
		}
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: actions})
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
		choice = menuASCIIDecimalDigits(choice)
		if choice == "0" {
			menuRenderCancelled(opts, cfg)
			return "", false
		}
		index, err := menuAtoi(choice)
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

func dispatchMenuUserMutation(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, cmd string, args []string, userLabel string, afterAdd func(context.Context, config, string)) {
	var raw, errRaw bytes.Buffer
	jsonCfg := cfg
	jsonCfg.json = true
	privateOpts := opts
	privateOpts.Out = &raw
	privateOpts.Err = &errRaw
	code := dispatch(ctx, privateOpts, jsonCfg, cmd, args)
	if code != 0 {
		failure := menuUserMutationFailureFromOutput(cfg.lang, code, raw.Bytes(), errRaw.Bytes())
		actionKey := menuUserActionKey(args)
		result := menuShowUserMutationFailure(ctx, scanner, opts, cfg, actionKey, failure, userLabel)
		if result == "doctor" {
			menuDoctorTask(ctx, scanner, opts, cfg)
		}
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
			_ = menuShowUserMutationResult(ctx, scanner, opts, cfg, menuUserActionKey(args), "NO_CHANGE", userLabel)
			return
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	if report.User.Email != "" {
		userLabel = report.User.Email
	}
	actionKey := menuUserActionKey(args)
	action := menuShowUserMutationResult(ctx, scanner, opts, cfg, actionKey, report.Entry.State, userLabel)
	cfg = menuSessionConfig(cfg)
	if action == "1" && actionKey == "menu.action.addUser" && strings.EqualFold(report.Entry.State, "COMMITTED") && afterAdd != nil {
		afterAdd(ctx, cfg, userLabel)
	}
}

func menuUserMutationFailureState(raw []byte) string {
	return menuUserMutationFailureFromOutput("en", 1, raw, nil).state
}

type menuUserMutationFailure struct {
	state        string
	exitCode     int
	reason       string
	stderr       string
	stableReason bool
}

func menuUserMutationFailureFromOutput(lang string, exitCode int, raw, errRaw []byte) menuUserMutationFailure {
	var result struct {
		State  string `json:"state"`
		Reason string `json:"reason"`
		Entry  struct {
			State  string `json:"state"`
			Reason string `json:"reason"`
		} `json:"entry"`
	}
	_ = json.Unmarshal(raw, &result)
	state := result.Entry.State
	if state == "" {
		state = result.State
	}
	switch state {
	case "ROLLED_BACK", "RECOVERY_REQUIRED":
	default:
		state = "FAILED"
	}
	reason := result.Entry.Reason
	if reason == "" {
		reason = result.Reason
	}
	stderrText := strings.TrimSpace(string(errRaw))
	stderrLines := menuTechnicalLines(stderrText)
	if reason == "" && len(stderrLines) > 0 {
		// Unmapped UsageErrors print a localized summary followed by the
		// actual core validation line. Service output may begin with a
		// version banner, so prefer a concrete failure marker and otherwise
		// use the last line rather than discarding everything after line one.
		reason = stderrLines[len(stderrLines)-1]
		for _, line := range stderrLines {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "failed to start") || strings.Contains(lower, "validation") ||
				strings.Contains(lower, "permission denied") || strings.Contains(lower, "already exists") ||
				strings.Contains(lower, "invalid") || strings.Contains(lower, "refused") {
				reason = line
				break
			}
		}
	}
	reason, stableReason := menuUserMutationStableReason(lang, reason)
	return menuUserMutationFailure{
		state: state, exitCode: exitCode,
		reason:       menuBoundedTechnicalDetail(reason, 320),
		stderr:       menuBoundedTechnicalDetail(stderrText, 4096),
		stableReason: stableReason,
	}
}

var menuUserAlreadyExistsAt = regexp.MustCompile(`^(email|uuid) already exists at index [0-9]+$`)

func menuUserMutationStableReason(lang, reason string) (string, bool) {
	if menuUserAlreadyExistsAt.MatchString(strings.TrimSpace(reason)) {
		if strings.HasPrefix(reason, "email ") {
			return i18n.T(lang, "menu.userChange.error.emailExists"), true
		}
		return i18n.T(lang, "menu.userChange.error.uuidExists"), true
	}
	return reason, false
}

var menuAbsoluteTechnicalPath = regexp.MustCompile(`(?:/Users|/home|/tmp|/private|/root|/etc/idleleo|/var/lib/idleleo|/opt)(?:/[^\s"'` + "`" + `]+)*`)

func menuTechnicalLines(value string) []string {
	lines := []string{}
	for _, line := range strings.Split(value, "\n") {
		if clean := strings.TrimSpace(stripTerminalControls(line)); clean != "" {
			lines = append(lines, clean)
		}
	}
	return lines
}

func menuBoundedTechnicalDetail(value string, maxRunes int) string {
	lines := menuTechnicalLines(host.RedactDiagnostic(value))
	if len(lines) > 12 {
		lines = append(lines[:12], "...")
	}
	value = strings.Join(lines, "\n")
	if value == "" {
		return ""
	}
	// Transaction reasons are authored by the core, but validator and service
	// stderr can still contain local paths. Keep them in the explicit Details
	// view, not on the primary result or in publicly shared transcripts.
	value = menuAbsoluteTechnicalPath.ReplaceAllString(value, "<redacted-path>")
	runes := []rune(value)
	if len(runes) > maxRunes {
		value = string(runes[:maxRunes]) + "..."
	}
	return value
}

func (f menuUserMutationFailure) detailText() string {
	parts := []string{}
	if f.reason != "" {
		parts = append(parts, f.reason)
	}
	if f.stderr != "" && f.stderr != f.reason {
		parts = append(parts, f.stderr)
	}
	return strings.Join(parts, "\n")
}

// menuUserMutationResultPage is the single source of the result frame, so the
// interactive page (which repaints itself after ?/L) and the render-only
// variant used by tests cannot drift apart.
func menuUserMutationResultPage(cfg config, actionKey, state, userLabel string) menuPage {
	lang := cfg.lang
	upper := strings.ToUpper(state)
	tone := menuToneMuted
	stateKey := "menu.result.state.committed"
	switch upper {
	case "COMMITTED":
		// The user-mutation flow verifies and restarts the managed service but
		// does not prove client connectivity or live-session impact. Lead with
		// that incomplete verification so a green transaction cannot be read as
		// a business-level success; retain the config row as a separate fact.
		tone = menuToneWarning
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
		{Text: i18n.T(lang, stateKey), Tone: tone, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(lang, "menu.label.pair"), i18n.T(lang, "menu.confirm.target"), sanitizeMenuText(userLabel)), Card: true},
	}
	isRemove := actionKey == "menu.action.removeUser"
	if upper == "COMMITTED" {
		// A committed transaction is not a proven client connection; keep the
		// two facts visibly separate so the UI never implies more than it knows.
		clientVerdict := i18n.T(lang, "menu.result.verify.client")
		if isRemove {
			clientVerdict = i18n.T(lang, "menu.result.verify.removed")
		}
		rows = append(rows,
			menuRow{Text: "✓ " + i18n.T(lang, "menu.result.verify.config"), Tone: menuToneSuccess, Wrap: true, Card: true},
			menuRow{Text: "! " + clientVerdict, Tone: menuToneWarning, Wrap: true, Card: true},
		)
		if actionKey == "menu.action.userUUID" {
			rows = append(rows, menuRow{Text: "! " + i18n.T(lang, "menu.result.verify.credentials"), Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	nextKey := "menu.result.nextStep"
	if isRemove {
		nextKey = "menu.result.nextStep.remove"
	} else if actionKey == "menu.action.addUser" && upper == "COMMITTED" {
		nextKey = "menu.result.nextStep.add"
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, nextKey), Tone: menuToneMuted, Wrap: true, Card: true})
	return menuPage{
		Title:          i18n.T(lang, actionKey),
		Summary:        rows,
		Footer:         []menuRow{{Text: "0  " + i18n.T(lang, "menu.result.return"), Tone: menuToneShortcut}},
		OverflowNotice: i18n.T(lang, "menu.overflow"),
	}
}

// menuShowUserMutationResult keeps the result frame on screen until the
// operator returns and honours ?/L like the rest of the navigation-level pages.
func menuUserMutationResultOptions(actionKey, state, userLabel string) []menuResultOption {
	options := make([]menuResultOption, 0, 2)
	if actionKey == "menu.action.addUser" && strings.EqualFold(state, "COMMITTED") && strings.TrimSpace(userLabel) != "" {
		options = append(options, menuResultOption{Key: "1", LabelKey: "menu.users.compact.share"})
	}
	return append(options, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
}

func menuUserMutationStateRow(cfg config, state string) menuRow {
	return menuRow{Text: i18n.T(cfg.lang, "menu.userChange.transaction", sanitizeMenuText(state)), Tone: menuToneMuted, Card: true, Wrap: true}
}

func menuUserMutationFailureOptions(_ string, failure menuUserMutationFailure, _ string) []menuResultOption {
	options := []menuResultOption{{Key: "D", LabelKey: "menu.port.result.runDiagnostics"}}
	if failure.detailText() != "" {
		options = append(options, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
	}
	return options
}

func menuUserMutationFailureResultPage(cfg config, actionKey string, failure menuUserMutationFailure, userLabel string) menuPage {
	page := menuUserMutationResultPage(cfg, actionKey, failure.state, userLabel)
	if failure.reason != "" && failure.stableReason {
		// Only a recognized, localized reason belongs on the primary page.
		// Unknown validator/service text stays behind Execution Details.
		page.Summary = append(page.Summary, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.reason"), failure.reason), Tone: menuToneError, Wrap: true, Card: true})
	}
	if failure.state == "FAILED" || failure.state == "RECOVERY_REQUIRED" || failure.state == "ROLLED_BACK" {
		page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.userChange.failedNext"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return page
}

func menuUserMutationFailureDetailRows(cfg config, failure menuUserMutationFailure) []menuRow {
	rows := []menuRow{
		menuUserMutationStateRow(cfg, failure.state),
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.result.exitCode"), failure.exitCode), Tone: menuToneMuted, Card: true},
	}
	for _, line := range strings.Split(failure.detailText(), "\n") {
		if strings.TrimSpace(line) != "" {
			rows = append(rows, menuRow{Text: line, Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	return rows
}

func menuShowUserMutationFailure(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, actionKey string, failure menuUserMutationFailure, userLabel string) string {
	for ctx.Err() == nil {
		options := menuUserMutationFailureOptions(actionKey, failure, userLabel)
		_, action := menuReadonlyPaginatedResultLoop(ctx, scanner, opts, cfg, func(c config) menuPage {
			page := menuUserMutationFailureResultPage(c, actionKey, failure, userLabel)
			caps := detectMenuTerminalCaps(opts.In, opts.Out)
			page.Footer = menuShortcutRows(c.lang, caps, "0", "menu.result.return")
			return page
		}, options, "menu.result.return")
		switch action {
		case "2":
			menuDetailPageBack(ctx, scanner, opts, cfg, "menu.result.details", "menu.result.return", func(c config) []menuRow {
				return menuUserMutationFailureDetailRows(c, failure)
			})
			continue
		case "D":
			return "doctor"
		default:
			return ""
		}
	}
	return ""
}

func menuShowUserMutationResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, actionKey, state, userLabel string) string {
	for ctx.Err() == nil {
		options := menuUserMutationResultOptions(actionKey, state, userLabel)
		_, action := menuReadonlyPaginatedResultLoop(ctx, scanner, opts, cfg, func(c config) menuPage {
			return menuUserMutationResultFrame(c, opts, actionKey, state, userLabel)
		}, options, "menu.result.return")
		if action == "2" {
			menuDetailPageBack(ctx, scanner, opts, cfg, "menu.result.details", "menu.result.return", func(c config) []menuRow {
				return []menuRow{menuUserMutationStateRow(c, state)}
			})
			continue
		}
		return action
	}
	return ""
}

func menuUserMutationResultFrame(cfg config, opts Options, actionKey, state, userLabel string) menuPage {
	page := menuUserMutationResultPage(cfg, actionKey, state, userLabel)
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	page.Footer = menuShortcutRows(cfg.lang, caps, "0", "menu.result.return")
	return page
}

func menuRenderUserMutationResult(opts Options, cfg config, actionKey, state, userLabel string) {
	page := menuUserMutationResultPage(cfg, actionKey, state, userLabel)
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuWaitForUpdateStatusAction(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) string {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	for ctx.Err() == nil {
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return "back"
		}
		choice := strings.ToLower(menuASCIIDecimalDigits(strings.TrimSpace(line)))
		if choice == "0" || choice == "q" || choice == "b" || choice == "back" {
			return "back"
		}
		if choice == "c" {
			return "configure"
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
	}
	return "back"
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
	// The pause is UI, so it follows the language the operator last chose even
	// when the caller is still holding the config it entered with.
	cfg = menuSessionConfig(cfg)
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	if !caps.TTY || ctx.Err() != nil {
		return
	}
	fmt.Fprintf(opts.Out, "\n  0  %s\n", i18n.T(cfg.lang, "menu.back"))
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
		if !menuConfirmText(ctx, scanner, opts, cfg, fmt.Sprintf(i18n.T(cfg.lang, "menu.label.pair"), i18n.T(cfg.lang, "menu.prompt.policy"), i18n.T(cfg.lang, "menu.policy."+policy))) {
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
		choice := menuASCIIDecimalDigits(strings.TrimSpace(line))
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
	inboundSummary := menuInboundNodeLabel(data, inboundIndex)
	if inboundSummary == "" {
		inboundSummary = i18n.T(cfg.lang, "menu.unknown")
	}
	identFlag := "--email"
	ident, ok := selectedUser, selectedUser != ""
	if mode == "add-user" {
		// The add-user page is its own simplified input page: the node it will
		// attach to, the fact that the UUID is generated by the core, and a
		// one-key cancel are all visible before the first keystroke. It is
		// rebuilt per frame so "L Change language" relabels the rows too.
		ident, ok = menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
			summary := make([]menuRow, 0, 3)
			if inboundSummary != "" {
				summary = append(summary, menuRow{Text: i18n.T(c.lang, "menu.addUser.node", sanitizeMenuText(inboundSummary)), Tone: menuToneMuted, Card: true, Wrap: true})
			}
			summary = append(summary,
				menuRow{Text: i18n.T(c.lang, "menu.addUser.uuidAutoWithAdvanced"), Tone: menuToneMuted, Card: true, Wrap: true},
			)
			return menuInputPage{
				// Title carries the parent (the users page) and the breadcrumb
				// the action, which is the order every other page uses. Using
				// the sibling action as the parent read "List users / Add a
				// user" -- a path the operator never took.
				Title:            i18n.T(c.lang, "menu.category.2"),
				Breadcrumb:       i18n.T(c.lang, "menu.action.addUser"),
				Summary:          summary,
				Prompt:           i18n.T(c.lang, "menu.addUser.prompt"),
				AllowLiteralZero: true,
				Help: []menuRow{
					menuHelpNote(c.lang, "menu.addUser.invalid"),
					menuHelpNote(c.lang, "menu.addUser.uuidAuto"),
					menuHelpNote(c.lang, "menu.input.literalZero"),
				},
				Validate: func(value string) string {
					if strings.ContainsAny(value, " \t/\\") {
						return i18n.T(c.lang, "menu.addUser.invalid")
					}
					return ""
				},
			}
		})
	}
	// A cancel already printed its own "no changes" frame; repeating the
	// invalid-option message on top of it told the operator they had typed
	// something wrong when they had asked to stop.
	cfg = menuSessionConfig(cfg)
	if !ok {
		return "", nil, false
	}
	if strings.TrimSpace(ident) == "" {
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
	compact := detectMenuTerminalCaps(opts.In, opts.Out).Rows < 32
	requestedUUID := ""
	for {
		page := menuUserChangeConfirmPage(cfg.lang, mode, ident, inboundSummary, cfg.root == "/", compact)
		if mode == "add-user" {
			page.Sections[0].Rows = append(page.Sections[0].Rows, menuRow{Text: "A  " + i18n.T(cfg.lang, "menu.addUser.advanced"), Tone: menuToneAction})
			if requestedUUID != "" {
				page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.addUser.uuidCustomSet"), Tone: menuToneMuted, Card: true, Wrap: true})
			}
		}
		choice, confirmed := menuUserConfirmChoice(ctx, scanner, opts, cfg, page, mode == "add-user")
		if confirmed {
			break
		}
		if choice == "advanced" {
			uuid, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
				uuidState := i18n.T(c.lang, "menu.addUser.uuidAuto")
				if requestedUUID != "" {
					uuidState = i18n.T(c.lang, "menu.addUser.uuidStaged")
				}
				return menuInputPage{
					Title:      i18n.T(c.lang, "menu.category.2"),
					Breadcrumb: i18n.T(c.lang, "menu.addUser.advanced"),
					Summary: []menuRow{
						{Text: uuidState, Tone: menuToneMuted, Card: true, Wrap: true},
						{Text: i18n.T(c.lang, "menu.addUser.uuidPrompt"), Tone: menuToneNormal, Card: true, Wrap: true},
					},
					Prompt:     i18n.T(c.lang, "menu.prompt.newUUID"),
					AllowEmpty: true,
					Validate: func(value string) string {
						if _, valid := normalizeMenuUUID(value); !valid {
							return i18n.T(c.lang, "menu.addUser.uuidInvalid")
						}
						return ""
					},
				}
			})
			if normalized, valid := normalizeMenuUUID(uuid); ok && valid {
				// An explicit blank restores core-generated UUID. "0" returns
				// ok=false and deliberately preserves the staged value.
				requestedUUID = normalized
			}
			cfg = menuSessionConfig(cfg)
			continue
		}
		// Paint the cancellation once, without a nested read loop. The caller's
		// menuPauseAfterOutput owns the single 0 return; using
		// menuRenderTaskCancelled here made the operator press 0 twice after
		// confirming cancellation (once for each nested wait).
		cancelled := menuUserChangeConfirmPage(cfg.lang, mode, ident, inboundSummary, cfg.root == "/", compact)
		cancelled.Summary = []menuRow{{Text: i18n.T(cfg.lang, "menu.cancelled"), Tone: menuToneMuted, Card: true, Wrap: true}}
		cancelled.Sections = nil
		renderTerminalMenuPage(opts.Out, detectMenuTerminalCaps(opts.In, opts.Out), cancelled)
		return "", nil, false
	}
	if requestedUUID != "" {
		args = append(args, "--uuid", requestedUUID)
	}
	return "xray", append([]string{"user", strings.TrimSuffix(mode, "-user")}, args...), true
}

// normalizeMenuUUID keeps the menu tolerant of a bare 32-digit hex value,
// while always passing the core its canonical RFC4122 representation. An
// empty value means "let the core generate one"; the core remains authoritative
// for UUID validity, duplicates and transaction changes.
func normalizeMenuUUID(value string) (string, bool) {
	clean := strings.ReplaceAll(strings.TrimSpace(value), "-", "")
	if clean == "" {
		return "", true
	}
	if len(clean) != 32 || strings.Trim(clean, "0123456789abcdefABCDEF") != "" {
		return "", false
	}
	clean = strings.ToLower(clean)
	return clean[0:8] + "-" + clean[8:12] + "-" + clean[12:16] + "-" + clean[16:20] + "-" + clean[20:32], true
}

func menuUserConfirmChoice(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, page menuPage, allowAdvanced bool) (string, bool) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	renderTerminalMenuPage(opts.Out, caps, page)
	for {
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.confirm.heading"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return "cancel", false
		}
		choice := strings.ToLower(menuASCIIDecimalDigits(strings.TrimSpace(line)))
		if choice == "1" {
			return "confirm", true
		}
		if allowAdvanced && choice == "a" {
			return "advanced", false
		}
		if choice == "" || choice == "0" || choice == "q" || choice == "b" || choice == "back" {
			return "cancel", false
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
}

func menuUserChangeConfirmPage(lang, mode, ident, inboundSummary string, realRoot bool, compact ...bool) menuPage {
	lowHeight := len(compact) > 0 && compact[0]
	verbKey, impactKey := "menu.action.addUser", "menu.confirm.addUser"
	if mode == "remove-user" {
		verbKey, impactKey = "menu.action.removeUser", "menu.confirm.removeUser"
	}
	targetLabelKey := "menu.confirm.target"
	if mode == "remove-user" {
		targetLabelKey = "menu.userChange.user"
	}
	rows := []menuRow{
		{Text: fmt.Sprintf(i18n.T(lang, "menu.label.pair"), i18n.T(lang, targetLabelKey), sanitizeMenuText(ident)), Tone: menuToneTitle, Card: true, Wrap: true},
	}
	if inboundSummary != "" {
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(lang, "menu.label.pair"), i18n.T(lang, "menu.userChange.inbound"), sanitizeMenuText(inboundSummary)), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if mode == "remove-user" {
		// Keep object identity, effects on new/existing sessions, and the
		// write/restart consequence as separate scanning lines. Do not promise
		// immediate disconnection: the core only guarantees rejection of new
		// connections after the new config is active.
		rows = append(rows, menuRow{Text: "", Card: false})
		for _, item := range []struct {
			key  string
			tone menuTone
		}{
			{"menu.userChange.removeNewConnections", menuToneNormal},
			{"menu.userChange.removeOtherUsers", menuToneMuted},
			{"menu.userChange.removeSessions", menuToneMuted},
			{"menu.userChange.removeApply", menuToneWarning},
		} {
			rows = append(rows, menuRow{Text: i18n.T(lang, item.key), Tone: item.tone, Card: true, Wrap: true})
		}
	}
	if mode == "uuid-user" {
		verbKey = "menu.action.userUUID"
		impactKey = "menu.userChange.uuidImpact"
	}
	if realRoot && (!lowHeight || mode != "remove-user") {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.confirm.rootUserChange"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	if mode != "remove-user" {
		rows = append(rows, menuRow{Text: i18n.T(lang, impactKey), Tone: menuToneNormal, Card: true, Wrap: true})
	}
	if mode != "remove-user" {
		// Removal puts the default directly on the 0 action to avoid repeating
		// the same cancellation instruction twice on a short preview.
		rows = append(rows,
			menuRow{Text: i18n.T(lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
		)
	}
	confirmKey := "menu.confirm.yes"
	cancelKey := "menu.cancel"
	if mode == "remove-user" {
		confirmKey = "menu.userChange.confirmRemove"
		cancelKey = "menu.cancel.default"
	}
	return menuPage{
		Title:      i18n.T(lang, "menu.category.2"),
		Breadcrumb: i18n.T(lang, verbKey),
		Summary:    rows,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(lang, confirmKey), Tone: menuToneAction},
			{Text: "0  " + i18n.T(lang, cancelKey), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(lang, "menu.overflow"),
	}
}

func readDefault(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, prompt, defaultValue string) (string, bool) {
	writeWrapped(opts.Out, fmt.Sprintf("%s [%s]", i18n.T(cfg.lang, prompt), defaultValue), terminalColumns(opts))
	fmt.Fprintf(opts.Out, "  ·  0  %s\n", i18n.T(cfg.lang, "menu.cancel"))
	fmt.Fprintf(opts.Out, "%s ", menuPromptCursor(opts))
	line, ok := menuReadLine(ctx, scanner, opts, detectMenuTerminalCaps(opts.In, opts.Out))
	if !ok {
		return "", false
	}
	value := strings.TrimSpace(line)
	if menuASCIIDecimalDigits(value) == "0" {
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
	for {
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.confirm.heading"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return false
		}
		choice := strings.ToLower(menuASCIIDecimalDigits(strings.TrimSpace(line)))
		if choice == "1" {
			return true
		}
		if choice == "" || choice == "0" || choice == "q" || choice == "b" || choice == "back" {
			return false
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
}

// menuSessionLang records the language chosen in this process. Task pages do not
// own the main loop's config, so the choice is recorded here and every later
// frame honours it; the preference file remains the copy that outlives the run.
var menuSessionLang string

// menuSessionConfig folds a language chosen on any task page into the config a
// nested loop is holding. Every page keeps its own copy of config, so a switch
// made three frames down never reached the caller: the frame changed language
// while the caller's next message and repaint stayed in the old one.
func menuSessionConfig(cfg config) config {
	if os.Getenv("IDLELEO_ASCII") == "1" {
		// ASCII is an explicit terminal capability fallback, not a request to
		// transliterate another language into question marks. Keep all nested
		// task pages and feedback in English even after a language selection.
		cfg.lang = "en"
		return cfg
	}
	if menuSessionLang != "" {
		cfg.lang = menuSessionLang
	}
	return cfg
}

// chooseMenuLanguage returns the language the operator settled on, records it as
// the session language and persists it when the environment allows. A failed or
// pinned write still changes this session, which is what the "temporary" notice
// promises.
func chooseMenuLanguage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) string {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	if caps.ASCII {
		cfg.lang = "en"
	}
	displayLang := cfg.lang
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
	persistenceKey := "menu.language.persistence"
	if cfg.langExplicit || caps.ASCII {
		persistenceKey = "menu.language.temporary"
	}
	page := menuPage{
		Title:          i18n.T(displayLang, "menu.language"),
		Summary:        []menuRow{{Text: i18n.T(displayLang, persistenceKey), Tone: menuToneMuted, Wrap: true, Card: true}},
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
	choice, _ := menuAtoi(line)
	if choice < 1 || choice > 6 {
		return cfg.lang
	}
	lang := []string{"zh", "en", "fr", "fa", "ru", "ko"}[choice-1]
	if caps.ASCII {
		lang = "en"
	}
	if !i18n.Complete(lang) {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.catalog.missing"))
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return cfg.lang
	}
	menuSessionLang = lang
	if cfg.langExplicit || caps.ASCII {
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
		// The store kept the old language; the session language above is what
		// keeps the rest of this run in the language just chosen.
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
		if columns, err := menuAtoi(value); err == nil && columns >= 20 && columns <= 1000 {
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
