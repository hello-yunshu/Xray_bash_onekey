package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/netcfg"
)

// These seams keep menu tests independent of the host's container markers and
// let the cancellation tests prove that no dispatch occurs. Production uses
// the real dispatcher, inspector and container detection.
var (
	menuNetworkDispatchCommand = dispatch
	menuNetworkInContainer     = host.InContainer
	menuNetworkGuardStatus     = deploy.InspectSNIGuard
	menuFirewallStatus         = netcfg.Status
)

// runMenuNetworkTask owns the interactive network/security tasks that need
// business input before dispatch. It returns false for modes this module does
// not own so menu.go can retain its existing generic handling. Every mutation
// is performed by the existing CLI dispatcher and its transactional core.
func runMenuNetworkTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, data menuDailyData) bool {
	cfg = menuSessionConfig(cfg)
	_ = data // The bounded snapshot is advisory; live reads below authorize defaults.
	switch selected.mode {
	case "nginx-files":
		if selected.cmd != "xray nginx-files list" {
			return false
		}
		menuNginxFilesTask(ctx, scanner, opts, cfg, selected)
		return true
	case "firewall-status":
		if selected.cmd != "net firewall status" {
			return false
		}
		menuNetworkFirewallStatus(ctx, scanner, opts, cfg, selected)
		return true
	case "guard-status":
		if selected.cmd != "xray guard show" {
			return false
		}
		menuNetworkGuardStatusTask(ctx, scanner, opts, cfg, selected)
		return true
	case "guard-policy":
		if selected.cmd != "xray guard set" {
			return false
		}
		menuNetworkGuardPolicy(ctx, scanner, opts, cfg, selected)
		return true
	case "confirm-net":
		if selected.cmd != "net firewall apply" && selected.cmd != "net firewall revert" {
			return false
		}
		menuNetworkFirewall(ctx, scanner, opts, cfg, selected)
		return true
	case "confirm-system":
		if selected.cmd == "fail2ban install" {
			menuNetworkFail2banInstall(ctx, scanner, opts, cfg, selected)
			return true
		}
		return false
	case "fail2ban-uninstall":
		if selected.cmd != "fail2ban uninstall" {
			return false
		}
		menuNetworkFail2banUninstall(ctx, scanner, opts, cfg, selected)
		return true
	case "fail2ban-status":
		if selected.cmd != "fail2ban status" {
			return false
		}
		menuNetworkFail2banStatus(ctx, scanner, opts, cfg, selected)
		return true
	case "balance-add", "balance-remove":
		want := "xray balance add"
		if selected.mode == "balance-remove" {
			want = "xray balance remove"
		}
		if selected.cmd != want {
			return false
		}
		menuNetworkBalance(ctx, scanner, opts, cfg, selected)
		return true
	case "xray-block-status":
		if selected.cmd != "xray block status" {
			return false
		}
		menuNetworkBlockStatus(ctx, scanner, opts, cfg, selected)
		return true
	case "xray-block-apply":
		if selected.cmd != "xray block apply" {
			return false
		}
		menuNetworkBlockApply(ctx, scanner, opts, cfg, selected)
		return true
	case "xray-block-remove":
		// This mode means "turn all owned blocking rules off", never a
		// fabricated `block remove` or an object-level custom-list deletion.
		if selected.cmd != "xray block off" {
			return false
		}
		menuNetworkBlockApply(ctx, scanner, opts, cfg, selected)
		return true
	default:
		return false
	}
}

func menuNetworkGuardStatusTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		status, err := menuNetworkGuardStatus(cfg.root)
		if err != nil {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, "menu.network.guard.status.unavailable")
			return
		}
		if !menuNetworkGuardKnownStatus(status.Status) {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, "menu.network.guard.status.unavailable")
			return
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, selected.key),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.guard"),
			Summary:    menuNetworkGuardSummaryRows(cfg.lang, status),
		}, []menuResultOption{
			{Key: "2", LabelKey: "menu.network.guard.status.detailsShort"},
			{Key: "R", LabelKey: "menu.doctor.recheck"},
			{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		}, "menu.back")
		switch action {
		case "2":
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{Title: i18n.T(c.lang, selected.key), Breadcrumb: i18n.T(c.lang, "menu.ia.guard"), Summary: menuNetworkGuardDetailRows(c.lang, status)}
			}, "menu.back", false)
		case "R":
			continue
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		default:
			return
		}
	}
}

func menuNetworkGuardKnownStatus(status string) bool {
	switch status {
	case "not-applicable", "active", "configured", "runtime-unverified", "drift", "inconsistent":
		return true
	default:
		return false
	}
}

func menuNetworkGuardDNSName(value string) bool {
	if len(value) > 253 || !strings.Contains(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func menuNetworkGuardSummaryRows(lang string, status deploy.SNIGuardStatus) []menuRow {
	stateKey := map[string]string{
		"not-applicable":     "menu.network.guard.status.notApplicable",
		"active":             "menu.network.guard.status.active",
		"configured":         "menu.network.guard.status.configured",
		"runtime-unverified": "menu.network.guard.status.runtimeUnverified",
		"drift":              "menu.network.guard.status.drift",
		"inconsistent":       "menu.network.guard.status.inconsistent",
	}[status.Status]
	if stateKey == "" {
		stateKey = "menu.network.guard.status.unavailable"
	}
	tone := menuToneWarning
	if status.Status == "active" {
		tone = menuToneSuccess
	} else if status.Status == "not-applicable" || status.Status == "configured" || status.Status == "runtime-unverified" {
		tone = menuToneNormal
	}
	rows := []menuRow{
		{Text: i18n.T(lang, stateKey), Tone: tone, Wrap: true, Card: true},
	}
	if status.Status != "not-applicable" || len(status.Warnings) > 0 {
		rows = append(rows, menuNetworkGuardFactsRow(lang, status))
	}
	return rows
}

func menuNetworkGuardFactsRow(lang string, status deploy.SNIGuardStatus) menuRow {
	policy := i18n.T(lang, "menu.unknown")
	if status.Policy != "" {
		switch status.Policy {
		case "isolate", "reject", "decoy":
			policy = i18n.T(lang, "menu.policy."+status.Policy)
		}
	}
	enabled := i18n.T(lang, "menu.disabled")
	if status.Enabled {
		enabled = i18n.T(lang, "menu.enabled")
	}
	return menuRow{Text: i18n.T(lang, "menu.network.guard.status.facts", enabled, policy, len(status.Warnings)), Tone: menuToneMuted, Wrap: true, Card: true}
}

func menuNetworkGuardDetailRows(lang string, status deploy.SNIGuardStatus) []menuRow {
	rows := menuNetworkGuardSummaryRows(lang, status)
	if status.Status == "not-applicable" && len(status.Warnings) == 0 {
		rows = append(rows, menuNetworkGuardFactsRow(lang, status))
	}
	yesNo := func(value bool) string {
		if value {
			return i18n.T(lang, "menu.yes")
		}
		return i18n.T(lang, "menu.no")
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, "menu.network.guard.status.applicability", yesNo(status.Applicable), yesNo(status.ManagedFront), yesNo(status.MetadataSynced)), Tone: menuToneMuted, Wrap: true, Card: true})
	if status.DenyPort > 0 && status.DenyPort <= 65535 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.network.guard.status.denyPort", status.DenyPort), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if domain := sanitizeMenuText(status.DecoyDomain); domain != "" && menuNetworkGuardDNSName(domain) {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.network.guard.status.decoyDomain", domain), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if len(status.Evidence) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.network.guard.status.evidenceCount", len(status.Evidence)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if len(status.Warnings) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.network.guard.status.warningNote", len(status.Warnings)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	return rows
}

func menuNetworkGuardPolicy(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	prompt := i18n.T(cfg.lang, "menu.prompt.policy")
	fmt.Fprintf(opts.Out, "%s\n1  %s\n2  %s\n3  %s\n0  %s\n",
		prompt,
		i18n.T(cfg.lang, "menu.policy.isolate"),
		i18n.T(cfg.lang, "menu.policy.reject"),
		i18n.T(cfg.lang, "menu.policy.decoy"),
		i18n.T(cfg.lang, "menu.cancel"))
	policy, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, map[string]string{
		"1": "isolate", "2": "reject", "3": "decoy",
	})
	if !ok || ctx.Err() != nil {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}

	args := []string{"--policy", policy}
	if policy == "decoy" {
		status, err := menuNetworkGuardStatus(cfg.root)
		if err != nil {
			menuNetworkTaskError(ctx, scanner, opts, cfg, selected, err, nil)
			return
		}
		domain, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected,
			"menu.network.guard.decoyDomain", status.DecoyDomain, true,
			func(value string) string {
				if !strings.Contains(value, ".") || strings.ContainsAny(value, " \t/\\") {
					return i18n.T(cfg.lang, "menu.network.guard.decoyDomainInvalid")
				}
				return ""
			})
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		args = append(args, "--decoy-domain", domain)

		// With no --decoy-cert/--decoy-key the core generates and owns a
		// self-signed decoy certificate. Existing external certificate pairs
		// remain an advanced CLI option, not a required menu path.
		publicIPs, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected,
			"menu.network.guard.decoyIPs", "", false, menuNetworkValidateIPList(cfg))
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		if publicIPs != "" {
			args = append(args, "--decoy-ip", publicIPs)
		}
	}

	summary := i18n.T(cfg.lang, "menu.network.guard.confirm", i18n.T(cfg.lang, "menu.policy."+policy))
	if policy == "decoy" {
		summary += "\n" + i18n.T(cfg.lang, "menu.network.guard.decoyImpact")
	}
	if !menuConfirmText(ctx, scanner, opts, cfg, summary) {
		menuRenderCancelled(opts, cfg)
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return
	}
	args = menuNetworkContainerArgs(args)
	menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, selected, args)
}

func menuNetworkFirewallStatus(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		report, err := menuFirewallStatus(ctx, cfg.root)
		if err != nil {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, "menu.network.firewall.status.unavailable")
			return
		}
		options := []menuResultOption{
			{Key: "2", LabelKey: "menu.network.firewall.status.details"},
			{Key: "R", LabelKey: "menu.doctor.recheck"},
			{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, selected.key),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.firewall"),
			Summary:    menuNetworkFirewallSummaryRows(cfg.lang, report),
		}, options, "menu.back")
		switch action {
		case "2":
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{
					Title:      i18n.T(c.lang, selected.key),
					Breadcrumb: i18n.T(c.lang, "menu.ia.firewall"),
					Summary:    menuNetworkFirewallDetailRows(c.lang, report),
				}
			}, "menu.back", false)
		case "R":
			continue
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		default:
			return
		}
	}
}

func menuNetworkFirewallSummaryRows(lang string, report netcfg.StatusReport) []menuRow {
	if !report.Installed {
		return []menuRow{{Text: i18n.T(lang, "menu.network.firewall.status.notConfigured"), Tone: menuToneWarning, Wrap: true, Card: true}}
	}
	present, missing := menuNetworkFirewallRuleCounts(report.Checks)
	tone := menuToneNormal
	if len(report.Checks) > 0 && missing == 0 {
		tone = menuToneSuccess
	} else if missing > 0 {
		tone = menuToneWarning
	}
	return []menuRow{
		{Text: i18n.T(lang, "menu.network.firewall.status.managed"), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.network.firewall.status.ports", displayNetworkFact(joinPorts(report.Ports.TCP)), displayNetworkFact(joinPorts(report.Ports.UDP)), displayNetworkFact(strings.Join(report.Families, ","))), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.network.firewall.status.rules", len(report.Checks), present, missing), Tone: tone, Wrap: true, Card: true},
	}
}

func menuNetworkFirewallDetailRows(lang string, report netcfg.StatusReport) []menuRow {
	rows := menuNetworkFirewallSummaryRows(lang, report)
	if !report.Installed {
		return rows
	}
	if len(report.Checks) == 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.network.firewall.status.noChecks"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	for _, check := range report.Checks {
		family := menuNetworkFirewallFamily(lang, check.Family)
		input := menuNetworkFirewallPresence(lang, check.Input)
		output := menuNetworkFirewallPresence(lang, check.Output)
		rows = append(rows, menuRow{
			Text: i18n.T(lang, "menu.network.firewall.status.ruleLine", family, check.Proto, check.Port, input, output),
			Tone: menuNetworkFirewallRuleTone(check.Input, check.Output), Wrap: true, Card: true,
		})
	}
	if len(report.Warnings) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.network.firewall.status.warningCount", len(report.Warnings)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	return rows
}

func menuNetworkFirewallRuleCounts(checks []netcfg.PortStatus) (present, missing int) {
	for _, check := range checks {
		for _, state := range []string{check.Input, check.Output} {
			if state == "present" {
				present++
			} else {
				missing++
			}
		}
	}
	return
}

func menuNetworkFirewallRuleTone(input, output string) menuTone {
	if input == "present" && output == "present" {
		return menuToneSuccess
	}
	return menuToneWarning
}

func menuNetworkFirewallFamily(lang, family string) string {
	switch family {
	case "iptables":
		return "IPv4"
	case "ip6tables":
		return "IPv6"
	default:
		return i18n.T(lang, "menu.unknown")
	}
}

func menuNetworkFirewallPresence(lang, state string) string {
	switch state {
	case "present":
		return i18n.T(lang, "menu.network.firewall.status.present")
	case "missing":
		return i18n.T(lang, "menu.network.firewall.status.missing")
	default:
		return i18n.T(lang, "menu.unknown")
	}
}

func menuNetworkFirewall(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	revert := strings.Contains(selected.cmd, "revert")
	status, err := netcfg.Status(ctx, cfg.root)
	if err != nil {
		menuNetworkTaskError(ctx, scanner, opts, cfg, selected, err, nil)
		return
	}

	args := []string{}
	if !revert {
		currentTCP := joinPorts(status.Ports.TCP)
		currentUDP := joinPorts(status.Ports.UDP)
		tcp, ok := menuNetworkPortList(ctx, scanner, opts, cfg, selected,
			"menu.network.firewall.tcpPrompt", currentTCP)
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		udp, ok := menuNetworkPortList(ctx, scanner, opts, cfg, selected,
			"menu.network.firewall.udpPrompt", currentUDP)
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		family, ok := menuNetworkFamily(ctx, scanner, opts, cfg, selected)
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		args = append(args, "--tcp", tcp, "--udp", udp, "--family", family)
		oldPorts := fmt.Sprintf("tcp=%s udp=%s", displayNetworkPorts(status.Ports.TCP), displayNetworkPorts(status.Ports.UDP))
		newPorts := fmt.Sprintf("tcp=%s udp=%s", displayNetworkPortText(tcp), displayNetworkPortText(udp))
		oldFamilies := strings.Join(status.Families, ",")
		message := i18n.T(cfg.lang, "menu.network.firewall.confirmApply", oldPorts, newPorts, displayNetworkFact(oldFamilies), family)
		message += "\n" + i18n.T(cfg.lang, "menu.network.firewall.impact")
		if !menuConfirmText(ctx, scanner, opts, cfg, message) {
			menuRenderCancelled(opts, cfg)
			menuPauseAfterOutput(ctx, scanner, opts, cfg)
			return
		}
	} else {
		message := i18n.T(cfg.lang, "menu.confirm.firewallRevert")
		message += "\n" + i18n.T(cfg.lang, "menu.network.firewall.revertImpact")
		if !menuConfirmText(ctx, scanner, opts, cfg, message) {
			menuRenderCancelled(opts, cfg)
			menuPauseAfterOutput(ctx, scanner, opts, cfg)
			return
		}
	}
	args = menuNetworkContainerArgs(args)
	menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, selected, args)
}

func menuNetworkFail2banStatus(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		execution := menuNetworkDispatchCapture(ctx, opts, cfg, selected, nil, "")
		if execution.code != 0 {
			action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
				Title:      i18n.T(cfg.lang, selected.key),
				Breadcrumb: i18n.T(cfg.lang, "menu.ia.firewall"),
				Summary: []menuRow{
					{Text: "× " + i18n.T(cfg.lang, "menu.network.result.failed"), Tone: menuToneError, Card: true, Wrap: true},
					{Text: i18n.T(cfg.lang, "menu.network.fail2ban.status.unavailable"), Tone: menuToneWarning, Card: true, Wrap: true},
					{Text: i18n.T(cfg.lang, "menu.network.result.exitCode", execution.code), Tone: menuToneMuted, Card: true},
					{Text: i18n.T(cfg.lang, "menu.network.result.next.generic"), Tone: menuToneMuted, Card: true, Wrap: true},
				},
			}, []menuResultOption{
				{Key: "R", LabelKey: "menu.doctor.recheck"},
				{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
			}, "menu.back")
			switch action {
			case "R":
				continue
			case "D":
				menuDoctorTask(ctx, scanner, opts, cfg)
				continue
			default:
				return
			}
		}
		if _, ok := menuNetworkFail2banReportView(execution.report); !ok {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, "menu.network.fail2ban.status.unavailable")
			return
		}
		options := []menuResultOption{{Key: "2", LabelKey: "menu.network.fail2ban.status.details"}}
		if execution.report["installed"] == true {
			options = append(options, menuResultOption{Key: "B", LabelKey: "menu.network.fail2ban.banned.action"})
			options = append(options, menuResultOption{Key: "M", LabelKey: "menu.network.fail2ban.modules.action"})
			options = append(options, menuResultOption{Key: "C", LabelKey: "menu.network.fail2ban.rules.action"})
		}
		options = append(options,
			menuResultOption{Key: "R", LabelKey: "menu.doctor.recheck"},
			menuResultOption{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		)
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, selected.key),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.firewall"),
			Summary:    menuNetworkFail2banStatusRows(cfg.lang, execution.report),
		}, options, "menu.back")
		switch action {
		case "2":
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{Title: i18n.T(c.lang, selected.key), Breadcrumb: i18n.T(c.lang, "menu.ia.firewall"), Summary: menuNetworkFail2banDetailRows(c.lang, execution.report)}
			}, "menu.back", false)
		case "B":
			if menuNetworkFail2banUnban(ctx, scanner, opts, cfg, execution.report) {
				continue
			}
			return
		case "M":
			name, ok := menuRead(ctx, scanner, opts, cfg, "menu.network.fail2ban.module.name")
			if !ok {
				continue
			}
			listed := menuNetworkDispatchCapture(ctx, opts, cfg, menuChoice{cmd: "fail2ban modules", key: selected.key}, nil, "")
			if listed.code != 0 {
				fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.network.result.failed"))
				continue
			}
			enabled, found := menuFail2banModuleEnabled(listed.report, name)
			if !found {
				fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.network.result.failed"))
				continue
			}
			action := "disable"
			if !enabled {
				action = "enable"
			}
			_ = menuNetworkDispatchCommand(ctx, opts, cfg, "fail2ban", []string{"module", action, "--name", name})
			continue
		case "C":
			name, ok := menuRead(ctx, scanner, opts, cfg, "menu.network.fail2ban.rule.name")
			if !ok {
				continue
			}
			filter, ok := menuRead(ctx, scanner, opts, cfg, "menu.network.fail2ban.rule.filter")
			if !ok {
				continue
			}
			logpath, ok := menuRead(ctx, scanner, opts, cfg, "menu.network.fail2ban.rule.logpath")
			if !ok {
				continue
			}
			_ = menuNetworkDispatchCommand(ctx, opts, cfg, "fail2ban", []string{"rules", "add", "--name", name, "--filter", filter, "--logpath", logpath})
			continue
		case "R":
			continue
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		default:
			return
		}
	}
}

// menuFail2banModuleEnabled reads the top-level JSON array emitted by
// `fail2ban modules` and returns one module's current enabled state. The
// capture helper keeps such arrays under "raw" because status reports are
// objects, so the array is decoded explicitly instead of reading a field that
// cannot exist on the capture map.
func menuFail2banModuleEnabled(report map[string]any, name string) (bool, bool) {
	raw, ok := report["raw"].(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return false, false
	}
	var modules []struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.Unmarshal([]byte(raw), &modules); err != nil {
		return false, false
	}
	for _, module := range modules {
		if module.Name == name {
			return module.Enabled, true
		}
	}
	return false, false
}

type menuFail2banJailView struct {
	name    string
	current int
	total   int
}

type menuFail2banReportView struct {
	installed    bool
	jails        []menuFail2banJailView
	current      int
	total        int
	rawAvailable bool
}

// menuNetworkFail2banReportView validates every counter before the menu can
// present a total. JSON zero values and missing fields must not become a
// plausible healthy/empty status.
func menuNetworkFail2banReportView(report map[string]any) (menuFail2banReportView, bool) {
	installed, ok := report["installed"].(bool)
	if !ok {
		return menuFail2banReportView{}, false
	}
	rawJails, exists := report["jails"]
	if !exists {
		return menuFail2banReportView{}, false
	}
	items, ok := rawJails.([]any)
	if !ok {
		return menuFail2banReportView{}, false
	}
	view := menuFail2banReportView{installed: installed, jails: make([]menuFail2banJailView, 0, len(items)), rawAvailable: menuNetworkString(report, "raw") != ""}
	maxInt := int(^uint(0) >> 1)
	for _, value := range items {
		jail, ok := value.(map[string]any)
		if !ok {
			return menuFail2banReportView{}, false
		}
		name := menuNetworkString(jail, "name")
		if !menuNetworkBoundedEnum(name, 48) {
			return menuFail2banReportView{}, false
		}
		current, currentOK := menuNetworkNonNegativeInt(jail["currentlyBanned"], maxInt)
		total, totalOK := menuNetworkNonNegativeInt(jail["totalBanned"], maxInt)
		if !currentOK || !totalOK || current > maxInt-view.current || total > maxInt-view.total {
			return menuFail2banReportView{}, false
		}
		// Status counts deliberately do not render or validate raw ban IPs;
		// the unban flow separately requires a complete valid IP list.
		view.jails = append(view.jails, menuFail2banJailView{name: name, current: current, total: total})
		view.current += current
		view.total += total
	}
	return view, true
}

type menuFail2banBannedIP struct {
	jail string
	ip   string
}

func menuNetworkFail2banBannedIPs(report map[string]any) ([]menuFail2banBannedIP, bool) {
	view, ok := menuNetworkFail2banReportView(report)
	if !ok || !view.installed {
		return nil, false
	}
	rawJails, _ := report["jails"].([]any)
	if len(rawJails) != len(view.jails) {
		return nil, false
	}
	items := []menuFail2banBannedIP{}
	for index, rawValue := range rawJails {
		jail, ok := rawValue.(map[string]any)
		if !ok {
			return nil, false
		}
		rawIPs, present := jail["bannedIPs"]
		ipValues, ok := rawIPs.([]any)
		if !present || !ok || len(ipValues) != view.jails[index].current {
			return nil, false
		}
		seen := map[string]bool{}
		for _, rawIP := range ipValues {
			ip, ok := rawIP.(string)
			parsed := net.ParseIP(ip)
			if !ok || parsed == nil {
				return nil, false
			}
			canonical := parsed.String()
			if seen[canonical] {
				return nil, false
			}
			seen[canonical] = true
			items = append(items, menuFail2banBannedIP{jail: view.jails[index].name, ip: ip})
		}
	}
	return items, true
}

// menuNetworkFail2banUnban selects an existing ban and delegates the mutation
// to the existing fail2ban unban core, which verifies the live list afterwards.
// It returns true when the caller should refresh the status snapshot.
func menuNetworkFail2banUnban(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, report map[string]any) bool {
	items, ok := menuNetworkFail2banBannedIPs(report)
	if !ok {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.fail2ban", "menu.network.fail2ban.status.unavailable")
		return false
	}
	if len(items) == 0 {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:   i18n.T(cfg.lang, "menu.network.fail2ban.banned.title"),
			Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.network.fail2ban.banned.none"), Tone: menuToneMuted, Wrap: true, Card: true}},
		}, nil, "menu.back")
		return false
	}
	start := 0
	previousStarts := []int{}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	for ctx.Err() == nil {
		end := min(start+8, len(items))
		pageSize := end - start
		var page menuPage
		for pageSize > 0 {
			end = start + pageSize
			rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.network.fail2ban.banned.choose"), Tone: menuToneMuted, Wrap: true, Card: true}}
			for i := start; i < end; i++ {
				rows = append(rows, menuRow{Text: fmt.Sprintf("%d  %s · %s", i-start+1, items[i].ip, items[i].jail), Tone: menuToneAction, Wrap: true, Card: true})
			}
			footer := []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut}}
			if len(previousStarts) > 0 {
				footer = append(footer, menuRow{Text: "Z  " + i18n.T(cfg.lang, "menu.network.fail2ban.banned.previous"), Tone: menuToneShortcut})
			}
			if end < len(items) {
				footer = append(footer, menuRow{Text: "A  " + i18n.T(cfg.lang, "menu.network.fail2ban.banned.next"), Tone: menuToneShortcut})
			}
			page = menuPage{Title: i18n.T(cfg.lang, "menu.network.fail2ban.banned.title"), Summary: rows, Footer: footer, OverflowNotice: i18n.T(cfg.lang, "menu.overflow")}
			if len(pageRowsForCaps(page, caps, false)) <= caps.Rows {
				break
			}
			pageSize--
		}
		end = start + pageSize
		if pageSize == 0 {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.fail2ban.banned.title", "menu.overflow")
			return false
		}
		renderTerminalMenuPage(opts.Out, caps, page)
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return false
		}
		action := strings.ToLower(menuASCIIDecimalDigits(strings.TrimSpace(line)))
		switch action {
		case "0", "":
			return false
		case "a":
			if end < len(items) {
				previousStarts = append(previousStarts, start)
				start = end
			}
			continue
		case "z":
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
		target := items[start+choice-1]
		impact := i18n.T(cfg.lang, "menu.network.fail2ban.unban.confirm", target.ip, target.jail)
		if !menuConfirmText(ctx, scanner, opts, cfg, impact) {
			menuRenderCancelled(opts, cfg)
			return false
		}
		selected := menuChoice{mode: "fail2ban-unban", cmd: "fail2ban unban"}
		args := []string{"--jail", target.jail, "--ip", target.ip}
		execution := menuNetworkDispatchCapture(ctx, opts, cfg, selected, args, "")
		if execution.code != 0 {
			menuShowResult(ctx, scanner, opts, cfg, menuPage{
				Title: i18n.T(cfg.lang, "menu.network.fail2ban.unban.title"),
				Summary: []menuRow{
					{Text: i18n.T(cfg.lang, "menu.network.fail2ban.unban.failed"), Tone: menuToneError, Wrap: true, Card: true},
					{Text: menuNetworkFail2banErrorText(cfg.lang, execution.diagnostic), Tone: menuToneMuted, Wrap: true, Card: true},
				},
			}, nil, "menu.back")
			return true
		}
		unbanned, unbannedOK := execution.report["unbanned"].(bool)
		alreadyAbsent, absentOK := execution.report["alreadyAbsent"].(bool)
		reportedJail, jailOK := execution.report["jail"].(string)
		reportedIP, ipOK := execution.report["ip"].(string)
		rawRemaining, remainingPresent := execution.report["remainingIPs"]
		remainingItems, remainingArrayOK := rawRemaining.([]any)
		if !unbannedOK || !absentOK || !jailOK || !ipOK || !remainingPresent || !remainingArrayOK ||
			reportedJail != target.jail || reportedIP != target.ip || (unbanned == alreadyAbsent) || (!unbanned && !alreadyAbsent) {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.fail2ban.unban.title", "menu.ops.invalidReport")
			return true
		}
		remainingIPs := make([]string, 0, len(remainingItems))
		targetStillBanned := false
		targetIP := net.ParseIP(target.ip)
		seenRemaining := map[string]bool{}
		for _, rawIP := range remainingItems {
			ip, ok := rawIP.(string)
			parsed := net.ParseIP(ip)
			if !ok || parsed == nil {
				menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.fail2ban.unban.title", "menu.ops.invalidReport")
				return true
			}
			canonical := parsed.String()
			if seenRemaining[canonical] {
				menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.fail2ban.unban.title", "menu.ops.invalidReport")
				return true
			}
			seenRemaining[canonical] = true
			if targetIP != nil && parsed.Equal(targetIP) {
				targetStillBanned = true
			}
			remainingIPs = append(remainingIPs, ip)
		}
		if targetStillBanned {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.fail2ban.unban.title", "menu.network.fail2ban.unban.stillBanned")
			return true
		}
		resultKey := "menu.network.fail2ban.unban.success"
		if alreadyAbsent {
			resultKey = "menu.network.fail2ban.unban.alreadyAbsent"
		}
		resultRows := []menuRow{{Text: i18n.T(cfg.lang, resultKey, target.ip, target.jail), Tone: menuToneSuccess, Wrap: true, Card: true}}
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.network.fail2ban.unban.remaining", len(remainingIPs)), Tone: menuToneMuted, Wrap: true, Card: true})
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.network.fail2ban.unban.title"), Summary: resultRows}, nil, "menu.back")
		return true
	}
	return false
}

func menuNetworkNonNegativeInt(value any, maxInt int) (int, bool) {
	number, ok := value.(float64)
	if !ok || number < 0 || math.IsNaN(number) || math.IsInf(number, 0) || number != math.Trunc(number) || number >= float64(maxInt) {
		return 0, false
	}
	return int(number), true
}

func menuNetworkFail2banUnavailableRows(lang string) []menuRow {
	return []menuRow{{Text: i18n.T(lang, "menu.network.fail2ban.status.unavailable"), Tone: menuToneError, Wrap: true, Card: true}}
}

func menuNetworkFail2banStatusRows(lang string, report map[string]any) []menuRow {
	view, ok := menuNetworkFail2banReportView(report)
	if !ok {
		return menuNetworkFail2banUnavailableRows(lang)
	}
	if !view.installed {
		return []menuRow{{Text: i18n.T(lang, "menu.network.fail2ban.status.notInstalled"), Tone: menuToneWarning, Wrap: true, Card: true}}
	}
	return []menuRow{
		{Text: i18n.T(lang, "menu.network.fail2ban.status.installed"), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.network.fail2ban.status.totals", len(view.jails), view.current, view.total), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.network.fail2ban.status.note"), Tone: menuToneMuted, Wrap: true, Card: true},
	}
}

func menuNetworkFail2banDetailRows(lang string, report map[string]any) []menuRow {
	view, ok := menuNetworkFail2banReportView(report)
	if !ok {
		return menuNetworkFail2banUnavailableRows(lang)
	}
	rows := menuNetworkFail2banStatusRows(lang, report)
	for _, jail := range view.jails {
		rows = append(rows, menuRow{
			Text: i18n.T(lang, "menu.network.fail2ban.status.jailLine", jail.name, jail.current, jail.total),
			Tone: menuToneMuted, Wrap: true, Card: true,
		})
	}
	if view.rawAvailable {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.network.fail2ban.status.rawAvailable"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return rows
}

func menuNetworkFail2banInstall(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.confirm.fail2banInstall")) {
		menuRenderCancelled(opts, cfg)
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return
	}
	execution := menuNetworkDispatchCapture(ctx, opts, cfg, selected, menuNetworkContainerArgs(nil), "")
	if execution.code == 0 {
		if _, ok := menuFail2banInstallReportView(execution.report); !ok {
			execution.code = 1
			execution.diagnostic = i18n.T(cfg.lang, "menu.ops.invalidReport")
		}
	}
	menuNetworkShowResult(ctx, scanner, opts, cfg, selected, execution.code, execution.report, execution.diagnostic)
}

func menuNetworkFail2banUninstall(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.network.fail2ban.uninstallConfirm")) {
		menuRenderCancelled(opts, cfg)
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return
	}
	args := menuNetworkContainerArgs(nil)
	execution := menuNetworkDispatchCapture(ctx, opts, cfg, selected, args, "")
	if execution.code != 0 && execution.report["needForce"] == true {
		candidates := menuNetworkSlice(execution.report["candidates"])
		message := i18n.T(cfg.lang, "menu.network.fail2ban.forceConfirm", len(candidates))
		if !menuConfirmText(ctx, scanner, opts, cfg, message) {
			menuRenderCancelled(opts, cfg)
			menuPauseAfterOutput(ctx, scanner, opts, cfg)
			return
		}
		// --force is only a second, explicitly confirmed acknowledgement for
		// missing ownership metadata. The core still restricts deletion to
		// fixed project artifacts and preserves third-party jails.
		execution = menuNetworkDispatchCapture(ctx, opts, cfg, selected, append(args, "--force"), "")
	}
	if execution.code == 0 {
		if _, ok := menuFail2banUninstallReportView(execution.report); !ok {
			execution.code = 1
			execution.diagnostic = i18n.T(cfg.lang, "menu.ops.invalidReport")
		}
	}
	menuNetworkShowResult(ctx, scanner, opts, cfg, selected, execution.code, execution.report, execution.diagnostic)
}

func menuNetworkBalance(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	upstream, ok := menuNetworkUpstream(ctx, scanner, opts, cfg)
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	backends, err := deploy.ListBalance(deploy.BalanceSpec{Root: cfg.root, Upstream: upstream})
	if err != nil {
		menuNetworkTaskError(ctx, scanner, opts, cfg, selected, err, nil)
		return
	}

	args := []string{"--upstream", upstream}
	if selected.mode == "balance-remove" {
		if len(backends.Backends) == 0 {
			menuNetworkTaskError(ctx, scanner, opts, cfg, selected, fmt.Errorf("%s", i18n.T(cfg.lang, "menu.network.balance.noBackends")), nil)
			return
		}
		host, port, ok := menuNetworkBackendChoice(ctx, scanner, opts, cfg, selected, backends.Backends)
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		message := i18n.T(cfg.lang, "menu.network.balance.removeConfirm", net.JoinHostPort(host, strconv.Itoa(port)), upstream)
		message += "\n" + i18n.T(cfg.lang, "menu.network.balance.impact")
		if !menuConfirmText(ctx, scanner, opts, cfg, message) {
			menuRenderCancelled(opts, cfg)
			menuPauseAfterOutput(ctx, scanner, opts, cfg)
			return
		}
		args = append(args, "--host", host, "--port", strconv.Itoa(port))
	} else {
		host, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected,
			"menu.network.balance.host", "", true, nil)
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		portRaw, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected,
			"menu.network.balance.port", "", true, menuNetworkValidatePort(cfg))
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		weightRaw, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected,
			"menu.network.balance.weight", "50", false, menuNetworkValidateWeight(cfg))
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		portNumber, _ := menuAtoi(portRaw)
		portRaw = strconv.Itoa(portNumber)
		if weightRaw != "" {
			weightNumber, _ := menuAtoi(weightRaw)
			weightRaw = strconv.Itoa(weightNumber)
		}
		message := i18n.T(cfg.lang, "menu.network.balance.addConfirm", host, portRaw, weightRaw, upstream)
		message += "\n" + i18n.T(cfg.lang, "menu.network.balance.impact")
		if !menuConfirmText(ctx, scanner, opts, cfg, message) {
			menuRenderCancelled(opts, cfg)
			menuPauseAfterOutput(ctx, scanner, opts, cfg)
			return
		}
		args = append(args, "--host", host, "--port", portRaw, "--weight", weightRaw)
	}
	args = menuNetworkContainerArgs(args)
	menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, selected, args)
}

func menuNetworkBlockStatus(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		execution := menuNetworkDispatchCapture(ctx, opts, cfg, selected, nil, "")
		if execution.code != 0 {
			menuNetworkShowResult(ctx, scanner, opts, cfg, selected, execution.code, execution.report, execution.diagnostic)
			return
		}
		if _, ok := execution.report["configured"].(bool); !ok {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, "menu.network.block.status.unavailable")
			return
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, selected.key),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.guard"),
			Summary:    menuNetworkBlockStatusRows(cfg.lang, execution.report),
		}, []menuResultOption{
			{Key: "2", LabelKey: "menu.network.block.status.details"},
			{Key: "E", LabelKey: "menu.network.block.editSwitches"},
			{Key: "O", LabelKey: "menu.network.block.objects.manage"},
			{Key: "A", LabelKey: "menu.network.block.apply"},
			{Key: "R", LabelKey: "menu.doctor.recheck"},
			{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		}, "menu.back")
		switch action {
		case "2":
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{Title: i18n.T(c.lang, selected.key), Breadcrumb: i18n.T(c.lang, "menu.ia.guard"), Summary: menuNetworkBlockDetailRows(c.lang, execution.report)}
			}, "menu.back", false)
		case "E":
			menuNetworkBlockSwitches(ctx, scanner, opts, cfg, execution.report)
			continue
		case "O":
			menuNetworkBlockObjects(ctx, scanner, opts, cfg, execution.report)
			continue
		case "A":
			if !menuNetworkBlockHasEffectivePolicy(execution.report) {
				menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.block.apply", "menu.network.block.apply.emptyPolicy")
				continue
			}
			menuNetworkBlockApply(ctx, scanner, opts, cfg, menuChoice{mode: "xray-block-apply", cmd: "xray block apply"})
		case "R":
			continue
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		default:
			return
		}
	}
}

func menuNetworkBlockSwitches(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, report map[string]any) {
	for _, key := range []string{"ads", "privateIp", "bittorrent"} {
		if _, ok := report[key].(bool); !ok {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.block.switches.title", "menu.network.block.status.unavailable")
			return
		}
	}
	switches := []struct {
		flag, jsonKey, label string
		value                bool
	}{
		{flag: "ads", jsonKey: "ads", label: "menu.network.block.switch.ads", value: report["ads"] == true},
		{flag: "private-ip", jsonKey: "privateIp", label: "menu.network.block.switch.privateIP", value: report["privateIp"] == true},
		{flag: "bittorrent", jsonKey: "bittorrent", label: "menu.network.block.switch.bittorrent", value: report["bittorrent"] == true},
	}
	for ctx.Err() == nil {
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.network.block.switches.intro"), Tone: menuToneMuted, Wrap: true, Card: true}}
		for i, item := range switches {
			state := i18n.T(cfg.lang, "menu.disabled")
			if item.value {
				state = i18n.T(cfg.lang, "menu.enabled")
			}
			rows = append(rows, menuRow{Text: fmt.Sprintf("%d  %s · %s", i+1, i18n.T(cfg.lang, item.label), state), Tone: menuToneAction, Wrap: true, Card: true})
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.network.block.switches.title"), Summary: rows}, []menuResultOption{
			{Key: "1", Hidden: true}, {Key: "2", Hidden: true}, {Key: "3", Hidden: true},
		}, "menu.back")
		index, err := strconv.Atoi(action)
		if err != nil || index < 1 || index > len(switches) {
			return
		}
		item := &switches[index-1]
		next := !item.value
		verb := "disable"
		if next {
			verb = "enable"
		}
		selected := menuChoice{mode: "xray-block-switch", cmd: "xray block " + item.flag + " " + verb}
		execution := menuNetworkDispatchCapture(ctx, opts, cfg, selected, menuNetworkContainerArgs(nil), "")
		if execution.code != 0 {
			menuNetworkShowResult(ctx, scanner, opts, cfg, selected, execution.code, execution.report, execution.diagnostic)
			return
		}
		value, ok := execution.report[item.jsonKey].(bool)
		if !ok {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.network.block.switches.title", "menu.ops.invalidReport")
			return
		}
		item.value = value
		stateLabel := i18n.T(cfg.lang, "menu.disabled")
		if value {
			stateLabel = i18n.T(cfg.lang, "menu.enabled")
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.network.block.switches.title"), Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.network.block.switches.saved", i18n.T(cfg.lang, item.label), stateLabel), Tone: menuToneSuccess, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.network.block.switches.applyHint"), Tone: menuToneWarning, Wrap: true, Card: true},
		}}, nil, "menu.back")
	}
}

func menuNetworkBlockHasEffectivePolicy(report map[string]any) bool {
	if report["ads"] == true || report["privateIp"] == true || report["bittorrent"] == true {
		return true
	}
	if len(menuNetworkStringSlice(report["countries"])) > 0 {
		return true
	}
	for _, key := range []string{"customDomains", "customIps"} {
		item, ok := report[key].(map[string]any)
		if ok && item["enabled"] == true && len(menuNetworkSlice(item["items"])) > 0 {
			return true
		}
	}
	return false
}

func menuNetworkBlockStatusRows(lang string, report map[string]any) []menuRow {
	configured := report["configured"] == true
	applied := report["applied"] == true
	drift := report["drift"] == true
	tone := menuToneNormal
	stateKey := "menu.network.block.status.notConfigured"
	if configured && applied && !drift {
		stateKey = "menu.network.block.status.applied"
		tone = menuToneSuccess
	} else if drift || configured && !applied {
		stateKey = "menu.network.block.status.attention"
		tone = menuToneWarning
	}
	owned := intFromMenuJSON(report["ownedRuleCount"])
	warnings := len(menuNetworkStringSlice(report["warnings"]))
	return []menuRow{
		{Text: i18n.T(lang, stateKey), Tone: tone, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.network.block.status.facts", configured, applied, drift, owned), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.network.block.status.policies", report["ads"] == true, report["privateIp"] == true, report["bittorrent"] == true), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.network.block.status.custom", menuNetworkBlockCustomCount(report["customDomains"]), menuNetworkBlockCustomCount(report["customIps"]), warnings), Tone: menuToneMuted, Wrap: true, Card: true},
	}
}

func menuNetworkBlockDetailRows(lang string, report map[string]any) []menuRow {
	rows := menuNetworkBlockStatusRows(lang, report)
	countries := menuNetworkStringSlice(report["countries"])
	safeCountries := make([]string, 0, len(countries))
	for _, country := range countries {
		country = strings.TrimSpace(country)
		if len(country) > 0 && len(country) <= 8 {
			safeCountries = append(safeCountries, country)
		}
		if len(safeCountries) == 24 {
			break
		}
	}
	countryText := strings.Join(safeCountries, ", ")
	if countryText == "" {
		countryText = "-"
	}
	strategy := menuNetworkString(report, "domainStrategy")
	if !menuNetworkBoundedEnum(strategy, 32) {
		strategy = i18n.T(lang, "menu.unknown")
	}
	rows = append(rows,
		menuRow{Text: i18n.T(lang, "menu.network.block.status.countries", countryText), Tone: menuToneMuted, Wrap: true, Card: true},
		menuRow{Text: i18n.T(lang, "menu.network.block.status.sniffing", strategy, report["sniffingEnabled"] == true), Tone: menuToneMuted, Wrap: true, Card: true},
		menuRow{Text: i18n.T(lang, "menu.network.block.status.geo", menuNetworkBlockGeoState(lang, report["geosite"]), menuNetworkBlockGeoState(lang, report["geoip"])), Tone: menuToneMuted, Wrap: true, Card: true},
	)
	return rows
}

func intFromMenuJSON(value any) int {
	switch v := value.(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		return 0
	}
}

func menuNetworkBlockCustomCount(value any) int {
	item, ok := value.(map[string]any)
	if !ok {
		return 0
	}
	return len(menuNetworkSlice(item["items"]))
}

func menuNetworkBlockGeoState(lang string, value any) string {
	item, ok := value.(map[string]any)
	if !ok {
		return i18n.T(lang, "menu.unknown")
	}
	switch {
	case item["missing"] == true:
		return i18n.T(lang, "menu.network.block.status.geoMissing")
	case item["stale"] == true:
		return i18n.T(lang, "menu.network.block.status.geoStale")
	default:
		return i18n.T(lang, "menu.network.block.status.geoPresent")
	}
}

func menuNetworkBoundedEnum(value string, limit int) bool {
	if value == "" || len(value) > limit {
		return false
	}
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func menuNetworkBlockApply(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	off := selected.mode == "xray-block-remove"
	key := "menu.network.block.applyConfirm"
	if off {
		key = "menu.network.block.removeConfirm"
	}
	if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, key)) {
		menuRenderCancelled(opts, cfg)
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return
	}
	args := menuNetworkContainerArgs(nil)
	cmd := selected.cmd
	confirmation := ""
	if off {
		// There is no `xray block remove` command. Removing all owned routing
		// rules is `xray block off`; list/custom/country item removal is a
		// separate object-level task and is intentionally not mapped here.
		// Do not add --yes on this route. The menu confirmation above is the
		// operator's authorization; supply it only to the core's own one-question
		// reader through a private bounded reader, not the menu scanner.
		cmd = "xray block off"
		confirmation = "y\n"
	} else {
		// apply's existing CLI gate accepts the explicit confirmation token.
		args = append(args, "--yes")
	}
	selected.cmd = cmd
	menuNetworkDispatchAndPauseInput(ctx, scanner, opts, cfg, selected, args, confirmation)
}

func menuNetworkUpstream(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (string, bool) {
	prompt := i18n.T(cfg.lang, "menu.upstream.prompt")
	fmt.Fprintf(opts.Out, "%s\n1  %s\n2  %s\n3  %s\n4  %s\n0  %s\n",
		prompt,
		i18n.T(cfg.lang, "menu.upstream.reality"),
		i18n.T(cfg.lang, "menu.upstream.ws"),
		i18n.T(cfg.lang, "menu.upstream.grpc"),
		i18n.T(cfg.lang, "menu.upstream.xhttp"),
		i18n.T(cfg.lang, "menu.cancel"))
	return menuReadMappedOption(ctx, scanner, opts, cfg, prompt, map[string]string{
		"1": deploy.BalanceUpstreamReality,
		"2": deploy.BalanceUpstreamWS,
		"3": deploy.BalanceUpstreamGRPC,
		"4": deploy.BalanceUpstreamXHTTP,
	})
}

func menuNetworkFamily(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) (string, bool) {
	prompt := i18n.T(cfg.lang, "menu.network.firewall.familyPrompt")
	fmt.Fprintf(opts.Out, "%s\n1  %s\n2  %s\n3  %s\n0  %s\n",
		prompt,
		i18n.T(cfg.lang, "menu.network.firewall.familyAuto"),
		i18n.T(cfg.lang, "menu.network.firewall.familyIPv4"),
		i18n.T(cfg.lang, "menu.network.firewall.familyDual"),
		i18n.T(cfg.lang, "menu.cancel"))
	family, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, map[string]string{
		"": "auto", "1": "auto", "2": "ipv4", "3": "dual",
	})
	if ok {
		return family, true
	}
	if ctx.Err() == nil {
		menuRenderCancelled(opts, cfg)
	}
	return "", false
}

func menuNetworkBackendChoice(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, backends []deploy.BalanceBackend) (string, int, bool) {
	prompt := i18n.T(cfg.lang, "menu.network.balance.backendPrompt")
	fmt.Fprintf(opts.Out, "%s\n", prompt)
	for i, backend := range backends {
		fmt.Fprintf(opts.Out, "%d  %s\n", i+1, net.JoinHostPort(backend.Host, strconv.Itoa(backend.Port)))
	}
	fmt.Fprintf(opts.Out, "0  %s\n", i18n.T(cfg.lang, "menu.cancel"))
	choices := map[string]string{}
	for i := range backends {
		choices[strconv.Itoa(i+1)] = strconv.Itoa(i)
	}
	raw, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, choices)
	if !ok {
		return "", 0, false
	}
	index, _ := menuAtoi(raw)
	backend := backends[index]
	return backend.Host, backend.Port, true
}

// menuNetworkInput uses a simple default-preserving prompt for optional values
// and explicit required values. It never accepts internal paths unless the
// operator chooses to supply an optional certificate pair.
func menuNetworkInput(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, key, defaultValue string, required bool, validate func(string) string) (string, bool) {
	for {
		value, ok := readDefault(ctx, scanner, opts, cfg, key, defaultValue)
		if !ok || ctx.Err() != nil {
			return "", false
		}
		value = strings.TrimSpace(value)
		if required && value == "" {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.network.invalidRequired"))
			continue
		}
		if validate != nil {
			if message := validate(value); message != "" {
				fmt.Fprintln(opts.Err, message)
				continue
			}
		}
		return value, true
	}
}

func menuNetworkPortList(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, key, current string) (string, bool) {
	for {
		raw, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected, key, current, false, nil)
		if !ok {
			return "", false
		}
		if _, err := netcfg.ParsePortList(raw); err != nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.network.firewall.portsInvalid", err.Error()))
			continue
		}
		return raw, true
	}
}

func menuNetworkValidatePort(cfg config) func(string) string {
	return func(value string) string {
		port, err := menuAtoi(value)
		if err != nil || port < 1 || port > 65535 {
			return i18n.T(cfg.lang, "menu.network.balance.portInvalid")
		}
		return ""
	}
}

func menuNetworkValidateWeight(cfg config) func(string) string {
	return func(value string) string {
		if value == "" {
			return ""
		}
		weight, err := menuAtoi(value)
		if err != nil || weight < 1 || weight > 100 {
			return i18n.T(cfg.lang, "menu.network.balance.weightInvalid")
		}
		return ""
	}
}

func menuNetworkValidateIPList(cfg config) func(string) string {
	return func(value string) string {
		if value == "" {
			return ""
		}
		for _, raw := range strings.Split(value, ",") {
			if net.ParseIP(strings.TrimSpace(raw)) == nil {
				return i18n.T(cfg.lang, "menu.network.guard.decoyIPsInvalid")
			}
		}
		return ""
	}
}

func displayNetworkPorts(ports []int) string {
	if len(ports) == 0 {
		return "-"
	}
	return joinPorts(ports)
}

func displayNetworkPortText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "-"
	}
	return raw
}

func menuNetworkContainerArgs(args []string) []string {
	if menuNetworkInContainer() {
		return append(args, "--container")
	}
	return args
}

func menuNetworkCommand(selected menuChoice) (string, []string) {
	cmd, rest, _ := strings.Cut(selected.cmd, " ")
	if rest == "" {
		return cmd, nil
	}
	return cmd, strings.Split(rest, " ")
}

func menuNetworkDispatchAndPause(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, args []string) {
	menuNetworkDispatchAndPauseInput(ctx, scanner, opts, cfg, selected, args, "")
}

type menuNetworkExecution struct {
	code       int
	report     map[string]any
	diagnostic string
}

func menuNetworkDispatchAndPauseInput(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, args []string, stdin string) {
	execution := menuNetworkDispatchCapture(ctx, opts, cfg, selected, args, stdin)
	menuNetworkShowResult(ctx, scanner, opts, cfg, selected, execution.code, execution.report, execution.diagnostic)
}

func menuNetworkDispatchCapture(ctx context.Context, opts Options, cfg config, selected menuChoice, args []string, stdin string) menuNetworkExecution {
	cmd, rest := menuNetworkCommand(selected)
	rest = append(rest, args...)
	runCfg := cfg
	runCfg.json = true
	var stdout, stderr bytes.Buffer
	runOpts := opts
	runOpts.Out, runOpts.Err = &stdout, &stderr
	if stdin != "" {
		runOpts.In = strings.NewReader(stdin)
		// Preserve opts.TTY: a non-interactive caller must not gain a bypass
		// merely because this menu adapter already read a confirmation.
	}
	code := menuNetworkDispatchCommand(ctx, runOpts, runCfg, cmd, rest)
	report := map[string]any{}
	rawJSON := bytes.TrimSpace(stdout.Bytes())
	// blockOff prints its own confirmation prompt before the JSON report.
	// Top-level JSON arrays already begin with '[' and must not be sliced at
	// the first object brace inside the array.
	if len(rawJSON) > 0 && rawJSON[0] != '{' && rawJSON[0] != '[' {
		if start := bytes.IndexByte(rawJSON, '{'); start > 0 {
			rawJSON = rawJSON[start:]
		}
	}
	if len(rawJSON) > 0 {
		if err := json.Unmarshal(rawJSON, &report); err != nil {
			report = map[string]any{"raw": string(rawJSON)}
		}
	}
	message := menuFirstLine(stderr.String())
	if code == 0 && message != "" {
		// Successful cores generally leave stderr empty. Keep any warning as
		// detail rather than discarding it with the captured stream.
		report["warning"] = message
	}
	return menuNetworkExecution{code: code, report: report, diagnostic: message}
}

func menuNetworkShowResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, code int, report map[string]any, diagnostic string) {
	rows := make([]menuRow, 0, 8)
	failed := code != 0
	if code == 0 {
		rows = append(rows, menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.network.result.success"), Tone: menuToneSuccess, Card: true, Wrap: true})
	} else {
		rows = append(rows, menuRow{Text: "× " + i18n.T(cfg.lang, "menu.network.result.failed"), Tone: menuToneError, Card: true, Wrap: true})
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.network.result.exitCode", code), Tone: menuToneMuted, Card: true})
		if diagnostic != "" {
			if selected.mode == "balance-add" || selected.mode == "balance-remove" {
				diagnostic = menuNetworkBalanceErrorText(cfg.lang, diagnostic)
			} else if selected.mode == "confirm-system" || selected.mode == "fail2ban-uninstall" {
				diagnostic = menuNetworkFail2banErrorText(cfg.lang, diagnostic)
			}
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.network.result.reason", diagnostic), Tone: menuToneWarning, Card: true, Wrap: true})
		}
	}
	rows = append(rows, menuNetworkResultRows(cfg, selected.mode, report)...)
	if warnings := menuNetworkStringSlice(report["warnings"]); len(warnings) > 0 {
		localized := make([]string, 0, len(warnings))
		for _, warning := range warnings {
			localized = append(localized, menuNetworkWarningText(cfg.lang, warning))
		}
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.network.result.warning", strings.Join(localized, "\n")), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if warning := menuNetworkString(report, "warning"); warning != "" {
		localized := warning
		if selected.mode == "confirm-system" || selected.mode == "fail2ban-uninstall" {
			localized = menuNetworkWarningText(cfg.lang, warning)
		}
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.network.result.warning", localized), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if raw := menuNetworkString(report, "raw"); raw != "" && selected.mode != "confirm-system" && selected.mode != "fail2ban-uninstall" {
		if first := menuFirstLine(raw); first != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.network.result.reason", first), Tone: menuToneMuted, Card: true, Wrap: true})
		}
	}
	nextKey := "menu.network.result.next.success"
	if failed {
		nextKey = "menu.network.result.next.generic"
	}
	if failed && selected.mode == "balance-add" {
		nextKey = "menu.network.result.next.balanceAdd"
	} else if failed && selected.mode == "balance-remove" {
		nextKey = "menu.network.result.next.balanceRemove"
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, nextKey), Tone: menuToneMuted, Card: true, Wrap: true})
	menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
		breadcrumb := i18n.T(c.lang, "menu.category.3")
		if selected.key != "" {
			breadcrumb = i18n.T(c.lang, selected.key)
		}
		return menuPage{
			Title:      i18n.T(c.lang, "menu.network.result.title"),
			Breadcrumb: breadcrumb,
			Summary:    rows,
		}
	}, "menu.back", true)
}

const (
	menuBalanceNoProbeWarning = "no liveness probe was run; nginx removes a dead backend passively via max_fails=2 fail_timeout=10"
	menuBalanceReloadWarning  = "managed nginx service is not managed on this root; reload skipped, run 'systemctl reload nginx' manually"
)

// menuNetworkWarningText translates stable core warnings at the presentation
// boundary. Unknown diagnostics stay verbatim so no external error is hidden.
func menuNetworkFail2banErrorText(lang, diagnostic string) string {
	if strings.Contains(diagnostic, "fail2ban is not installed; install it first") {
		return i18n.T(lang, "menu.network.fail2ban.error.notInstalled")
	}
	if strings.Contains(diagnostic, "no fail2ban manifest found") {
		return i18n.T(lang, "menu.network.fail2ban.error.manifestRequired")
	}
	clean := menuFirstLine(host.RedactDiagnostic(diagnostic))
	if strings.ContainsAny(clean, "/\\") || strings.Contains(clean, "permission denied") || strings.Contains(clean, "operation not permitted") {
		return i18n.T(lang, "menu.network.fail2ban.error.fileOperation")
	}
	return clean
}

func menuNetworkWarningText(lang, warning string) string {
	trimmed := strings.TrimSpace(warning)
	switch {
	case trimmed == menuBalanceNoProbeWarning:
		return i18n.T(lang, "menu.network.balance.warning.noProbe")
	case trimmed == menuBalanceReloadWarning:
		return i18n.T(lang, "menu.network.balance.warning.reloadSkipped")
	case strings.HasPrefix(trimmed, "left ") && strings.HasSuffix(trimmed, " untouched: it exists but was not created by Idleleo"):
		return i18n.T(lang, "menu.network.fail2ban.warning.foreignPreserved")
	case trimmed == "the fail2ban package is still installed; only the Idleleo jails were removed":
		return i18n.T(lang, "menu.network.fail2ban.warning.packageRemains")
	case trimmed == "sandbox root: systemd service not touched":
		return i18n.T(lang, "menu.network.fail2ban.warning.serviceNotTouched")
	case strings.HasPrefix(trimmed, "restart fail2ban failed:"):
		return i18n.T(lang, "menu.network.fail2ban.warning.restartFailed")
	case strings.HasPrefix(trimmed, "enable fail2ban failed:"):
		return i18n.T(lang, "menu.network.fail2ban.warning.enableFailed")
	default:
		clean := menuFirstLine(host.RedactDiagnostic(trimmed))
		if strings.ContainsAny(clean, "/\\") {
			return i18n.T(lang, "menu.network.fail2ban.warning.detailHidden")
		}
		return clean
	}
}

var menuBalanceErrorPatterns = []struct {
	re      *regexp.Regexp
	key     string
	intArgs map[int]bool
}{
	{re: regexp.MustCompile(`^invalid backend host (".*"): expected an IPv4 address, DNS name or IPv6 address$`), key: "menu.network.balance.error.invalidHost"},
	{re: regexp.MustCompile(`^invalid backend host (".*")$`), key: "menu.network.balance.error.invalidHost"},
	{re: regexp.MustCompile(`^backend port must be between 1 and 65535$`), key: "menu.network.balance.error.portRange"},
	{re: regexp.MustCompile(`^port (\d+) is reserved by the managed install \(443/9403/9404/9443/9444\)$`), key: "menu.network.balance.error.portReserved", intArgs: map[int]bool{1: true}},
	{re: regexp.MustCompile(`^backend weight must be between 0 and 100$`), key: "menu.network.balance.error.weightRange"},
	{re: regexp.MustCompile(`^a backend for host (\S+) already exists in .*; remove it first$`), key: "menu.network.balance.error.duplicateHost"},
	{re: regexp.MustCompile(`^refusing to remove the managed 127\.0\.0\.1 backend: it is the local Xray front this install owns$`), key: "menu.network.balance.error.managedLocal"},
	{re: regexp.MustCompile(`^refusing to remove the last (\S+) backend: the upstream would have no server$`), key: "menu.network.balance.error.lastBackend"},
	{re: regexp.MustCompile(`^no backend file .*; check 'xray balance list --upstream (\S+)'$`), key: "menu.network.balance.error.missingBackend"},
	{re: regexp.MustCompile(`^upstream (".*") is not available on a Reality install; reality-nginx is not managed by 'xray balance' — reinstall with --mode reality-balance --role primary$`), key: "menu.network.balance.error.realityUpstream"},
	{re: regexp.MustCompile(`^cannot confirm this is a reality-balance primary \(reality-nginx is not managed by 'xray balance'\); reinstall with --mode reality-balance --role primary to manage backends$`), key: "menu.network.balance.error.realityPrimary"},
	{re: regexp.MustCompile(`^upstream (".*") is not available on a TLS install; use ws, grpc or xhttp$`), key: "menu.network.balance.error.tlsUpstream"},
	{re: regexp.MustCompile(`^TLS mode (".*") has no managed Nginx upstream; 'xray balance' needs a reality-balance primary or a tls install$`), key: "menu.network.balance.error.noManagedUpstream"},
}

// menuNetworkBalanceErrorText translates stable balance validation/precondition
// errors. The CLI already wraps these in operation_failed; remove only that
// localized envelope before matching. Unrecognized diagnostics, including
// nginx and filesystem details, are returned unchanged.
func menuNetworkBalanceErrorText(lang, diagnostic string) string {
	original := diagnostic
	text := strings.TrimSpace(diagnostic)
	for _, prefixLang := range []string{lang, "en"} {
		prefix := strings.TrimSpace(i18n.T(prefixLang, "operation_failed", ""))
		if prefix == "" || !strings.HasPrefix(text, prefix) {
			continue
		}
		text = strings.TrimSpace(strings.TrimPrefix(text, prefix))
		break
	}
	for _, pattern := range menuBalanceErrorPatterns {
		matches := pattern.re.FindStringSubmatch(text)
		if matches == nil {
			continue
		}
		args := make([]any, 0, len(matches)-1)
		for index, match := range matches[1:] {
			if pattern.intArgs[index+1] {
				value, err := strconv.Atoi(match)
				if err != nil {
					return original
				}
				args = append(args, value)
				continue
			}
			// %q arguments are Go-quoted in the core diagnostic. Decode them
			// before passing the value to the localized %q template; otherwise
			// quotes/backslashes would be escaped a second time.
			if strings.HasPrefix(match, `"`) && strings.HasSuffix(match, `"`) {
				value, err := strconv.Unquote(match)
				if err != nil {
					return original
				}
				args = append(args, value)
				continue
			}
			args = append(args, match)
		}
		return i18n.T(lang, pattern.key, args...)
	}
	return original
}

type menuFail2banMutationView struct {
	written   int
	skipped   int
	files     int
	removed   int
	preserved int
	restarted bool
}

func menuFail2banInstallReportView(report map[string]any) (menuFail2banMutationView, bool) {
	jails, exists := report["jails"].([]any)
	if !exists {
		return menuFail2banMutationView{}, false
	}
	view := menuFail2banMutationView{}
	for _, value := range jails {
		jail, ok := value.(map[string]any)
		if !ok {
			return menuFail2banMutationView{}, false
		}
		name := menuNetworkString(jail, "name")
		if !menuNetworkBoundedEnum(name, 48) {
			return menuFail2banMutationView{}, false
		}
		written, ok := jail["written"].(bool)
		if !ok {
			return menuFail2banMutationView{}, false
		}
		if written {
			view.written++
		} else {
			view.skipped++
		}
	}
	files, exists := report["files"].([]any)
	if !exists {
		return menuFail2banMutationView{}, false
	}
	for _, file := range files {
		if _, ok := file.(string); !ok {
			return menuFail2banMutationView{}, false
		}
	}
	view.files = len(files)
	restarted, ok := report["serviceRestarted"].(bool)
	if !ok {
		return menuFail2banMutationView{}, false
	}
	view.restarted = restarted
	return view, true
}

func menuFail2banUninstallReportView(report map[string]any) (menuFail2banMutationView, bool) {
	removed, removedOK := report["removed"].([]any)
	preserved, preservedOK := report["preserved"].([]any)
	restarted, restartOK := report["serviceRestarted"].(bool)
	if !removedOK || !preservedOK || !restartOK {
		return menuFail2banMutationView{}, false
	}
	for _, list := range [][]any{removed, preserved} {
		for _, value := range list {
			if _, ok := value.(string); !ok {
				return menuFail2banMutationView{}, false
			}
		}
	}
	return menuFail2banMutationView{removed: len(removed), preserved: len(preserved), restarted: restarted}, true
}

func menuNetworkResultRows(cfg config, mode string, report map[string]any) []menuRow {
	row := func(key string, args ...any) menuRow {
		return menuRow{Text: i18n.T(cfg.lang, key, args...), Tone: menuToneMuted, Card: true, Wrap: true}
	}
	switch mode {
	case "confirm-net":
		oldPorts := menuNetworkPortFact(report["old"])
		newPorts := menuNetworkPortFact(report["new"])
		if oldPorts != "" || newPorts != "" {
			families := strings.Join(menuNetworkStringSlice(report["newFamilies"]), ",")
			return []menuRow{row("menu.network.firewall.resultPorts", oldPorts, newPorts, displayNetworkFact(families))}
		}
	case "guard-policy":
		if policy := menuNetworkString(report, "policy"); policy != "" {
			policyLabel := i18n.T(cfg.lang, "menu.policy."+policy)
			domain := menuNetworkString(report, "decoyDomain")
			return []menuRow{row("menu.network.guard.resultPolicy", policyLabel, displayNetworkFact(domain))}
		}
	case "confirm-system":
		if view, ok := menuFail2banInstallReportView(report); ok {
			return []menuRow{row("menu.network.fail2ban.resultInstall", view.written, view.skipped, view.files, view.restarted)}
		}
	case "fail2ban-uninstall":
		if view, ok := menuFail2banUninstallReportView(report); ok {
			return []menuRow{row("menu.network.fail2ban.resultUninstall", view.removed, view.preserved, view.restarted)}
		}
	case "balance-add", "balance-remove":
		if upstream := menuNetworkString(report, "upstream"); upstream != "" {
			return []menuRow{row("menu.network.balance.result", upstream, len(menuNetworkSlice(report["backends"])), report["changed"] == true)}
		}
	case "xray-block-status", "xray-block-apply", "xray-block-remove":
		if owned, ok := report["ownedRuleCount"].(float64); ok {
			return []menuRow{row("menu.network.block.result", report["configured"] == true, report["applied"] == true, int(owned))}
		}
	}
	return nil
}

func menuNetworkPortFact(value any) string {
	ports, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	return fmt.Sprintf("tcp=%s udp=%s",
		displayNetworkFact(menuNetworkNumberList(ports["tcp"])),
		displayNetworkFact(menuNetworkNumberList(ports["udp"])))
}

func menuNetworkNumberList(value any) string {
	items := menuNetworkSlice(value)
	parts := make([]string, 0, len(items))
	for _, item := range items {
		if number, ok := item.(float64); ok {
			parts = append(parts, strconv.Itoa(int(number)))
		}
	}
	return strings.Join(parts, ",")
}

func menuNetworkStringSlice(value any) []string {
	items := menuNetworkSlice(value)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func menuNetworkSlice(value any) []any {
	items, _ := value.([]any)
	return items
}

func menuNetworkString(report map[string]any, key string) string {
	value, _ := report[key].(string)
	return value
}

func displayNetworkFact(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

func menuNetworkTaskError(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, err error, report any) {
	_ = report
	reason := menuFirstLine(err.Error())
	if selected.mode == "balance-add" || selected.mode == "balance-remove" {
		reason = menuNetworkBalanceErrorText(cfg.lang, reason)
	}
	// The result page supplies the localized failure heading and Reason label,
	// so the underlying precondition is enough; do not nest a second
	// "operation could not start" sentence inside it.
	menuNetworkShowResult(ctx, scanner, opts, cfg, selected, 1, nil, reason)
}

func menuNetworkPauseCancelled(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	if ctx.Err() != nil {
		return
	}
	menuPauseAfterOutput(ctx, scanner, opts, cfg)
}
