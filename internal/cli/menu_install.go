package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xrayartifact"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// The first-run menu owns only the interaction: every write still goes through
// `xray install`, which keeps the preflight, lock, transaction, service and
// rollback contract of the CLI. This file resolves the trusted runtime source,
// collects the two parameters a fresh node actually needs, shows the impact and
// renders the real result.

type menuInstallChoice struct {
	mode          string // xraycfg mode: reality, reality-balance or tls
	transport     string // xraycfg transport
	label         string // i18n key of the human option label
	breadcrumbKey string // optional short i18n key for input pages
	needs         bool   // whether a real certificate domain is required
	// camouflage marks Reality: the value is the SNI the node imitates, not a
	// domain the operator owns, so it gets a safe default and different copy.
	camouflage bool
	// only marks the transport ONLY topology (mode none, loopback default).
	only bool
	// listen is the optional explicit listen address for ONLY installs.
	listen string
	// autoCert selects native ACME issuance for TLS installs.
	autoCert bool
	// role is the reality-balance role (primary or secondary).
	role string
}

var (
	menuInstallReality = menuInstallChoice{mode: "reality", transport: "raw", label: "menu.install.type.reality", camouflage: true}
	menuInstallTLSX    = menuInstallChoice{mode: "tls", transport: "xhttp", label: "menu.install.type.tls", needs: true}
	menuInstallBalance = menuInstallChoice{
		mode: "reality-balance", transport: "raw", role: "primary",
		label:         "menu.install.type.realityBalancePrimary",
		breadcrumbKey: "menu.install.balance.task",
		camouflage:    true,
	}
	menuInstallBalanceSecondary = menuInstallChoice{
		mode: "reality-balance", transport: "raw", role: "secondary",
		label:         "menu.install.type.realityBalanceSecondary",
		breadcrumbKey: "menu.install.balance.secondaryTask",
		camouflage:    true,
	}
	menuInstallDispatch         = menuDispatchJSONErr
	menuInstallArtifactResolver = menuInstallResolveArtifact
)

// menuInstallDefaultCamouflage is a well-known TLS site used as the Reality SNI
// when the operator does not name one. It is a display identity, not a secret.
const menuInstallDefaultCamouflage = "www.microsoft.com"

// menuInstallCheck is one preflight fact. Unknown is a distinct outcome: a
// check that could not run must not be rendered as passing.
type menuInstallCheck struct {
	labelKey string
	ok       bool
	unknown  bool
	detail   string
}

func menuInstallCheckTone(c menuInstallCheck) menuTone {
	switch {
	case c.unknown:
		return menuToneWarning
	case c.ok:
		return menuToneHealthy
	default:
		return menuToneError
	}
}

// menuInstallPreflight runs bounded, read-only environment checks. It never
// installs anything and never touches a service.
func menuInstallPreflight(cfg config, port int) []menuInstallCheck {
	checks := make([]menuInstallCheck, 0, 4)

	writable := false
	unknown := true
	if paths, err := host.NewPaths(cfg.root); err == nil {
		// Probe the root itself: creating the managed directory here would be
		// mistaken for an existing legacy installation by the discovery pass.
		if f, createErr := os.CreateTemp(paths.Root, ".idleleo-preflight-*"); createErr == nil {
			writable = true
			unknown = false
			name := f.Name()
			_ = f.Close()
			_ = os.Remove(name)
		}
	}
	checks = append(checks, menuInstallCheck{labelKey: "menu.install.check.write", ok: writable, unknown: unknown && !writable && cfg.root != "/"})

	// A service manager or the explicit container-only write mode is required
	// for the installed unit to be controllable at all.
	_, systemctlErr := os.Stat("/run/systemd/system")
	container := host.InContainer() || cfg.root != "/"
	checks = append(checks, menuInstallCheck{
		labelKey: "menu.install.check.service",
		ok:       systemctlErr == nil || container,
		unknown:  false,
	})

	// A container root additionally needs the explicit write acknowledgement the
	// shipped container entrypoint sets; report it before the operator confirms
	// instead of failing after the transaction started.
	if host.InContainer() && cfg.root == "/" {
		acked := os.Getenv("IDLELEO_ALLOW_SYSTEM_WRITES") == "I_ACCEPT_CONTAINER_ONLY"
		checks = append(checks, menuInstallCheck{labelKey: "menu.install.check.containerWrite", ok: acked})
	}

	if port > 0 {
		free := xraycfg.PortAvailable("", port)
		// A sandbox root never binds a host port, so host occupancy is not a
		// precondition for it. Reporting it as unknown keeps a dry run from
		// being blocked by a port this install will not use, without claiming
		// the port is free when it is not.
		unknownPort := cfg.root != "/" && !free
		checks = append(checks, menuInstallCheck{labelKey: "menu.install.check.port", ok: free, unknown: unknownPort})
	}
	return checks
}

// menuInstallBlocked reports whether a failing check prevents installation.
func menuInstallBlocked(checks []menuInstallCheck) (menuInstallCheck, bool) {
	for _, c := range checks {
		if !c.ok && !c.unknown {
			return c, true
		}
	}
	return menuInstallCheck{}, false
}

func menuRenderInstallPreflight(opts Options, cfg config, titleKey string, checks []menuInstallCheck, port int) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	rows := make([]menuRow, 0, len(checks))
	for _, c := range checks {
		mark := "✓ "
		switch {
		case c.unknown:
			mark = "! "
		case !c.ok:
			mark = "× "
		}
		label := i18n.T(cfg.lang, c.labelKey)
		if c.detail != "" {
			label = fmt.Sprintf(label, c.detail)
		}
		rows = append(rows, menuRow{Text: mark + label, Tone: menuInstallCheckTone(c), Wrap: true})
	}
	page := menuPage{
		Title:          i18n.T(cfg.lang, titleKey),
		Breadcrumb:     i18n.T(cfg.lang, "menu.install.check.heading"),
		Sections:       []menuSection{{Rows: rows}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

// menuInstallResolveArtifact resolves the trusted runtime and prints the source
// before the install runs, so the operator sees where the bytes came from.
func menuInstallResolveArtifact(ctx context.Context, opts Options, cfg config) (xrayartifact.Artifact, error) {
	fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.install.artifact.resolving"))
	art, err := xrayartifact.Resolve(ctx, xrayartifact.Options{Root: cfg.root})
	if err != nil {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.artifact.failed"))
		return xrayartifact.Artifact{}, err
	}
	fmt.Fprintln(opts.Out, fmt.Sprintf(i18n.T(cfg.lang, "menu.install.artifact.source"),
		art.Source, art.Version, art.SHA256))
	return art, nil
}

func menuInstallRenderFailure(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, taskKey string, code int, err error) {
	reason := sanitizeMenuText(err.Error())
	if reason == "" {
		reason = i18n.T(cfg.lang, "menu.install.result.fail")
	}
	nextKey := "menu.install.result.failNext"
	if strings.Contains(reason, "rollback failed") || strings.Contains(reason, "recovery journal kept") || strings.Contains(reason, "RECOVERY_REQUIRED") {
		// A failed rollback is not a verified rollback. Do not tell the operator
		// that the installer cleaned up after itself when the core explicitly
		// says recovery is still required.
		nextKey = "menu.install.result.recoveryNext"
	}
	rows := []menuRow{
		{Text: "× " + i18n.T(cfg.lang, "menu.install.result.fail"), Tone: menuToneError, Card: true, Wrap: true},
		{Text: i18n.T(cfg.lang, "menu.install.result.reason", reason), Tone: menuToneWarning, Card: true, Wrap: true},
		{Text: i18n.T(cfg.lang, nextKey), Tone: menuToneMuted, Card: true, Wrap: true},
	}
	resultTaskKey := "menu.install.result.title." + strings.TrimPrefix(taskKey, "menu.install.title.")
	menuInstallShowResult(ctx, scanner, opts, cfg, resultTaskKey, code, rows)
}

func menuInstallBreadcrumb(lang, breadcrumbKey string) string {
	if breadcrumbKey != "" {
		return i18n.T(lang, breadcrumbKey)
	}
	return i18n.T(lang, "menu.home.title.new")
}

func menuInstallResultRows(lang string, exitCode int, rows []menuRow) []menuRow {
	if exitCode < 0 || len(rows) == 0 {
		return rows
	}
	exitRow := menuRow{Text: i18n.T(lang, "menu.install.result.exitCode", exitCode), Tone: menuToneMuted, Card: true}
	ordered := make([]menuRow, 0, len(rows)+1)
	ordered = append(ordered, rows[0], exitRow)
	ordered = append(ordered, rows[1:]...)
	return ordered
}

func menuInstallResultPage(lang, titleKey string, rows []menuRow, page, pageCount int) menuPage {
	if pageCount > 1 {
		rows = append([]menuRow{}, rows...)
		rows = append(rows, menuRow{
			Text: i18n.T(lang, "menu.result.pageStatus", page+1, pageCount),
			Tone: menuToneMuted, Card: true,
		})
	}
	footer := []menuRow{{Text: "0  " + i18n.T(lang, "menu.result.return.install"), Tone: menuToneShortcut}}
	if pageCount > 1 {
		footer = append(footer, menuRow{Text: "N  " + i18n.T(lang, "menu.result.nextPage"), Tone: menuToneAction})
		footer = append(footer, menuRow{Text: "P  " + i18n.T(lang, "menu.result.previousPage"), Tone: menuToneAction})
	}
	resultPage := menuPage{
		Title:      i18n.T(lang, titleKey),
		Breadcrumb: i18n.T(lang, "menu.install.result.breadcrumb"),
		Summary:    rows,
		Footer:     footer,
		Prompt:     i18n.T(lang, "menu.prompt"),
	}
	if pageCount <= 1 {
		// Keep the truthful warning for an exceptional single row that is
		// taller than the viewport; normal multi-page frames use N/P instead.
		resultPage.OverflowNotice = i18n.T(lang, "menu.overflow")
	}
	return resultPage
}

func menuInstallShowResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string, exitCode int, rows []menuRow) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	pageIndex := 0
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		localizedRows := menuInstallResultRows(cfg.lang, exitCode, rows)
		build := func(summary []menuRow, page, count int) menuPage {
			return menuInstallResultPage(cfg.lang, titleKey, summary, page, count)
		}
		pageRows := menuPaginateResultRows(localizedRows, caps, build)
		pageIndex = min(pageIndex, len(pageRows)-1)
		page := build(pageRows[pageIndex], pageIndex, len(pageRows))
		renderTerminalMenuPage(opts.Out, caps, page)
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		choice := menuASCIIDecimalDigits(strings.TrimSpace(line))
		switch {
		case choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "b") || strings.EqualFold(choice, "back"):
			return
		case strings.EqualFold(choice, "n") || strings.EqualFold(choice, "next"):
			if pageIndex+1 < len(pageRows) {
				pageIndex++
			}
		case strings.EqualFold(choice, "p") || strings.EqualFold(choice, "prev"):
			if pageIndex > 0 {
				pageIndex--
			}
		default:
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
}

func menuInstallShowCancelled(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string, choice menuInstallChoice) {
	menuRenderTaskCancelled(ctx, scanner, opts, cfg, func(c config) menuPage {
		return menuPage{
			Title:      i18n.T(c.lang, titleKey),
			Breadcrumb: menuInstallBreadcrumb(c.lang, choice.breadcrumbKey),
		}
	}, "menu.result.return.install")
}

// menuInstallProxy implements the first-run proxy install: environment check,
// node type, port (and domain when TLS is chosen), impact preview, default-cancel
// confirmation, then the real `xray install` transaction and a typed result.
func menuInstallProxy(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	titleKey := "menu.install.title.proxy"
	if data := readMenuDailyData(ctx, cfg.root, cfg.lang); data.Installation.State == menuDataKnown && data.Installation.Value {
		// Re-installing over a managed node keeps the CLI's adopt semantics but
		// is a different risk; the menu only offers first install.
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.alreadyInstalled"))
		return
	}

	// The default is the port a fresh node would bind, so the preflight can
	// answer the question that most often blocks a first install.
	checks := menuInstallPreflight(cfg, 443)
	menuRenderInstallPreflight(opts, cfg, titleKey, checks, 443)
	if blocked, ok := menuInstallBlocked(checks); ok {
		fmt.Fprintln(opts.Err, fmt.Sprintf(i18n.T(cfg.lang, "menu.install.blocked"),
			i18n.T(cfg.lang, blocked.labelKey)))
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.blockedNext"))
		if blocked.labelKey == "menu.install.check.containerWrite" {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.containerWriteHint"))
		}
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return
	}

	choice, ok := menuInstallChooseType(ctx, scanner, opts, cfg)
	if !ok {
		return
	}
	port, ok := menuInstallReadPort(ctx, scanner, opts, cfg)
	if !ok {
		return
	}
	if !xraycfg.PortAvailable("", port) {
		fmt.Fprintln(opts.Err, fmt.Sprintf(i18n.T(cfg.lang, "menu.install.portBusy"), port))
		return
	}
	domain := ""
	if choice.needs {
		domain, ok = menuInstallReadDomain(ctx, scanner, opts, cfg)
		if !ok {
			return
		}
	} else if choice.camouflage {
		domain, ok = menuInstallReadServerName(ctx, scanner, opts, cfg, choice.breadcrumbKey)
		if !ok {
			return
		}
	}
	if choice.only {
		listen, ok := menuInstallReadListen(ctx, scanner, opts, cfg)
		if !ok {
			return
		}
		choice.listen = listen
	}
	certPath, keyPath := "", ""
	if choice.needs {
		certPath, keyPath, ok = menuInstallChooseCertificate(ctx, scanner, opts, cfg, domain)
		if !ok {
			return
		}
	}
	backend := ""
	if choice.mode == "reality-balance" && choice.role != "secondary" {
		backend, ok = menuInstallReadOptionalBackend(ctx, scanner, opts, cfg, choice.breadcrumbKey)
		if !ok {
			return
		}
	}

	menuInstallProxyPreview(opts, cfg, choice, port, domain, backend)
	// A confirmation page accepts only an explicit "1"; it must not advertise
	// "? Help"/"L Language", because anything that is not "1" is a No here and
	// asking for help would silently cancel the install.
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuPage{
		Title:   i18n.T(cfg.lang, titleKey),
		Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.install.confirm"), Tone: menuToneWarning, Card: true, Wrap: true}},
		Footer:  []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneShortcut}},
		Prompt:  i18n.T(cfg.lang, "menu.confirm.heading"),
	}) {
		menuInstallShowCancelled(ctx, scanner, opts, cfg, titleKey, choice)
		return
	}
	if ctx.Err() != nil {
		return
	}

	art, err := menuInstallArtifactResolver(ctx, opts, cfg)
	if err != nil {
		menuInstallRenderFailure(ctx, scanner, opts, cfg, titleKey, 1, err)
		return
	}

	args := []string{
		"--mode", choice.mode,
		"--transport", choice.transport,
		"--port", strconv.Itoa(port),
		"--binary", art.Path,
	}
	if domain != "" {
		args = append(args, "--domain", domain)
	}
	if choice.only && choice.listen != "" {
		args = append(args, "--listen", choice.listen)
		if strings.TrimSpace(choice.listen) != "127.0.0.1" && strings.TrimSpace(choice.listen) != "::1" {
			args = append(args, "--allow-non-loopback")
		}
	}
	if certPath != "" {
		args = append(args, "--cert", certPath, "--cert-key", keyPath)
	}
	if choice.mode == "reality-balance" {
		role := choice.role
		if role == "" {
			role = "primary"
		}
		args = append(args, "--role", role)
		if role != "secondary" && backend != "" {
			args = append(args, "--backend", backend)
		}
	}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "menu.install.running"))
	code, raw, errRaw := menuInstallDispatch(ctx, opts, cfg, "xray", append([]string{"install"}, args...))
	if code != 0 {
		menuInstallRenderFailure(ctx, scanner, opts, cfg, titleKey, code, errors.New(menuInstallReportError(raw, errRaw)))
		return
	}
	var report struct {
		Mode           string   `json:"mode"`
		Transport      string   `json:"transport"`
		TLS            string   `json:"tls"`
		ConfigPath     string   `json:"configPath"`
		ConfigSHA256   string   `json:"configSha256"`
		ServiceActive  string   `json:"serviceActive"`
		ServiceEnabled string   `json:"serviceEnabled"`
		NginxManaged   bool     `json:"nginxManaged"`
		NginxVerified  bool     `json:"nginxVerified"`
		Warnings       []string `json:"warnings"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		menuInstallRenderFailure(ctx, scanner, opts, cfg, titleKey, code, errors.New(i18n.T(cfg.lang, "menu.install.result.invalidReport")))
		return
	}

	// The service state decides the headline: a committed transaction that left
	// the unit inactive is not a working node and must not be green.
	healthy := strings.EqualFold(report.ServiceActive, "active")
	rows := make([]menuRow, 0, 8)
	if healthy {
		rows = append(rows, menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.install.result.ok"), Tone: menuToneHealthy, Card: true, Wrap: true})
	} else {
		rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.install.result.unverified"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	rows = append(rows,
		menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.result.target"), sanitizeMenuText(report.Mode), sanitizeMenuText(report.Transport), sanitizeMenuText(report.TLS)), Tone: menuToneMuted, Card: true, Wrap: true},
		menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.result.service"), localizedServiceState(cfg.lang, report.ServiceActive), localizedServiceState(cfg.lang, report.ServiceEnabled)), Tone: menuToneMuted, Card: true, Wrap: true},
		menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.result.config"), sanitizeMenuText(report.ConfigPath), sanitizeMenuText(report.ConfigSHA256)), Tone: menuToneMuted, Card: true, Wrap: true},
	)
	if report.NginxManaged {
		mark := "!"
		if report.NginxVerified {
			mark = "✓"
		}
		rows = append(rows, menuRow{Text: fmt.Sprintf("%s %s", mark, fmt.Sprintf(i18n.T(cfg.lang, "menu.install.result.nginx"), menuLocalizedBool(cfg.lang, report.NginxVerified))), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	for _, w := range report.Warnings {
		rows = append(rows, menuInstallWarningRow(menuInstallLocalizedWarning(cfg.lang, w)))
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.install.result.next"), Tone: menuToneMuted, Card: true, Wrap: true})
	menuInstallShowResult(ctx, scanner, opts, cfg, "menu.install.result.title.proxy", code, rows)
}

func menuInstallProxyPreview(opts Options, cfg config, choice menuInstallChoice, port int, domain string, backend ...string) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	rows := []menuRow{
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.preview.target"), i18n.T(cfg.lang, choice.label)), Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.preview.port"), port), Card: true},
	}
	if domain != "" {
		key := "menu.install.preview.domain"
		if choice.camouflage {
			key = "menu.install.preview.serverName"
		}
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, key), sanitizeMenuText(domain)), Card: true})
	}
	if choice.mode == "reality-balance" {
		target := "-"
		if len(backend) > 0 && backend[0] != "" {
			target = backend[0]
		}
		rows = append(rows,
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.balance.previewBackend"), sanitizeMenuText(target)), Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.install.balance.identityAutomatic"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, "menu.install.preview.impact"), Tone: menuToneWarning, Card: true, Wrap: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.install.preview.rollback"), Tone: menuToneMuted, Card: true, Wrap: true},
	)
	page := menuPage{
		Title:          i18n.T(cfg.lang, "menu.install.title.proxy"),
		Breadcrumb:     i18n.T(cfg.lang, "menu.install.preview.heading"),
		Summary:        rows,
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}

func menuInstallChooseType(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (menuInstallChoice, bool) {
	choices := map[string]string{
		"1": menuInstallReality.label,
		"2": menuInstallTLSX.label,
		"3": "menu.install.type.relay",
		"4": menuInstallBalance.label,
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	menuRenderSelection(opts, cfg, caps, i18n.T(cfg.lang, "menu.install.type.heading"),
		i18n.T(cfg.lang, "menu.install.type.prompt"), []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, menuInstallReality.label) + " · " + i18n.T(cfg.lang, "menu.install.type.realitySub")},
			{Text: "2  " + i18n.T(cfg.lang, menuInstallTLSX.label) + " · " + i18n.T(cfg.lang, "menu.install.type.transportSub")},
			{Text: "3  " + i18n.T(cfg.lang, "menu.install.type.relay")},
			{Text: "4  " + i18n.T(cfg.lang, "menu.install.type.realityBalancePrimary")},
		})
	value, ok := menuReadMappedOption(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.install.type.prompt"), choices)
	if !ok {
		return menuInstallChoice{}, false
	}
	switch value {
	case menuInstallTLSX.label:
		return menuInstallChooseTransportDeployment(ctx, scanner, opts, cfg)
	case menuInstallBalance.label:
		return menuInstallBalance, true
	case "menu.install.type.relay":
		menuInstallRelay(ctx, scanner, opts, cfg)
		return menuInstallChoice{}, false
	default:
		return menuInstallChooseReality(ctx, scanner, opts, cfg)
	}
}

func menuInstallChooseReality(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (menuInstallChoice, bool) {
	// Bash menu_install_reality: five deployment schemes (M04).
	keys := []string{
		"menu.install.reality.nginx",
		"menu.install.reality.standard",
		"menu.install.reality.transport",
		"menu.install.reality.transportNginx",
		"menu.install.type.realityBalancePrimary",
		"menu.install.type.realityBalanceSecondary",
	}
	choices := map[string]string{}
	rows := make([]menuRow, 0, len(keys))
	for i, key := range keys {
		idx := strconv.Itoa(i + 1)
		choices[idx] = key
		rows = append(rows, menuRow{Text: idx + "  " + i18n.T(cfg.lang, key)})
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	menuRenderSelection(opts, cfg, caps, i18n.T(cfg.lang, "menu.install.reality.heading"),
		i18n.T(cfg.lang, "menu.install.type.prompt"), rows)
	value, ok := menuReadMappedOption(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.install.type.prompt"), choices)
	if !ok {
		return menuInstallChoice{}, false
	}
	switch value {
	case "menu.install.reality.nginx":
		return menuInstallChoice{mode: "reality-nginx", transport: "raw", label: value, camouflage: true}, true
	case "menu.install.reality.standard":
		return menuInstallChoice{mode: "reality", transport: "raw", label: value, camouflage: true}, true
	case "menu.install.reality.transport":
		transport, ok := menuInstallChooseProtocol(ctx, scanner, opts, cfg)
		if !ok {
			return menuInstallChoice{}, false
		}
		return menuInstallChoice{mode: "reality", transport: transport, label: value, camouflage: true}, true
	case "menu.install.reality.transportNginx":
		transport, ok := menuInstallChooseProtocol(ctx, scanner, opts, cfg)
		if !ok {
			return menuInstallChoice{}, false
		}
		return menuInstallChoice{mode: "reality-nginx", transport: transport, label: value, camouflage: true}, true
	case "menu.install.type.realityBalanceSecondary":
		return menuInstallBalanceSecondary, true
	default:
		return menuInstallBalance, true
	}
}

func menuInstallChooseTransportDeployment(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (menuInstallChoice, bool) {
	choices := map[string]string{"1": "menu.install.transport.tls", "2": "menu.install.transport.only"}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	menuRenderSelection(opts, cfg, caps, i18n.T(cfg.lang, "menu.install.transport.heading"),
		i18n.T(cfg.lang, "menu.install.type.prompt"), []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.install.transport.tls")},
			{Text: "2  " + i18n.T(cfg.lang, "menu.install.transport.only")},
		})
	value, ok := menuReadMappedOption(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.install.type.prompt"), choices)
	if !ok {
		return menuInstallChoice{}, false
	}
	if value == "menu.install.transport.only" {
		rows := menuRillConfirmRows(cfg.lang, "menu.install.only.warning")
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true})
		if !menuConfirmPage(ctx, scanner, opts, cfg, menuPage{
			Title:   i18n.T(cfg.lang, "menu.install.transport.heading"),
			Summary: rows,
			Footer:  []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneShortcut}},
		}) {
			return menuInstallChoice{}, false
		}
		transport, ok := menuInstallChooseProtocol(ctx, scanner, opts, cfg)
		if !ok {
			return menuInstallChoice{}, false
		}
		return menuInstallChoice{mode: "none", transport: transport, label: "menu.install.transport.only", only: true}, true
	}
	transport, ok := menuInstallChooseProtocol(ctx, scanner, opts, cfg)
	if !ok {
		return menuInstallChoice{}, false
	}
	return menuInstallChoice{mode: "tls", transport: transport, label: "menu.install.type.tls", needs: true, autoCert: true}, true
}

// menuInstallChooseProtocol implements the Bash fourth-level 5 transports (M07).
func menuInstallChooseProtocol(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (string, bool) {
	transports := map[string]string{"1": "ws", "2": "grpc", "3": "xhttp", "4": "ws+xhttp", "5": "ws+grpc+xhttp"}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	menuRenderSelection(opts, cfg, caps, i18n.T(cfg.lang, "menu.install.protocol.heading"),
		i18n.T(cfg.lang, "menu.install.protocol.prompt"), []menuRow{
			{Text: "1  ws"},
			{Text: "2  gRPC"},
			{Text: "3  xHTTP"},
			{Text: "4  ws+xHTTP"},
			{Text: "5  ws+gRPC+xHTTP"},
		})
	value, ok := menuReadMappedOption(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.install.protocol.prompt"), transports)
	if !ok {
		return "", false
	}
	return value, true
}

func menuInstallReadListen(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (string, bool) {
	return menuReadDefaultValuePage(ctx, scanner, opts, cfg,
		"menu.install.title.proxy", i18n.T(cfg.lang, "menu.install.listen.breadcrumb"),
		"menu.install.listenPrompt", "127.0.0.1", func(value string) string {
			value = strings.TrimSpace(value)
			if net.ParseIP(value) == nil {
				return i18n.T(cfg.lang, "menu.install.invalidListen")
			}
			return ""
		})
}

// menuInstallChooseCertificate lets TLS installs either issue a native ACME
// certificate (Bash first-install behaviour) or point at an existing pair.
func menuInstallChooseCertificate(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, domain string) (string, string, bool) {
	choices := map[string]string{"1": "menu.install.cert.auto", "2": "menu.install.cert.existing", "3": "menu.install.cert.defer"}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	menuRenderSelection(opts, cfg, caps, i18n.T(cfg.lang, "menu.install.cert.heading"),
		i18n.T(cfg.lang, "menu.install.type.prompt"), []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.install.cert.auto")},
			{Text: "2  " + i18n.T(cfg.lang, "menu.install.cert.existing")},
			{Text: "3  " + i18n.T(cfg.lang, "menu.install.cert.defer")},
		})
	value, ok := menuReadMappedOption(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.install.type.prompt"), choices)
	if !ok {
		return "", "", false
	}
	switch value {
	case "menu.install.cert.auto":
		args := []string{
			"issue", "--domain", domain,
			"--webroot", "/var/www/html",
			"--cert-out", "/etc/idleleo/cert/xray.crt",
			"--key-out", "/etc/idleleo/cert/xray.key",
			"--production", "--standalone", "--json",
		}
		code, raw, errRaw := menuInstallDispatch(ctx, opts, cfg, "xray", append([]string{"cert"}, args...))
		if code != 0 {
			menuInstallRenderFailure(ctx, scanner, opts, cfg, "menu.install.title.proxy", code,
				errors.New(menuInstallReportError(raw, errRaw)))
			return "", "", false
		}
		// A certificate issued by this flow must have a renewal scheduler that
		// fires within 30 days (Bash assert_cert_renewal_scheduler).
		schedArgs := []string{"cert", "auto-update", "--domain", domain,
			"--webroot", "/var/www/html",
			"--cert-out", "/etc/idleleo/cert/xray.crt",
			"--key-out", "/etc/idleleo/cert/xray.key", "--json"}
		schedCode, schedRaw, schedErr := menuInstallDispatch(ctx, opts, cfg, "xray", schedArgs)
		if schedCode != 0 {
			menuInstallRenderFailure(ctx, scanner, opts, cfg, "menu.install.title.proxy", schedCode,
				errors.New(menuInstallReportError(schedRaw, schedErr)))
			return "", "", false
		}
		if cfg.root == "/" {
			if assertRep, assertErr := schedule.AssertCertRenewalScheduler(cfg.root); assertErr != nil {
				menuInstallRenderFailure(ctx, scanner, opts, cfg, "menu.install.title.proxy", 1, assertErr)
				return "", "", false
			} else if len(assertRep.Warnings) > 0 {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.cert.scheduleWarning"))
			}
		}
		return "/etc/idleleo/cert/xray.crt", "/etc/idleleo/cert/xray.key", true
	case "menu.install.cert.existing":
		certPath, ok := menuReadDefaultValuePage(ctx, scanner, opts, cfg,
			"menu.install.title.proxy", i18n.T(cfg.lang, "menu.install.cert.existing"),
			"menu.install.certPathPrompt", "", func(value string) string {
				value = strings.TrimSpace(value)
				if !strings.HasPrefix(value, "/") {
					return i18n.T(cfg.lang, "menu.install.invalidCertPath")
				}
				return ""
			})
		if !ok {
			return "", "", false
		}
		keyPath, ok := menuReadDefaultValuePage(ctx, scanner, opts, cfg,
			"menu.install.title.proxy", i18n.T(cfg.lang, "menu.install.cert.existing"),
			"menu.install.keyPathPrompt", "", func(value string) string {
				value = strings.TrimSpace(value)
				if !strings.HasPrefix(value, "/") {
					return i18n.T(cfg.lang, "menu.install.invalidCertPath")
				}
				return ""
			})
		if !ok {
			return "", "", false
		}
		return strings.TrimSpace(certPath), strings.TrimSpace(keyPath), true
	default:
		return "", "", true
	}
}

func menuInstallReadPort(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (int, bool) {
	raw, ok := menuReadDefaultValuePage(ctx, scanner, opts, cfg,
		"menu.install.title.proxy", i18n.T(cfg.lang, "menu.install.port.breadcrumb"),
		"menu.install.portPrompt", "443", func(value string) string {
			port, err := menuAtoi(strings.TrimSpace(value))
			if err != nil || port < 1 || port > 65535 {
				return i18n.T(cfg.lang, "menu.install.invalidPort")
			}
			return ""
		})
	if !ok {
		return 0, false
	}
	port, err := menuAtoi(strings.TrimSpace(raw))
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func menuInstallReadDomain(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (string, bool) {
	return menuReadDefaultValuePage(ctx, scanner, opts, cfg,
		"menu.install.title.proxy", i18n.T(cfg.lang, "menu.install.type.tls"),
		"menu.install.domainPrompt", "", func(domain string) string {
			if domain == "" || strings.ContainsAny(domain, " /\\") || !strings.Contains(domain, ".") {
				return i18n.T(cfg.lang, "menu.install.invalidDomain")
			}
			return ""
		})
}

func menuInstallReadOptionalBackend(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, breadcrumbKey string) (string, bool) {
	value, ok := menuReadDefaultValuePage(ctx, scanner, opts, cfg,
		"menu.install.title.proxy", i18n.T(cfg.lang, breadcrumbKey),
		"menu.install.balance.backendPrompt", "", func(value string) string {
			value = strings.TrimSpace(value)
			if value == "" {
				return ""
			}
			host, portText, err := net.SplitHostPort(value)
			if err != nil || strings.TrimSpace(host) == "" {
				return i18n.T(cfg.lang, "menu.install.balance.backendInvalid")
			}
			port, err := menuAtoi(portText)
			if err != nil || port < 1 || port > 65535 {
				return i18n.T(cfg.lang, "menu.install.balance.backendInvalid")
			}
			return ""
		})
	if !ok || strings.TrimSpace(value) == "" {
		return value, ok
	}
	if host, portText, err := net.SplitHostPort(strings.TrimSpace(value)); err == nil {
		if port, err := menuAtoi(portText); err == nil {
			value = net.JoinHostPort(host, strconv.Itoa(port))
		}
	}
	return value, true
}

// menuInstallReadServerName collects the Reality camouflage SNI. It defaults to
// a public TLS site so a first install never guesses a value silently.
func menuInstallReadServerName(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, breadcrumbKey string) (string, bool) {
	if breadcrumbKey == "" {
		breadcrumbKey = menuInstallReality.label
	}
	return menuReadDefaultValuePage(ctx, scanner, opts, cfg,
		"menu.install.title.proxy", i18n.T(cfg.lang, breadcrumbKey),
		"menu.install.serverNamePrompt", menuInstallDefaultCamouflage, func(value string) string {
			if value == "" || strings.ContainsAny(value, " /\\") || !strings.Contains(value, ".") {
				return i18n.T(cfg.lang, "menu.install.invalidServerName")
			}
			return ""
		})
}

// menuInstallRelay implements the first-run relay install. A relay needs no
// runtime artifact: it is a managed Nginx stream forwarder.
func menuInstallRelay(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	titleKey := "menu.install.title.relay"
	if data := readMenuDailyData(ctx, cfg.root, cfg.lang); data.Installation.State == menuDataKnown && data.Installation.Value {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.alreadyInstalled"))
		return
	}

	checks := menuInstallPreflight(cfg, 443)
	menuRenderInstallPreflight(opts, cfg, titleKey, checks, 443)
	if blocked, ok := menuInstallBlocked(checks); ok {
		fmt.Fprintln(opts.Err, fmt.Sprintf(i18n.T(cfg.lang, "menu.install.blocked"),
			i18n.T(cfg.lang, blocked.labelKey)))
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.blockedNext"))
		if blocked.labelKey == "menu.install.check.containerWrite" {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.containerWriteHint"))
		}
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return
	}

	target, ok := menuInstallReadUpstream(ctx, scanner, opts, cfg)
	if !ok {
		return
	}
	listen, ok := menuInstallReadPort(ctx, scanner, opts, cfg)
	if !ok {
		return
	}
	if !xraycfg.PortAvailable("", listen) {
		fmt.Fprintln(opts.Err, fmt.Sprintf(i18n.T(cfg.lang, "menu.install.portBusy"), listen))
		return
	}

	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	renderTerminalMenuPage(opts.Out, caps, menuPage{
		Title:      i18n.T(cfg.lang, titleKey),
		Breadcrumb: i18n.T(cfg.lang, "menu.install.preview.heading"),
		Summary: []menuRow{
			{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.relay.preview"), listen, sanitizeMenuText(target)), Card: true},
			{Text: i18n.T(cfg.lang, "menu.install.relay.impact"), Tone: menuToneWarning, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.install.preview.rollback"), Tone: menuToneMuted, Card: true, Wrap: true},
		},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	})
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuPage{
		Title:   i18n.T(cfg.lang, titleKey),
		Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.install.relay.confirm"), Tone: menuToneWarning, Card: true, Wrap: true}},
		Footer:  []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneShortcut}},
		Prompt:  i18n.T(cfg.lang, "menu.confirm.heading"),
	}) {
		menuInstallShowCancelled(ctx, scanner, opts, cfg, titleKey, menuInstallChoice{})
		return
	}
	if ctx.Err() != nil {
		return
	}

	args := []string{"--role", "relay", "--target", target, "--listen-port", strconv.Itoa(listen)}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "xray", append([]string{"install"}, args...))
	if code != 0 {
		menuInstallRenderFailure(ctx, scanner, opts, cfg, titleKey, code, errors.New(menuInstallReportError(raw, errRaw)))
		return
	}
	var report struct {
		Listen        string   `json:"listen"`
		Backend       string   `json:"backend"`
		NginxManaged  bool     `json:"nginxManaged"`
		NginxVerified bool     `json:"nginxVerified"`
		Warnings      []string `json:"warnings"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		menuInstallRenderFailure(ctx, scanner, opts, cfg, titleKey, code, errors.New(i18n.T(cfg.lang, "menu.install.result.invalidReport")))
		return
	}
	rows := []menuRow{
		{Text: "✓ " + i18n.T(cfg.lang, "menu.install.relay.result.ok"), Tone: menuToneHealthy, Card: true, Wrap: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.install.relay.result.route"), sanitizeMenuText(report.Listen), sanitizeMenuText(report.Backend)), Tone: menuToneMuted, Card: true, Wrap: true},
		{Text: fmt.Sprintf("%s %s", menuInstallMark(report.NginxVerified), fmt.Sprintf(i18n.T(cfg.lang, "menu.install.result.nginx"), menuLocalizedBool(cfg.lang, report.NginxVerified))), Tone: menuToneMuted, Card: true, Wrap: true},
		{Text: i18n.T(cfg.lang, "menu.install.relay.result.unverified"), Tone: menuToneWarning, Card: true, Wrap: true},
	}
	for _, w := range report.Warnings {
		rows = append(rows, menuInstallWarningRow(menuInstallLocalizedWarning(cfg.lang, w)))
	}
	menuInstallShowResult(ctx, scanner, opts, cfg, "menu.install.result.title.relay", code, rows)
}

const menuInstallNginxSyntaxWarning = "nginx-syntax-verified; routing verified only by the Docker e2e harness"

func menuInstallLocalizedWarning(lang, warning string) string {
	warning = strings.TrimSpace(warning)
	if warning == menuInstallNginxSyntaxWarning {
		return i18n.T(lang, "menu.install.warning.nginxSyntaxOnly")
	}
	// deploy.Install uses this exact stable sentence for an existing config.
	// Preserve its path argument and do not guess translations for arbitrary
	// diagnostics from the service or shell.
	const prefix = "existing runtime config "
	const suffix = " adopted unchanged (bash-compatible); pass --rewrite-config to replace it explicitly"
	if strings.HasPrefix(warning, prefix) && strings.HasSuffix(warning, suffix) {
		path := strings.TrimSuffix(strings.TrimPrefix(warning, prefix), suffix)
		if path != "" {
			return fmt.Sprintf(i18n.T(lang, "menu.install.warning.configAdopted"), sanitizeMenuText(path))
		}
	}
	return warning
}

func menuInstallWarningRow(w string) menuRow {
	label, tone := "! ", menuToneWarning
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(w)), "nginx version:") {
		// The installer transports the verified binary version in its warnings
		// field. Keep this informational detail neutral so it does not compete
		// with actionable warnings.
		label, tone = "i ", menuToneMuted
	}
	return menuRow{Text: label + sanitizeMenuText(w), Tone: tone, Card: true, Wrap: true}
}

// menuLocalizedBool keeps a boolean readable in the operator's language instead
// of printing a raw Go %t value.
func menuLocalizedBool(lang string, value bool) string {
	if value {
		return i18n.T(lang, "menu.certStatus.yes")
	}
	return i18n.T(lang, "menu.certStatus.no")
}

func menuInstallMark(ok bool) string {
	if ok {
		return "✓"
	}
	return "!"
}

func menuInstallReadUpstream(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (string, bool) {
	for {
		raw, ok := readDefault(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.install.relay.targetPrompt"), "")
		if !ok {
			return "", false
		}
		raw = strings.TrimSpace(raw)
		host, port, err := net.SplitHostPort(raw)
		if err != nil || strings.TrimSpace(host) == "" {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.invalidTarget"))
			continue
		}
		if n, convErr := menuAtoi(port); convErr != nil || n < 1 || n > 65535 {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.install.invalidTarget"))
			continue
		} else {
			raw = net.JoinHostPort(host, strconv.Itoa(n))
		}
		return raw, true
	}
}

// menuInstallReportError extracts the localized failure reason from a JSON
// error report, falling back to the raw stream for a plain-text failure.
func menuInstallReportError(raw, errRaw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 {
		var payload struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(trimmed, &payload); err == nil && strings.TrimSpace(payload.Error) != "" {
			return sanitizeMenuText(payload.Error)
		}
	}
	if reason := strings.TrimSpace(string(errRaw)); reason != "" {
		return sanitizeMenuText(reason)
	}
	if len(trimmed) > 0 {
		return sanitizeMenuText(string(trimmed))
	}
	return ""
}

// menuDispatchJSONErr is menuDispatchJSON plus the captured stderr, so a failure
// page can name the real reason instead of only the exit code.
func menuDispatchJSONErr(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
	var stdout, stderr bytes.Buffer
	privateOpts := opts
	privateOpts.Out, privateOpts.Err = &stdout, &stderr
	jsonCfg := cfg
	jsonCfg.json = true
	code := dispatch(ctx, privateOpts, jsonCfg, cmd, args)
	return code, stdout.Bytes(), stderr.Bytes()
}
