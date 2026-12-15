package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

var menuPortAttemptDispatch = menuDispatchJSONErr
var menuPortShareURI = menuShareURI

// menuPortResult is what one public-port attempt actually produced. It keeps
// the state, whether the core's real client probe passed, the bounded detail
// the core reported, and whether re-selecting a port is a legitimate next step.
type menuPortResult struct {
	oldPort   string
	newPort   string
	state     string
	transport string
	inbound   int
	users     []string
	// host is only ever an in-memory value typed by the operator for this
	// terminal session. A preview must render a dialable URI, and the install
	// metadata does not always carry a public address, so the links page asks
	// once instead of writing anything.
	host         string
	linksFail    bool
	probe        string
	rollback     string
	failurePoint string
	detail       []menuRow
	// parsedReport and stderrDetail retain the bounded source data needed to
	// rebuild localized detail labels after L without re-running the command.
	parsedReport *menuConfigEditReport
	stderrDetail string
	retryable    bool
	committed    bool
	clientOK     bool
	rollbackOK   bool
	reservedPort int
	busyPort     int
}

// menuPublicPortTask owns the port-change task loop so a rejected port can be
// retried, the new links can be opened, and the execution detail can be read
// without losing the result.
func menuPublicPortTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	menuPublicPortTaskLoop(ctx, scanner, opts, cfg, data, menuPublicPortAttempt)
}

// menuPublicPortTaskLoop owns the same loop for production and focused task
// tests. The attempt function only replaces input collection and dispatch;
// result rendering, doctor navigation and retry state remain the real code.
func menuPublicPortTaskLoop(
	ctx context.Context,
	scanner *bufio.Scanner,
	opts Options,
	cfg config,
	data menuDailyData,
	attempt func(context.Context, *bufio.Scanner, Options, config, menuDailyData) (menuPortResult, bool),
) {
	var result menuPortResult
	have := false
	for {
		cfg = menuSessionConfig(cfg)
		if !have {
			next, ok := attempt(ctx, scanner, opts, cfg, data)
			if !ok {
				return
			}
			result, have = next, true
		}
		action := menuShowPublicPortResult(ctx, scanner, opts, cfg, result)
		cfg = menuSessionConfig(cfg)
		switch action {
		case "retry":
			have = false
			if fresh, ok := menuRefreshPortData(ctx, cfg); ok {
				data = fresh
			}
		case "details":
			// The port flow belongs to the node page; offering "Return to Users"
			// here sent the operator to a screen they never came from.
			cfg = menuDetailPageRows(ctx, scanner, opts, cfg, "menu.result.details", "menu.result.return.nodes", func(c config) []menuRow {
				return menuPortResultDetailRows(c.lang, &result)
			})
		case "links":
			cfg = menuPublicPortLinksPage(ctx, scanner, opts, cfg, &result)
		case "doctor":
			menuDoctorTask(ctx, scanner, opts, cfg)
		default:
			return
		}
	}
}

// menuRefreshPortData re-reads the bounded snapshot so a retry after a failed
// change starts from the current public port instead of a stale one.
func menuRefreshPortData(ctx context.Context, cfg config) (menuDailyData, bool) {
	fresh := readMenuDailyData(ctx, cfg.root, cfg.lang)
	if fresh.PublicPort.State != menuDataKnown {
		return menuDailyData{}, false
	}
	return fresh, true
}

// menuPortInbound picks the inbound a public-port change actually moves and
// collects the user identities whose links will change, so a multi-user node
// names each link's owner instead of printing one anonymous URI.
func menuPortInbound(data menuDailyData) (int, []string) {
	if data.Inbounds.State != menuDataKnown {
		return 0, nil
	}
	for i, inbound := range data.Inbounds.Value {
		if inbound.Protocol != "" && !strings.EqualFold(inbound.Protocol, "vless") {
			continue
		}
		var users []string
		if inbound.Users.State == menuDataKnown {
			for _, user := range inbound.Users.Value {
				if name := strings.TrimSpace(user.DisplayName); name != "" {
					users = append(users, name)
				}
			}
		}
		return i, users
	}
	return 0, nil
}

// menuPublicPortAttempt runs one preview-then-apply attempt. It returns ok=false
// only when nothing should be shown: cancel, EOF, interrupt, or a snapshot that
// cannot support the task at all.
func menuPublicPortAttempt(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) (menuPortResult, bool) {
	if data.PublicPort.State != menuDataKnown {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return menuPortResult{}, false
	}
	inboundIndex, _ := menuPortInbound(data)
	node := ""
	if data.Inbounds.State == menuDataKnown {
		for _, inbound := range data.Inbounds.Value {
			if inbound.Index == inboundIndex {
				node = strings.TrimSpace(inbound.Security + " + " + inbound.Network)
				break
			}
		}
	}
	breadcrumbKey := "menu.action.publicPort"
	if detectMenuTerminalCaps(opts.In, opts.Out).Columns <= 60 {
		breadcrumbKey = "menu.port.breadcrumb"
	}
	portRaw, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		summary := []menuRow{
			{Text: fmt.Sprintf(i18n.T(c.lang, "menu.publicPort.current"), data.PublicPort.Value), Tone: menuToneMuted, Card: true},
		}
		if node != "" {
			summary = append(summary, menuRow{Text: fmt.Sprintf(i18n.T(c.lang, "menu.publicPort.node"), node), Tone: menuToneMuted, Card: true})
		}
		return menuInputPage{
			Title:            i18n.T(c.lang, "menu.category.1"),
			Breadcrumb:       i18n.T(c.lang, breadcrumbKey),
			Summary:          summary,
			Prompt:           i18n.T(c.lang, "menu.publicPort.prompt"),
			CancelReturnKey:  "menu.result.return.nodes",
			InlineValidation: true,
			Numeric:          true,
			Help:             []menuRow{menuHelpNote(c.lang, "menu.publicPort.precheck")},
			Validate: func(value string) string {
				port, err := menuAtoi(strings.TrimSpace(value))
				if err != nil || port < 1 || port > 65535 {
					return fmt.Sprintf(i18n.T(c.lang, "cli.xray.edit.portRange"), "--port")
				}
				return ""
			},
		}
	})
	if !ok {
		return menuPortResult{}, false
	}
	port, _ := menuAtoi(portRaw)
	if strconv.Itoa(port) == data.PublicPort.Value {
		return menuPortResult{oldPort: data.PublicPort.Value, newPort: data.PublicPort.Value, state: "NO_CHANGE"}, true
	}
	direct, topologyKnown := menuPublicPortDirectTopology(data.NginxService.State)
	if !topologyKnown {
		return menuPortResult{
			oldPort: data.PublicPort.Value,
			newPort: strconv.Itoa(port),
			state:   "TOPOLOGY_UNKNOWN",
		}, true
	}
	// A direct topology has no Nginx front: the client-facing port is the Xray
	// listener itself, so a public-port-only edit is a metadata no-op and would
	// leave clients pointing at a dead port. In that topology move the inbound
	// port together with the public port; keep them separate behind Nginx.
	args := menuEditPortArgs(port, direct, "--dry-run", "--json")
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	editCfg := cfg
	var reserved *xraycfg.RealityReservedPortError
	var editFailure error
	editCfg.onConfigEditFailure = func(err error) {
		editFailure = err
		errors.As(err, &reserved)
	}
	code, raw, errRaw := menuPortAttemptDispatch(ctx, opts, editCfg, "xray", args)
	if code != 0 {
		// A rejected preview is still a result: keep the old port, name the
		// failing validation point when the core reported one, and leave the
		// user on a result page instead of a bare exit-code line.
		state := menuFailureStateWithStderr(raw, errRaw)
		if reserved != nil {
			state = menuFailureState(raw)
		}
		result := menuNewPortResult(cfg, data.PublicPort.Value, strconv.Itoa(port), state, raw, errRaw)
		if reserved != nil {
			result.reservedPort = reserved.Port
		}
		menuMarkPortBusy(&result, editFailure, port)
		return result, true
	}
	var preview menuConfigEditReport
	if json.Unmarshal(raw, &preview) != nil || !preview.DryRun || (!preview.NoChanges && len(preview.Changed) == 0) {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return menuPortResult{}, false
	}
	// config edit reports noChanges for public-port-only metadata commits even
	// when the public entry point changed. The changed fields are authoritative.
	if len(preview.Changed) == 0 {
		return menuPortResult{oldPort: data.PublicPort.Value, newPort: data.PublicPort.Value, state: "NO_CHANGE"}, true
	}
	transport := menuPortTransportLabel(cfg, data, preview.Transport)
	inboundIndex, users := menuPortInbound(data)
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	page := menuPublicPortPreviewPageWidth(cfg, data.PublicPort.Value, strconv.Itoa(port), transport, direct, caps.Columns)
	if !menuPublicPortConfirm(ctx, scanner, opts, cfg, page, menuPortResult{
		oldPort:   data.PublicPort.Value,
		newPort:   strconv.Itoa(port),
		transport: transport,
		inbound:   inboundIndex,
		users:     users,
	}, func(c config) menuPage {
		localizedTransport := menuPortTransportLabel(c, data, preview.Transport)
		return menuPublicPortPreviewPageWidth(c, data.PublicPort.Value, strconv.Itoa(port), localizedTransport, direct, caps.Columns)
	}) {
		menuRenderTaskCancelled(ctx, scanner, opts, cfg, func(c config) menuPage {
			localizedTransport := menuPortTransportLabel(c, data, preview.Transport)
			return menuPublicPortPreviewPageWidth(c, data.PublicPort.Value, strconv.Itoa(port), localizedTransport, direct, caps.Columns)
		}, "menu.result.return.nodes")
		return menuPortResult{}, false
	}
	if ctx.Err() != nil {
		fmt.Fprintln(opts.Out)
		return menuPortResult{}, false
	}
	applyArgs := menuEditPortArgs(port, direct, "--yes", "--json")
	if cfg.root != "/" || host.InContainer() {
		applyArgs = append(applyArgs, "--container")
	}
	code, raw, errRaw = menuDispatchJSONErr(ctx, opts, editCfg, "xray", applyArgs)
	state := menuPortTransactionOutcome(code, raw, editFailure)
	if reserved != nil {
		attempted, _ := deploy.EditRollbackStatus(editFailure)
		if code != 0 && !attempted {
			// A rejected reserved port never entered rollback. Do not let the
			// generic nil/unknown apply outcome imply recovery is pending; a
			// real rollback/recovery state above must always be preserved.
			state = menuFailureState(raw)
		}
	}
	result := menuNewPortResult(cfg, data.PublicPort.Value, strconv.Itoa(port), state, raw, errRaw)
	if reserved != nil {
		result.reservedPort = reserved.Port
	}
	menuMarkPortBusy(&result, editFailure, port)
	result.transport, result.inbound, result.users = transport, inboundIndex, users
	return result, true
}

func menuMarkPortBusy(result *menuPortResult, err error, port int) {
	if err == nil {
		return
	}
	needle := fmt.Sprintf("port %d is already in use", port)
	if strings.Contains(strings.ToLower(err.Error()), needle) {
		result.busyPort = port
	}
}

func menuPortTransactionOutcome(code int, raw []byte, failure error) string {
	if code == 0 {
		return menuPublicPortApplyState(raw)
	}
	if _, restored := deploy.EditRollbackStatus(failure); restored {
		return "ROLLED_BACK"
	}
	return "RECOVERY_REQUIRED"
}

// menuPublicPortDirectTopology distinguishes a verified direct listener from a
// known Nginx front. Missing, unreadable, failed-to-inspect or ambiguous state
// is not evidence that no Nginx front exists; callers must refuse the change.
func menuPublicPortDirectTopology(state menuDataState) (direct, known bool) {
	switch state {
	case menuDataKnown:
		return false, true
	case menuDataNotApplicable:
		return true, true
	default:
		return false, false
	}
}

// menuPublicPortPreviewPage is the change preview: the node, the port in effect,
// the requested port, what it does to clients, and the actions. Credential links
// stay behind an explicit key so a screenshot or a scrollback never leaks them.
func menuPortTransportLabel(cfg config, data menuDailyData, transport string) string {
	transport = strings.TrimSpace(transport)
	if transport == "" {
		transport = i18n.T(cfg.lang, "menu.unknown")
	}
	security := ""
	if data.TLS.State == menuDataKnown {
		candidate := strings.TrimSpace(data.TLS.Value)
		if !strings.EqualFold(candidate, "none") && !strings.EqualFold(candidate, "unknown") {
			security = candidate
		}
	}
	if security == "" || strings.Contains(strings.ToLower(transport), strings.ToLower(security)) {
		return transport
	}
	return security + " + " + transport
}

func menuPublicPortPreviewPage(cfg config, oldPort, newPort, transport string, direct bool) menuPage {
	return menuPublicPortPreviewPageWidth(cfg, oldPort, newPort, transport, direct, 80)
}

func menuPublicPortPreviewPageWidth(cfg config, oldPort, newPort, transport string, direct bool, columns int) menuPage {
	noteKey := "menu.publicPort.note"
	if direct {
		noteKey = "menu.publicPort.note.direct"
	}
	clientKey, precheckKey, transactionKey, linksKey := "menu.publicPort.clientWarn", "menu.publicPort.precheck", "menu.publicPort.transactionNote", "menu.publicPort.linksHint"
	breadcrumbKey := "menu.action.publicPort"
	showLinksKey := "menu.publicPort.showLinks"
	compact := columns > 0 && columns <= 60
	if compact {
		breadcrumbKey = "menu.port.breadcrumb"
		clientKey = "menu.publicPort.compact.clientWarn"
		if direct {
			noteKey = "menu.publicPort.compact.direct"
		} else {
			noteKey = "menu.publicPort.compact.nginx"
		}
		precheckKey = "menu.publicPort.compact.precheck"
		transactionKey = ""
		linksKey = ""
		showLinksKey = "menu.publicPort.compact.showLinks"
	}
	transportLabel := stripTerminalControls(transport)
	summary := []menuRow{
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.publicPort.transport"), transportLabel), Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.publicPort.current"), oldPort), Tone: menuToneMuted, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.publicPort.new"), newPort), Tone: menuToneAction, Card: true},
		{Text: i18n.T(cfg.lang, clientKey), Tone: menuToneWarning, Card: true, Wrap: true},
		{Text: i18n.T(cfg.lang, noteKey), Tone: menuToneMuted, Card: true, Wrap: true},
		{Text: i18n.T(cfg.lang, precheckKey), Tone: menuToneMuted, Card: true, Wrap: true},
	}
	if transactionKey != "" {
		summary = append(summary, menuRow{Text: i18n.T(cfg.lang, transactionKey), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if linksKey != "" {
		summary = append(summary, menuRow{Text: i18n.T(cfg.lang, linksKey), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	return menuPage{
		Title:          i18n.T(cfg.lang, "menu.category.1"),
		Breadcrumb:     i18n.T(cfg.lang, breadcrumbKey),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		Summary:        summary,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "S  " + i18n.T(cfg.lang, showLinksKey), Tone: menuToneAction},
			{Text: "1  " + i18n.T(cfg.lang, "menu.publicPort.confirmAction"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel.default"), Tone: menuToneShortcut},
		}}},
	}
}

// menuPublicPortConfirm reads the preview actions. S shows the credential links
// and returns to the same page; 1 applies; 0/EOF cancels without writing.
func menuPublicPortConfirm(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, page menuPage, result menuPortResult, rebuild ...func(config) menuPage) bool {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		if len(rebuild) > 0 && rebuild[0] != nil {
			page = rebuild[0](cfg)
		}
		renderTerminalMenuPage(opts.Out, caps, page)
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.publicPort.confirmPrompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return false
		}
		switch strings.ToLower(menuASCIIDecimalDigits(strings.TrimSpace(line))) {
		case "1":
			return true
		case "0", "":
			return false
		case "s":
			cfg = menuPublicPortLinksPage(ctx, scanner, opts, cfg, &result)
		default:
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
	return false
}

// menuPublicPortLinksPage renders the old and new connection links for every
// user on the node. It is the only place the menu prints a credential URI, and
// it is reached only by an explicit key press inside the user's own terminal.
func menuPublicPortLinksPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, result *menuPortResult) config {
	rows, failedLinks := menuPublicPortLinksRows(ctx, opts, cfg, *result)
	if failedLinks && result.host == "" {
		// The install has no public address recorded, so a dialable URI needs one
		// from the operator. It is used for this render only and never persisted.
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		writeWrapped(opts.Out, i18n.T(cfg.lang, "menu.publicPort.linksHostHint"), terminalColumns(opts))
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.publicPort.linksHostPrompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if ok {
			if host := stripTerminalControls(strings.TrimSpace(line)); host != "" && host != "0" {
				result.host = host
				rows, _ = menuPublicPortLinksRows(ctx, opts, cfg, *result)
			}
		}
	}
	// Both preview and result links stay on their own page until the operator
	// explicitly returns. Printing them below the confirmation page and
	// immediately repainting the preview made long URIs impossible to read or
	// copy. The preview loop owns the next confirmation after this returns.
	renderedLang := cfg.lang
	return menuDetailPageRows(ctx, scanner, opts, cfg, "menu.publicPort.linksHeading", "menu.result.return.nodes", func(c config) []menuRow {
		if c.lang != renderedLang {
			translated, _ := menuPublicPortLinksRows(ctx, opts, c, *result)
			renderedLang = c.lang
			rows = translated
		}
		return rows
	})
}

// menuPublicPortLinksRows asks the core to render the share link for each user
// twice: once with the port in effect and once with the requested port.
func menuPublicPortLinksRows(ctx context.Context, opts Options, cfg config, result menuPortResult) ([]menuRow, bool) {
	failed := false
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.publicPort.linksHeading"), Tone: menuToneWarning, Card: true},
		{Text: i18n.T(cfg.lang, "menu.publicPort.linksVisibleWarning"), Tone: menuToneWarning, Card: true, Wrap: true},
	}
	users := result.users
	if len(users) == 0 {
		users = []string{""}
	}
	for _, user := range users {
		if user != "" {
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.publicPort.linkOwner"), stripTerminalControls(user)), Tone: menuToneMuted, Card: true})
		}
		for _, pair := range []struct {
			key  string
			port string
		}{
			{"menu.publicPort.linkOld", result.oldPort},
			{"menu.publicPort.linkNew", result.newPort},
		} {
			uri, err := menuPortShareURI(ctx, opts, cfg, result.inbound, pair.port, user, result.host)
			if err != nil {
				failed = true
				rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.publicPort.linksFailed"), sanitizeMenuText(err.Error())), Tone: menuToneWarning, Card: true, Wrap: true})
				continue
			}
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, pair.key), stripTerminalControls(uri)), Tone: menuToneNormal, Card: true, Wrap: true})
		}
	}
	return rows, failed
}

// menuShareURI renders one user's share link for a specific public port without
// touching the config, so a preview never depends on applying the change.
func menuShareURI(ctx context.Context, opts Options, cfg config, inbound int, port, user, publicHost string) (string, error) {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		return "", err
	}
	path, err := store.ResolveRuntimePath(paths, "")
	if err != nil {
		return "", err
	}
	args := []string{"share", "--json", "--path", path, "--inbound", strconv.Itoa(inbound), "--public-port", port}
	if user != "" {
		args = append(args, "--user", user)
	}
	if publicHost != "" {
		args = append(args, "--host", publicHost)
	}
	var raw strings.Builder
	readOpts := opts
	readOpts.Out, readOpts.Err = &raw, &raw
	readCfg := cfg
	readCfg.json = true
	if code := dispatch(ctx, readOpts, readCfg, "xray", args); code != 0 {
		return "", fmt.Errorf("%s", strings.TrimSpace(menuFirstLine(raw.String())))
	}
	var info struct {
		ShareURI string `json:"shareUri"`
	}
	if err := json.Unmarshal([]byte(raw.String()), &info); err != nil || strings.TrimSpace(info.ShareURI) == "" {
		return "", fmt.Errorf("%s", i18n.T(cfg.lang, "menu.unavailable"))
	}
	return strings.TrimSpace(info.ShareURI), nil
}

// menuNewPortResult assembles the state plus the bounded detail rows a result
// page can open on demand. The core reports its own real client probe, so the
// result page never has to guess whether the business path works.
func menuNewPortResult(cfg config, oldPort, newPort, state string, raw, errRaw []byte) menuPortResult {
	result := menuPortResult{oldPort: oldPort, newPort: newPort, state: state}
	upper := strings.ToUpper(state)
	result.retryable = strings.Contains(upper, "FAILED") || strings.Contains(upper, "ROLLED_BACK") || strings.Contains(upper, "RECOVERY")
	result.committed = upper == "COMMITTED"
	var report menuConfigEditReport
	if json.Unmarshal(raw, &report) == nil {
		result.parsedReport = &report
		result.probe = strings.TrimSpace(report.RealityProbe)
		result.rollback = strings.TrimSpace(report.RealityRollbackProbe)
		result.failurePoint = strings.TrimSpace(report.FailurePoint)
		if report.Transport != "" {
			result.transport = report.Transport
		}
	}
	result.stderrDetail = menuFirstLine(string(errRaw))
	// Detail rows are rebuilt with the current language when 2 is pressed;
	// caching them here would retain the old language after an L switch.
	result.clientOK = probePassed(result.probe)
	result.rollbackOK = probePassed(result.rollback)
	return result
}

func menuPortResultDetailRows(lang string, result *menuPortResult) []menuRow {
	rows := []menuRow{
		{Text: fmt.Sprintf(i18n.T(lang, "menu.port.result.arrow"), result.oldPort, result.newPort), Tone: menuToneMuted, Card: true},
	}
	if state := menuFirstLine(result.state); state != "" {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.userChange.transaction", sanitizeMenuText(state)), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if strings.Contains(strings.ToUpper(result.state), "NO_CHANGE") {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.result.noChange"), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if result.parsedReport == nil {
		// A preview/exec failure can be plain stderr with no JSON report. Keep
		// that detail available instead of filtering the "2" action away.
		if result.stderrDetail != "" {
			rows = append(rows, menuRow{Text: "stderr: " + result.stderrDetail, Tone: menuToneMuted, Card: true, Wrap: true})
		} else {
			// Compatibility for callers/tests that construct detail rows
			// directly; the production parser retains stderrDetail instead.
			rows = append(rows, result.detail...)
		}
		return rows
	}
	report := result.parsedReport
	if len(report.Changed) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.edit.changed", strings.Join(menuSanitizeList(report.Changed), ", ")), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if report.NewSHA256 != "" {
		rows = append(rows, menuRow{Text: "sha256: " + report.NewSHA256, Tone: menuToneMuted, Card: true})
	}
	if report.BackupDir != "" {
		rows = append(rows, menuRow{Text: "backup: " + sanitizeMenuText(report.BackupDir), Tone: menuToneMuted, Card: true})
	}
	if report.FailurePoint != "" {
		rows = append(rows, menuRow{Text: "failurePoint: " + sanitizeMenuText(report.FailurePoint), Tone: menuToneMuted, Card: true, Wrap: true})
		if stageKey := menuPublicPortFailureStageKey(report.FailurePoint); stageKey != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, stageKey), Tone: menuToneMuted, Card: true, Wrap: true})
		}
	}
	if report.RealityProbe != "" {
		rows = append(rows, menuRow{Text: "realityProbe: " + sanitizeMenuText(report.RealityProbe), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if report.RealityRollbackProbe != "" {
		rows = append(rows, menuRow{Text: "realityRollbackProbe: " + sanitizeMenuText(report.RealityRollbackProbe), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	if len(report.Warnings) > 0 {
		rows = append(rows, menuRow{Text: "warning: " + menuSanitizeJoined(report.Warnings), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	if result.stderrDetail != "" {
		rows = append(rows, menuRow{Text: "stderr: " + result.stderrDetail, Tone: menuToneMuted, Card: true, Wrap: true})
	}
	return rows
}

// probePassed reads the core's probe verdict. Only an explicit "ok:" counts:
// skipped, failed and missing verdicts are all "not verified".
func probePassed(verdict string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(verdict)), "ok:")
}

// probeReason turns the core verdict into something a person can act on without
// leaking the probe's internal endpoint or error text verbatim.
func probeReason(cfg config, verdict string) string {
	lower := strings.ToLower(strings.TrimSpace(verdict))
	switch {
	case lower == "":
		return i18n.T(cfg.lang, "menu.port.result.probeMissing")
	case strings.HasPrefix(lower, "skipped"):
		return i18n.T(cfg.lang, "menu.port.result.probeSkipped")
	case strings.HasPrefix(lower, "failed"):
		return i18n.T(cfg.lang, "menu.port.result.probeFailed")
	default:
		return sanitizeMenuText(verdict)
	}
}

// menuShowPublicPortResult keeps the completed transaction on screen while
// help or language selection runs, and repaints it in the session language.
func menuShowPublicPortResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, result menuPortResult) string {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	cfg = menuSessionConfig(cfg)
	var options []menuResultOption
	var primary string
	rendered := false
	pageIndex := 0
	pageCount := 1
	for ctx.Err() == nil {
		framePainted := false
		if !rendered {
			var page menuPage
			page, options, primary = menuPublicPortResultPageWidth(ctx, cfg, result, caps.Columns)
			page = menuResultPage(cfg, page, options)
			base := page
			build := func(summary []menuRow, index, count int) menuPage {
				p := base
				p.Summary = menuResultWithPageStatus(cfg.lang, summary, index, count)
				p.Footer = menuResultPagerNavFooter(cfg.lang, "menu.port.result.return", index, count, caps)
				p.Prompt = i18n.T(cfg.lang, "menu.prompt")
				if count > 1 {
					p.OverflowNotice = ""
				}
				return p
			}
			pages := menuPaginateResultRowsWithOptions(base.Summary, caps, build, true)
			pageCount = len(pages)
			pageIndex = min(pageIndex, pageCount-1)
			renderTerminalMenuPage(opts.Out, caps, build(pages[pageIndex], pageIndex, pageCount))
			rendered = true
			framePainted = true
		}
		if !framePainted {
			writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		}
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return "done"
		}
		choice := menuASCIIDecimalDigits(strings.TrimSpace(line))
		if choice == "0" {
			return "done"
		}
		if nextPage, handled := menuResultPageIndex(choice, pageIndex, pageCount); handled {
			pageIndex = nextPage
			rendered = false
			continue
		}
		if choice == "?" {
			menuPublicPortResultHelp(ctx, scanner, opts, cfg, caps, result, options, primary)
			rendered = false
			continue
		}
		if next, handled := menuNavKeys(ctx, scanner, opts, cfg, choice); handled {
			cfg = next
			rendered = false
			continue
		}
		for _, option := range options {
			if !strings.EqualFold(choice, option.Key) {
				continue
			}
			if option.Action != "" {
				return option.Action
			}
			switch option.Key {
			case "1":
				return primary
			case "D":
				return "doctor"
			case "2":
				return "details"
			}
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
	}
	return "done"
}

// menuPublicPortResultHelp guides the operator based on the verdict and
// lists only follow-up actions available on this result.
func menuPublicPortResultHelp(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, caps menuTerminalCaps, result menuPortResult, options []menuResultOption, primary string) {
	guidance := "menu.port.result.uncommitted"
	switch primary {
	case "links":
		guidance = "menu.port.result.next"
	case "doctor":
		guidance = "menu.port.result.partialNext"
		if menuPublicPortOutcomeUnknown(result) {
			guidance = "menu.port.result.unknownBody"
		}
	case "retry":
		guidance = menuPublicPortFailureGuidance(result)
	default:
		if strings.Contains(strings.ToUpper(result.state), "NO_CHANGE") {
			guidance = "menu.result.noChange"
		}
	}
	page := menuPage{
		Title:      i18n.T(cfg.lang, "menu.help"),
		Breadcrumb: i18n.T(cfg.lang, "menu.action.publicPort"),
		Summary:    []menuRow{{Text: i18n.T(cfg.lang, guidance), Tone: menuToneMuted, Card: true, Wrap: true}},
		Footer:     []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.back"), Tone: menuToneShortcut}},
	}
	page = menuResultPage(cfg, page, options)
	// These rows explain shortcuts on the result; only Back acts here.
	for i := range page.Sections {
		for j := range page.Sections[i].Rows {
			page.Sections[i].Rows[j].Tone = menuToneMuted
		}
	}
	renderTerminalMenuPage(opts.Out, caps, page)
	writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

func menuPublicPortFailureStageKey(point string) string {
	switch point {
	case "reality-handshake":
		return "menu.port.result.stage.realityHandshake"
	case "nginx-test", "nginx-reload":
		return "menu.port.result.stage.nginx"
	case "xray-test", "xray-restart":
		return "menu.port.result.stage.xray"
	case "preflight", "config-write", "nginx-write", "backup":
		return "menu.port.result.stage.transaction"
	default:
		return ""
	}
}

func menuPublicPortFailureGuidance(result menuPortResult) string {
	if menuPortOwnershipHandoffRequired(result) {
		return "menu.port.result.ownershipNext"
	}
	if result.reservedPort != 0 {
		return "menu.port.result.failedNext"
	}
	if result.busyPort != 0 {
		return "menu.port.result.next.busyPort"
	}
	if menuPublicPortRecoveryUnverified(result) {
		return "menu.port.result.partialNext"
	}
	switch result.failurePoint {
	case "reality-handshake":
		if strings.Contains(strings.ToUpper(result.state), "ROLLED_BACK") && result.rollbackOK {
			return "menu.port.result.next.realityHandshake"
		}
		return "menu.port.result.partialNext"
	case "nginx-test", "nginx-reload", "xray-test", "xray-restart":
		return "menu.port.result.next.serviceValidation"
	case "preflight", "config-write", "nginx-write", "backup":
		if strings.Contains(strings.ToUpper(result.state), "ROLLED_BACK") && result.rollbackOK {
			return "menu.port.result.partialNext"
		}
		return "menu.port.result.next.transactionFailure"
	}
	if strings.Contains(strings.ToUpper(result.state), "ROLLED_BACK") {
		return "menu.port.result.partialNext"
	}
	return "menu.port.result.failedNext"
}

// A legacy ownership guard cannot be cleared by choosing another port. Keep
// the result page actionable without offering a retry that is certain to fail.
func menuPortOwnershipHandoffRequired(result menuPortResult) bool {
	return strings.Contains(strings.ToLower(result.state), "managed by the bash installer")
}

// menuPortFailureReason translates only the stable ownership refusal. The
// legacy config filename is not useful to the operator on the main result and
// is intentionally omitted; unknown compound diagnostics remain visible.
func menuPortFailureReason(lang, detail string) string {
	clean := strings.TrimSpace(detail)
	for _, prefixLang := range []string{lang, "en"} {
		prefix := strings.TrimSpace(i18n.T(prefixLang, "operation_failed", ""))
		if prefix != "" && strings.HasPrefix(clean, prefix) {
			clean = strings.TrimSpace(strings.TrimPrefix(clean, prefix))
			break
		}
	}
	const prefix = "this root is managed by the Bash installer ("
	const suffix = "); refusing to edit only the Go copy"
	if strings.HasPrefix(clean, prefix) && strings.HasSuffix(clean, suffix) {
		return i18n.T(lang, "menu.port.result.legacyOwnership")
	}
	return sanitizeMenuText(detail)
}

func menuPublicPortRecoveryUnverified(result menuPortResult) bool {
	state := strings.ToUpper(result.state)
	return strings.Contains(state, "RECOVERY") || (!result.rollbackOK && strings.Contains(state, "ROLLED_BACK"))
}

// menuPublicPortOutcomeUnknown covers a zero exit whose JSON cannot prove a
// commit/no-op, plus an empty synthetic state. Neither proves the old port is
// still active, so the page must not claim "nothing was committed".
func menuPublicPortOutcomeUnknown(result menuPortResult) bool {
	state := strings.ToUpper(strings.TrimSpace(result.state))
	return state == "" || state == "UNKNOWN"
}

// menuPublicPortResultPage keeps configuration commit and client verification
// distinct, and formats both from the actual transaction report.
func menuPublicPortResultPage(ctx context.Context, cfg config, result menuPortResult) (menuPage, []menuResultOption, string) {
	return menuPublicPortResultPageWidth(ctx, cfg, result, 80)
}

func menuPublicPortResultPageWidth(ctx context.Context, cfg config, result menuPortResult, columns int) (menuPage, []menuResultOption, string) {
	upper := strings.ToUpper(result.state)
	compact := columns > 0 && columns <= 60
	if !result.committed && upper == "COMMITTED" {
		result.committed = true
	}
	rows := make([]menuRow, 0, 6)
	options := make([]menuResultOption, 0, 3)
	action := "done"
	switch {
	case strings.Contains(upper, "TOPOLOGY_UNKNOWN"):
		rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.port.result.topologyUnknown"), Tone: menuToneWarning, Wrap: true, Card: true})
		options = append(options, menuResultOption{Key: "D", LabelKey: "menu.port.result.runDiagnostics", Action: "doctor"})
		action = "doctor"
	case result.committed:
		titleKey := "menu.port.result.partialTitle"
		titleTone := menuToneWarning
		_, serviceRow, serviceKnown := menuServiceReadiness(ctx, cfg)
		if result.clientOK {
			titleKey, titleTone = "menu.port.result.okClientTitle", menuToneSuccess
			if serviceKnown {
				// "All checks passed" requires independent service evidence too.
				// A client probe alone proves the data path, not this service card.
				titleKey = "menu.port.result.okTitle"
			}
		}
		if compact && titleKey == "menu.port.result.partialTitle" {
			titleKey = "menu.port.result.partialTitle.compact"
		}
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, titleKey), Tone: titleTone, Card: true, Wrap: true},
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.arrow"), result.oldPort, result.newPort), Card: true},
		)
		// The title states the commit/business outcome once. The body carries
		// validation, readiness and the independent client probe; full commit
		// and probe evidence remains available under Details.
		rows = append(rows,
			menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.port.result.validated"), Tone: menuToneSuccess, Card: true},
			serviceRow,
		)
		if result.clientOK {
			rows = append(rows,
				menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.port.result.clientOK"), Tone: menuToneSuccess, Card: true, Wrap: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.next"), Tone: menuToneWarning, Card: true, Wrap: true},
			)
			if !serviceKnown {
				options = append(options, menuResultOption{Key: "D", LabelKey: "menu.port.result.runDiagnostics", Action: "doctor"})
			}
			options = append(options,
				menuResultOption{Key: "1", LabelKey: "menu.port.result.showLinks", Action: "links"},
				menuResultOption{Key: "2", LabelKey: "menu.result.details", Action: "details"})
			action = "links"
		} else {
			rows = append(rows,
				menuRow{Text: "! " + i18n.T(cfg.lang, "menu.result.verify.client"), Tone: menuToneWarning, Card: true, Wrap: true},
				menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.reason"), probeReason(cfg, result.probe)), Tone: menuToneMuted, Card: true, Wrap: true},
				menuRow{Text: i18n.T(cfg.lang, map[bool]string{false: "menu.port.result.partialNext", true: "menu.port.result.partialNext.compact"}[compact]), Tone: menuToneMuted, Card: true, Wrap: true},
			)
			options = append(options,
				menuResultOption{Key: "D", LabelKey: "menu.port.result.runDiagnostics", Action: "doctor"},
				menuResultOption{Key: "2", LabelKey: "menu.result.details", Action: "details"})
			action = "doctor"
		}
	case strings.Contains(upper, "ROLLED_BACK"), strings.Contains(upper, "RECOVERY"), strings.Contains(upper, "FAILED"):
		detail := strings.TrimSpace(strings.TrimPrefix(result.state, "FAILED · "))
		if result.reservedPort != 0 {
			detail = i18n.T(cfg.lang, "menu.port.result.reservedPort", result.reservedPort)
		}
		if result.busyPort != 0 {
			detail = i18n.T(cfg.lang, "menu.install.portBusy", result.busyPort)
		}
		rows = append(rows, menuRow{Text: "× " + i18n.T(cfg.lang, "menu.port.result.errorTitle"), Tone: menuToneError, Card: true})
		stageKey := menuPublicPortFailureStageKey(result.failurePoint)
		// The localized stage explanation is added to result.detail when the
		// typed report is parsed. It stays out of the primary result so recovery
		// and the next action remain visible; unknown stages keep their bounded
		// generic reason below.
		if detail != "" && !(stageKey != "" && detail == result.failurePoint) && !strings.EqualFold(detail, "FAILED") && detail != "RECOVERY_REQUIRED" && detail != "ROLLED_BACK" {
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.reason"), menuPortFailureReason(cfg.lang, detail)), Tone: menuToneError, Card: true, Wrap: true})
		} else if strings.Contains(upper, "ROLLED_BACK") && result.probe != "" {
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.reason"), probeReason(cfg, result.probe)), Tone: menuToneError, Card: true, Wrap: true})
		}
		if result.rollbackOK && strings.Contains(upper, "ROLLED_BACK") {
			rows = append(rows, menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.port.result.rollbackVerified"), Tone: menuToneSuccess, Card: true, Wrap: true})
		} else if strings.Contains(upper, "ROLLED_BACK") {
			rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.port.result.rollbackUnknown"), Tone: menuToneWarning, Card: true, Wrap: true})
		}
		if menuPublicPortRecoveryUnverified(result) {
			rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.port.result.recoveryPending"), Tone: menuToneError, Card: true, Wrap: true})
		}
		if result.oldPort != "" && !strings.Contains(upper, "RECOVERY") {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.summary.publicPort", result.oldPort), Tone: menuToneMuted, Card: true})
		}
		if !menuPublicPortRecoveryUnverified(result) && !strings.Contains(upper, "ROLLED_BACK") {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneMuted, Card: true, Wrap: true})
		}
		guidanceKey := menuPublicPortFailureGuidance(result)
		if compact && guidanceKey == "menu.port.result.next.realityHandshake" {
			guidanceKey += ".compact"
		}
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, guidanceKey), Tone: menuToneMuted, Card: true, Wrap: true},
		)
		if menuPublicPortRecoveryUnverified(result) {
			options = append(options, menuResultOption{Key: "D", LabelKey: "menu.port.result.runDiagnostics", Action: "doctor"})
			action = "doctor"
		} else if menuPortOwnershipHandoffRequired(result) {
			options = append(options, menuResultOption{Key: "D", LabelKey: "menu.port.result.runDiagnostics", Action: "doctor"})
			action = "doctor"
		} else if result.failurePoint == "reality-handshake" && result.rollbackOK && strings.Contains(upper, "ROLLED_BACK") {
			// An unreachable requested port is not evidence that another port
			// will work. Lead with diagnostics, but retain port retry as a
			// secondary action after the operator has checked the path.
			options = append(options,
				menuResultOption{Key: "D", LabelKey: "menu.port.result.runDiagnostics", Action: "doctor"},
				menuResultOption{Key: "1", LabelKey: "menu.port.result.retry", Action: "retry"},
			)
			action = "doctor"
		} else {
			options = append(options, menuResultOption{Key: "1", LabelKey: "menu.port.result.retry", Action: "retry"})
			action = "retry"
		}
		options = append(options, menuResultOption{Key: "2", LabelKey: "menu.port.result.diagnostics", Action: "details"})
	case strings.Contains(upper, "NO_CHANGE"):
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.result.noChange"), Tone: menuToneMuted, Card: true, Wrap: true})
		options = append(options, menuResultOption{Key: "2", LabelKey: "menu.result.details", Action: "details"})
		action = "done"
	case menuPublicPortOutcomeUnknown(result):
		rows = append(rows,
			menuRow{Text: "! " + i18n.T(cfg.lang, "menu.port.result.unknownTitle"), Tone: menuToneWarning, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.unknownBody"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
		options = append(options, menuResultOption{Key: "D", LabelKey: "menu.port.result.runDiagnostics", Action: "doctor"})
		action = "doctor"
	default:
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneWarning, Card: true, Wrap: true})
		action = "done"
	}
	// "2" always opens the bounded execution summary, including the old/new
	// ports and transaction state, even when the core returned no stderr or
	// JSON detail. Never offer an empty Details page.
	breadcrumbKey := "menu.action.publicPort"
	if columns > 0 && columns <= 60 {
		breadcrumbKey = "menu.port.breadcrumb"
	}
	return menuPage{
		Title:      i18n.T(cfg.lang, "menu.category.1"),
		Breadcrumb: i18n.T(cfg.lang, breadcrumbKey),
		Summary:    rows,
	}, options, action
}

// menuRenderPublicPortResult renders one port result page without a task loop.
// It is the page-level entry point the unit tests exercise; the interactive
// flow is menuShowPublicPortResult, which also owns the follow-up actions.
func menuRenderPublicPortResult(opts Options, cfg config, oldPort, newPort, state string) {
	menuShowPublicPortResult(context.Background(), bufio.NewScanner(opts.In), opts, cfg, menuPortResult{
		oldPort: oldPort, newPort: newPort, state: state,
	})
}
