// Package cli implements the idleleo command surface.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/buildinfo"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

// Version is injected by release builds with -ldflags -X. Empty means the
// binary version is resolved from module build info, then "dev".
var Version = ""

func init() {
	if Version != "" {
		buildinfo.Version = Version
	}
}

// CurrentVersion is the single version string shown to operators and recorded
// in install metadata.
func CurrentVersion() string {
	if Version != "" {
		return Version
	}
	return buildinfo.Current()
}

// Options injects streams and TTY detection for tests.
type Options struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
	TTY bool
}

type config struct {
	root         string
	lang         string
	json         bool
	langExplicit bool
	// Capture typed config-edit errors for the menu before CLI formatting.
	onConfigEditFailure func(error)
	logState            *operationLogState
}

// operationLogState lets a command that refused before making any change
// suppress the append-only operation log, keeping refused calls byte-free.
type operationLogState struct {
	suppressed bool
}

// Run returns a stable Phase 01 exit code.
func Run(ctx context.Context, args []string, opts Options) int {
	args = translateLegacyArgs(args)
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Err == nil {
		opts.Err = os.Stderr
	}
	cfg := config{root: "/", lang: "zh", logState: &operationLogState{}}
	langExplicit := false
	var cmd string
	var rest []string
	helpRequested, versionRequested := false, false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--root":
			if i+1 >= len(args) {
				return usage(opts, cfg.lang, "help")
			}
			i++
			cfg.root = args[i]
		case "--lang":
			if i+1 >= len(args) {
				return usage(opts, cfg.lang, "help")
			}
			i++
			cfg.lang = args[i]
			langExplicit = true
		case "--json":
			cfg.json = true
		case "--help", "-h":
			helpRequested = true
		case "--version":
			versionRequested = true
		default:
			cmd, rest = args[i], args[i+1:]
			i = len(args)
		}
	}
	cfg.langExplicit = langExplicit
	if !langExplicit {
		if paths, err := host.NewPaths(cfg.root); err == nil {
			cfg.lang = readLanguagePreference(paths)
		}
	}
	if helpRequested {
		lang := cfg.lang
		if !i18n.Supported(lang) {
			lang = "en"
		}
		announceFallback(opts, lang)
		printHelp(opts, lang)
		return 0
	}
	if versionRequested {
		lang := cfg.lang
		if !i18n.Supported(lang) {
			lang = "en"
		}
		announceFallback(opts, lang)
		fmt.Fprintf(opts.Out, i18n.T(lang, "version"), CurrentVersion())
		return 0
	}
	if !i18n.Supported(cfg.lang) {
		return usage(opts, "en", "help")
	}
	if notice := i18n.FallbackNotice(cfg.lang); notice != "" {
		fmt.Fprint(opts.Err, notice)
	}
	if cmd == "" {
		if opts.TTY && !cfg.json {
			return menu(ctx, opts, cfg)
		}
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "no_tty"))
		// JSON is an explicit machine-output request. With no command there is
		// no JSON report to produce, so reject it on stderr without leaking a
		// human menu/help page to stdout or waiting for terminal input.
		if !cfg.json {
			printHelp(opts, cfg.lang)
		}
		return 2
	}
	// The legacy XTLS entry is refused with a dedicated page naming the failed
	// step, cause, impact and next step instead of a generic usage reply.
	if cmd == "xray" && len(rest) >= 3 && rest[0] == "install" && flagValue(rest[1:], "--mode") == "xtls-removed" {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.xtls.removed"))
		return 1
	}
	// Subcommand help must never fall through to command execution; without
	// this, `xray generate --help` was parsed as a generation request.
	helpLang := cfg.lang
	if os.Getenv("IDLELEO_ASCII") == "1" {
		// G-03: ASCII is an explicit terminal capability fallback; keep help
		// and prompts in English, consistent with the menu session config.
		helpLang = "en"
	}
	for _, arg := range rest {
		if arg == "--help" || arg == "-h" {
			if !printCommandHelp(opts, helpLang, cmd, rest) {
				printHelp(opts, helpLang)
			}
			return 0
		}
	}
	rc := dispatch(ctx, opts, cfg, cmd, rest)
	if isMutatingInvocation(cmd, rest) && (cfg.logState == nil || !cfg.logState.suppressed) {
		logInvocation(cfg.root, cmd, rest, rc, opts.Err)
	}
	return rc
}

// printCommandHelp provides task-specific usage and the exact flag vocabulary
// for every command, container and nested subcommand. It never executes the
// command and never guesses flags: the table is derived from commandFlags.
func printCommandHelp(opts Options, lang, cmd string, args []string) bool {
	key := ""
	switch cmd {
	case "stats":
		key = "cli.help.stats"
	case "update":
		key = "cli.help.update"
	case "rill":
		key = "cli.help.rill"
	case "language":
		key = "cli.help.language"
	case "deps":
		key = "cli.help.deps"
	case "uninstall":
		key = "cli.help.uninstall"
	case "xray":
		if len(args) >= 2 && args[0] == "logs" && args[1] == "clean" {
			key = "cli.help.xray.logs.clean"
		}
		if len(args) >= 1 && args[0] == "cert" {
			key = "cli.help.cert"
		}
	}
	if key != "" {
		printWrappedHelp(opts, i18n.T(lang, key))
		if children := helpChildren(cmd); len(children) > 0 {
			printWrappedHelp(opts, i18n.T(lang, "cli.help.command", cmd+" <subcommand> [options]", strings.Join(children, " ")))
		}
		return true
	}
	path := commandHelpPath(cmd, args)
	spec, ok := commandFlags[path]
	if !ok {
		// Container commands (xray, xray user, backup, fail2ban, ...) list their
		// real child commands so the operator can discover the next word.
		children := helpChildren(path)
		if len(children) == 0 {
			return false
		}
		sort.Strings(children)
		usageLine := path + " <subcommand> [options]"
		printWrappedHelp(opts, i18n.T(lang, "cli.help.command", usageLine, strings.Join(children, " ")))
		return true
	}
	flags := make([]string, 0, len(spec.values)+len(spec.bools)+1)
	for _, v := range spec.values {
		flags = append(flags, "--"+v+" VALUE")
	}
	for _, b := range spec.bools {
		if b != "help" {
			flags = append(flags, "--"+b)
		}
	}
	flags = append(flags, "--help")
	sort.Strings(flags)
	usageLine := path + " [options]"
	printWrappedHelp(opts, i18n.T(lang, "cli.help.command", usageLine, strings.Join(flags, " ")))
	return true
}

// printWrappedHelp renders command help with the same terminal-width wrapping
// as the top-level help. Non-TTY output is left verbatim for scripts.
func printWrappedHelp(opts Options, text string) {
	if !opts.TTY {
		fmt.Fprint(opts.Out, text)
		return
	}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if line == "" {
			fmt.Fprintln(opts.Out)
			continue
		}
		writeWrapped(opts.Out, line, terminalColumns(opts))
	}
}

// helpChildren returns the sorted direct child command names registered under
// path, e.g. "stats" -> ["disable","enable","repair-listen","reset"].
func helpChildren(path string) []string {
	var children []string
	seen := map[string]bool{}
	prefix := path + " "
	for candidate := range commandFlags {
		if !strings.HasPrefix(candidate, prefix) {
			continue
		}
		child := strings.SplitN(strings.TrimPrefix(candidate, prefix), " ", 2)[0]
		if child != "" && !seen[child] {
			seen[child] = true
			children = append(children, child)
		}
	}
	sort.Strings(children)
	return children
}

// commandHelpPath resolves the longest known command path from the tokens
// before the help flag, e.g. ["user","list","--help"] -> "xray user list".
func commandHelpPath(cmd string, args []string) string {
	path := cmd
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			break
		}
		if _, ok := commandFlags[path+" "+arg]; ok {
			path += " " + arg
			continue
		}
		// A nested action (e.g. "xray logs clean") only matches once the full
		// two-word path exists; try extending even when the intermediate word
		// is not itself a command table key.
		if hasCommandPrefix(commandFlags, path+" "+arg+" ") {
			path += " " + arg
			continue
		}
		break
	}
	return path
}

func hasCommandPrefix(flags map[string]flagSpec, prefix string) bool {
	for key := range flags {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

func dispatch(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	a := &app.App{Paths: paths, Lang: cfg.lang}
	switch cmd {
	case "help":
		printHelp(opts, cfg.lang)
		return 0
	case "version":
		fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "version"), CurrentVersion())
		return 0
	case "capabilities":
		if rc, ok := checkFlags(opts, cfg, args, "capabilities"); ok && rc != 0 {
			return rc
		}
		return capabilitiesCommand(opts, cfg)
	case "doctor":
		return doctorCommand(ctx, opts, cfg, paths, args)
	case "repair":
		return repairCommand(ctx, opts, cfg, paths, args)
	case "backup":
		return backupCommand(ctx, opts, cfg, paths, args)
	case "ops":
		return opsCommand(ctx, opts, cfg, a, args)
	case "status":
		if rc, ok := checkFlags(opts, cfg, args, "status"); ok && rc != 0 {
			return rc
		}
		cfg.json = cfg.json || hasFlag(args, "--json")
		report, err := statusForCommand(ctx, a)
		if err != nil {
			if cfg.json && report.MetadataUnreadable {
				_ = writeJSON(opts, report)
			}
			if !cfg.json {
				printAlerts(opts.Out, report.Alerts)
				printAlertsUnreadable(opts.Out, report.AlertsUnreadable, report.AlertsError)
			}
			return fail(opts, cfg, err)
		}
		if cfg.json {
			if rc := writeJSON(opts, report); rc != 0 {
				return rc
			}
		} else {
			printStatus(opts.Out, report)
		}
		if report.AlertsUnreadable || report.ComponentFailuresUnreadable {
			// A broken alert/failure store is not a clean state; make it script-visible.
			return 1
		}
		return 0
	case "show", "-s", "--show":
		if rc, ok := checkFlags(opts, cfg, args, "show"); ok && rc != 0 {
			return rc
		}
		if paths.Root == "/" && os.Geteuid() != 0 {
			return fail(opts, cfg, &store.Error{Kind: store.KindPermission, Msg: "root required"})
		}
		override := flagValue(args, "--path")
		report, err := a.Show(override)
		if err != nil {
			return fail(opts, cfg, err)
		}
		cfg.json = cfg.json || hasFlag(args, "--json")
		if cfg.json {
			return writeJSON(opts, report)
		}
		printShow(opts.Out, report)
		return 0
	case "config":
		return configCommand(opts, cfg, a, args)
	case "language":
		return languageCommand(opts, cfg, paths, args)
	case "change":
		return changeCommand(ctx, opts, cfg, a, args)
	case "xray":
		return xrayCommand(ctx, opts, cfg, a, args)
	case "uninstall":
		// Top-level all-in-one entry: routes to the Xray/Nginx/cert/config
		// uninstall flow. Default keeps the Nginx site config and the
		// preserved Xray config; --purge removes the managed state as well.
		return xrayCommand(ctx, opts, cfg, a, append([]string{"uninstall"}, args...))
	case "fail2ban":
		return fail2banCommand(ctx, opts, cfg, args)
	case "bridge":
		return bridgeCommand(ctx, opts, cfg, args)
	case "metadata":
		return metadataCommand(opts, cfg, args)
	case "schedule":
		return scheduleCommand(ctx, opts, cfg, args)
	case "update":
		return updateCommand(ctx, opts, cfg, args)
	case "stats":
		return statsCommand(ctx, opts, cfg, args)
	case "service":
		return serviceCommand(ctx, opts, cfg, args)
	case "deps":
		return depsCommand(ctx, opts, cfg, args)
	case "container":
		return containerCommand(ctx, opts, cfg, args)
	case "net":
		return netCommand(ctx, opts, cfg, args)
	case "tcp":
		return tcpCommand(ctx, opts, cfg, args)
	case "speedtest":
		return speedtestCommand(ctx, opts, cfg, args)
	case "rill":
		return rillCommand(ctx, opts, cfg, args)
	case "recover":
		return recoverCommand(opts, cfg, args)
	default:
		return usage(opts, cfg.lang, "help")
	}
}

func configCommand(opts Options, cfg config, a *app.App, args []string) int {
	if len(args) == 0 || args[0] != "inspect" {
		return usage(opts, cfg.lang, "help")
	}
	if rc, ok := checkFlags(opts, cfg, args[1:], "config inspect"); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	view, err := a.Inspect(flagValue(args, "--path"))
	if err != nil {
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, view)
	}
	fmt.Fprintf(opts.Out, "path: %s\nsha256: %s\nbytes: %d\n", view.Path, view.SHA256, view.Bytes)
	for _, in := range view.Inbounds {
		fmt.Fprintf(opts.Out, "inbound[%d]: protocol=%s port=%s network=%s security=%s\n",
			in.Index, in.Protocol, in.Port, in.Network, in.Security)
	}
	fmt.Fprintf(opts.Out, "custom: dns=%t routing=%t outbounds=%t other=%v\n",
		view.Custom.DNS, view.Custom.Routing, view.Custom.Outbounds, view.Custom.OtherTopLevelKeys)
	return 0
}

func changeCommand(ctx context.Context, opts Options, cfg config, a *app.App, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	switch args[0] {
	case "recover":
		if rc, ok := checkFlags(opts, cfg, args[1:], "change recover"); ok && rc != 0 {
			return rc
		}
		return changeRecover(ctx, opts, cfg, a, args[1:])
	case "set-inbound-port":
		if rc, ok := checkFlags(opts, cfg, args[1:], "change set-inbound-port"); ok && rc != 0 {
			return rc
		}
	default:
		return usage(opts, cfg.lang, "help")
	}
	args = args[1:]
	sandbox := flagValue(args, "--sandbox")
	if sandbox == "" {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "sandbox_required"))
		return 2
	}
	if cfg.root != "/" && cfg.root != sandbox {
		return usage(opts, cfg.lang, "help")
	}
	paths, err := host.NewPaths(sandbox)
	if err != nil {
		return fail(opts, cfg, err)
	}
	a.Paths = paths
	portRaw := flagValue(args, "--port")
	port, err := strconv.Atoi(portRaw)
	if err != nil {
		return usage(opts, cfg.lang, "help")
	}
	inbound := 0
	if raw := flagValue(args, "--inbound"); raw != "" {
		inbound, err = strconv.Atoi(raw)
		if err != nil {
			return usage(opts, cfg.lang, "help")
		}
	}
	validator := flagValue(args, "--validator")
	if validator == "" {
		return usage(opts, cfg.lang, "help")
	}
	service := flagValue(args, "--service")
	if paths.Root == "/" && service == "" {
		return fail(opts, cfg, &change.UsageError{
			Msg: "real-root changes require --service so the service reloads the committed config",
		})
	}
	fault := flagValue(args, "--fault")
	cfg.json = cfg.json || hasFlag(args, "--json")
	entry, err := a.ChangePort(ctx, flagValue(args, "--path"), inbound, port, validator, service, fault, hasFlag(args, "--container"))
	if err != nil {
		if cfg.json {
			_ = writeJSONNoExit(opts.Out, entry)
		}
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, entry)
	}
	fmt.Fprintf(opts.Out, "%s: %s -> %s (%s)\n", entry.State, entry.OldSHA256[:12], entry.NewSHA256[:12], entry.ID)
	return 0
}

// changeRecover converges a change transaction that was interrupted by a hard
// kill. It is gated exactly like a mutation because a rollback rewrites the
// runtime config.
func changeRecover(ctx context.Context, opts Options, cfg config, a *app.App, args []string) int {
	if err := host.RequireSystemWrite(a.Paths.Root, hasFlag(args, "--container")); err != nil {
		return fail(opts, cfg, &change.UsageError{Msg: err.Error()})
	}
	report, err := change.Recover(ctx, change.Journal{Path: a.Paths.JournalFile()}, a.Paths.LockFile())
	cfg.json = cfg.json || hasFlag(args, "--json")
	if err != nil {
		if cfg.json {
			_ = writeJSONNoExit(opts.Out, report)
		}
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "journal=%s action=%s converged=%t\n",
		report.JournalState, report.Action, report.Converged)
	for _, w := range report.Warnings {
		fmt.Fprintf(opts.Out, "warning=%s\n", w)
	}
	return 0
}

func printAlerts(out io.Writer, alerts []schedule.Alert) {
	for _, a := range alerts {
		fmt.Fprintf(out, "alert: job=%s result=%s at=%s %s\n", a.Job, a.Result, a.At, a.Detail)
	}
}

// printAlertsUnreadable emits a line only when the alert store itself failed,
// so the healthy output stays byte-identical while scripts can grep this.
func printAlertsUnreadable(out io.Writer, unreadable bool, errText string) {
	if unreadable {
		fmt.Fprintf(out, "alerts: unreadable: %s\n", errText)
	}
}

func printStatus(out io.Writer, r app.StatusReport) {
	printAlerts(out, r.Alerts)
	printAlertsUnreadable(out, r.AlertsUnreadable, r.AlertsError)
	if r.ComponentFailuresUnreadable {
		fmt.Fprintf(out, "component-failures: unreadable: %s\n", r.ComponentFailuresError)
	}
	for _, f := range r.ComponentFailures {
		fmt.Fprintf(out, "component-failure: component=%s version=%s at=%s attempts=%d error=%s hint=%s manual=%s\n",
			f.Component, f.Version, f.FailedAt, f.Attempts, f.Error, f.RetryHint, f.ManualRetry)
	}
	fmt.Fprintf(out, "installed: %t\nengine: %s\nrole: %s\ntls: %s\ntransport: %s\n",
		r.Installed, r.Engine, r.Role, r.TLS, r.Transport)
	fmt.Fprintf(out, "config: %s\nsha256: %s\nmatchesMetadata: %t\n", r.Config.Path, r.Config.SHA256, r.Config.MatchesMetadata)
	fmt.Fprintf(out, "service: xray=%s nginx=%s enabled=%s source=%s\n", r.Service.Xray, r.Service.Nginx, r.Service.Enabled, r.Service.Source)
	if len(r.Drift) > 0 {
		fmt.Fprintf(out, "drift: %s\n", strings.Join(r.Drift, ","))
	}
	if len(r.Warnings) > 0 {
		fmt.Fprintf(out, "warnings: %s\n", strings.Join(r.Warnings, ","))
	}
}

func printShow(out io.Writer, r app.ShowReport) {
	for k, v := range r.Info {
		fmt.Fprintf(out, "%s=%s\n", k, v)
	}
	if r.Authority != "" {
		fmt.Fprintf(out, "authority: %s\n", r.Authority)
	}
	for _, in := range r.Inbounds {
		fmt.Fprintf(out, "inbound[%d]: protocol=%s port=%s network=%s security=%s\n",
			in.Index, in.Protocol, in.Port, in.Network, in.Security)
	}
	if len(r.Warnings) > 0 {
		fmt.Fprintf(out, "warnings: %s\n", strings.Join(r.Warnings, ","))
	}
}

func writeJSON(opts Options, v any) int {
	if err := writeJSONNoExit(opts.Out, v); err != nil {
		fmt.Fprint(opts.Err, err.Error()+"\n")
		return 1
	}
	return 0
}

func writeJSONNoExit(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

var statusForCommand = func(ctx context.Context, a *app.App) (app.StatusReport, error) { return a.Status(ctx) }

// editRollbackStatus is a test seam for the CLI mapping of a failed rollback.
var editRollbackStatus = deploy.EditRollbackStatus

func fail(opts Options, cfg config, err error) int {
	// A config edit/apply whose rollback also failed is the one case that must
	// not fall through to the cause's exit code: the disk and service state are
	// uncertain, so return 10 and tell the operator to restore from backupDir
	// manually. When restoration succeeded, the original cause maps as usual.
	if attempted, restored := editRollbackStatus(err); attempted && !restored {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "recovery", host.StripTerminalEscapes(host.RedactDiagnostic(err.Error()))))
		return 10
	}
	switch {
	case errors.As(err, new(*store.Error)):
		var se *store.Error
		_ = errors.As(err, &se)
		switch se.Kind {
		case store.KindNotFound:
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "not_installed"))
		case store.KindCorrupt:
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "corrupt", se.Msg))
		case store.KindSchemaHigh:
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "schema_high", se.Msg))
		case store.KindUnsupported:
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "unsupported", se.Msg))
		case store.KindPermission:
			msg := se.Msg
			if msg == "root required" {
				msg = strings.TrimSpace(i18n.T(cfg.lang, "root_required"))
			}
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "permission", msg))
		case store.KindDrift:
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "drift", se.Msg))
		}
		return store.ExitCode(err)
	case errors.As(err, new(*change.UsageError)):
		// A malformed command is read by a person fixing their own invocation,
		// so the prose follows their language while the exit code and the
		// stderr stream stay exactly as before. Messages the parity suite pins
		// are not mapped and pass through unchanged (see usage_i18n.go).
		var usageErr *change.UsageError
		_ = errors.As(err, &usageErr)
		if usageErr.Localized {
			fmt.Fprint(opts.Err, usageErr.Error()+"\n")
		} else {
			fmt.Fprint(opts.Err, localizedUsageMessage(cfg.lang, err.Error())+"\n")
		}
		return 2
	case errors.As(err, new(*change.ConflictError)):
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "locked"))
		return 7
	case errors.As(err, new(*change.IOError)):
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "io_error", err.Error()))
		return 13
	case errors.As(err, new(*change.RecoveryError)):
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "recovery", err.Error()))
		return 10
	case errors.As(err, new(*runtime.ValidationError)):
		var ve *runtime.ValidationError
		_ = errors.As(err, &ve)
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "validation", ve.ExitCode, host.StripTerminalEscapes(host.RedactDiagnostic(ve.Output))))
		return 8
	case errors.As(err, new(*runtime.ServiceError)):
		var se *runtime.ServiceError
		_ = errors.As(err, &se)
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "service_failed", se.ExitCode, host.StripTerminalEscapes(host.RedactDiagnostic(se.Output))))
		return 9
	case errors.Is(err, host.ErrLocked):
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "locked"))
		return 7
	default:
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "operation_failed", host.StripTerminalEscapes(host.RedactDiagnostic(err.Error()))))
		return 1
	}
}

func usage(opts Options, lang, key string) int {
	if key == "help" {
		printHelp(opts, lang)
	} else {
		fmt.Fprint(opts.Err, i18n.T(lang, key))
	}
	return 2
}

// printHelp renders the help text with the same version string that
// `idleleo version` prints, so the help header cannot drift from the binary.
func printHelp(opts Options, lang string) {
	help := i18n.T(lang, "help", CurrentVersion())
	if !opts.TTY {
		fmt.Fprint(opts.Out, help)
		return
	}
	for _, line := range strings.Split(strings.TrimSuffix(help, "\n"), "\n") {
		if line == "" {
			fmt.Fprintln(opts.Out)
			continue
		}
		writeWrapped(opts.Out, line, terminalColumns(opts))
	}
}

// announceFallback tells the operator that the requested language has no Go
// catalog yet. Silence would look like a broken translation.
func announceFallback(opts Options, lang string) {
	if notice := i18n.FallbackNotice(lang); notice != "" {
		fmt.Fprint(opts.Err, notice)
	}
}

func hasFlag(args []string, name string) bool {
	want := strings.TrimLeft(name, "-")
	for _, a := range args {
		if n, _, _, isFlag := splitFlagToken(a); isFlag && n == want {
			return true
		}
	}
	return false
}

func flagValue(args []string, name string) string {
	want := strings.TrimLeft(name, "-")
	for i, a := range args {
		n, inline, hasInline, isFlag := splitFlagToken(a)
		if !isFlag || n != want {
			continue
		}
		if hasInline {
			return inline
		}
		if i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}
