package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// editFail keeps an unreachable Reality origin in the "refused, nothing
// written" class (exit 2) instead of a generic execution failure.
func editFail(opts Options, cfg config, err error) int {
	if cfg.onConfigEditFailure != nil {
		cfg.onConfigEditFailure(err)
	}
	if errors.Is(err, deploy.ErrOriginUnreachable) {
		return fail(opts, cfg, &change.UsageError{Msg: err.Error()})
	}
	return fail(opts, cfg, err)
}

// xrayConfig owns `xray config ...`. Editing is a patch, not a rewrite: the
// generator keeps every value the operator did not name.
func xrayConfig(ctx context.Context, opts Options, cfg config, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	switch args[0] {
	case "edit":
		return xrayConfigEdit(ctx, opts, cfg, args[1:])
	case "validate":
		return xrayConfigValidate(ctx, opts, cfg, args[1:])
	case "diff":
		return xrayConfigDiff(ctx, opts, cfg, args[1:])
	case "apply":
		return xrayConfigApply(ctx, opts, cfg, args[1:])
	case "rebaseline":
		return xrayConfigRebaseline(ctx, opts, cfg, args[1:])
	case "overlay":
		if len(args) < 2 || args[1] != "show" {
			return usage(opts, cfg.lang, "help")
		}
		return xrayConfigOverlayShow(opts, cfg, args[2:])
	default:
		return usage(opts, cfg.lang, "help")
	}
}

func xrayConfigEdit(ctx context.Context, opts Options, cfg config, args []string) int {
	if hasFlag(args, "--rewrite-config") {
		return fail(opts, cfg, &change.UsageError{
			Msg: i18n.T(cfg.lang, "cli.xray.edit.rewriteInstead"), Localized: true})
	}
	if flagValue(args, "--relay-target") != "" || flagValue(args, "--relay-listen-port") != "" {
		return xrayConfigEditRelay(ctx, opts, cfg, args)
	}
	req, err := editRequestFromFlags(args, cfg.lang)
	if err != nil {
		return fail(opts, cfg, &change.UsageError{Msg: err.Error()})
	}
	dryRun := hasFlag(args, "--dry-run")
	spec := deploy.EditSpec{
		Root:                 cfg.root,
		ConfigPath:           flagValue(args, "--path"),
		Request:              req,
		NoRestart:            hasFlag(args, "--no-restart"),
		NoProbe:              hasFlag(args, "--no-probe"),
		DryRun:               true,
		AllowContainerWrites: hasFlag(args, "--container"),
		NoFreedomAllowRule:   hasFlag(args, "--no-freedom-allow-rule"),
	}
	preview, err := deploy.EditConfig(ctx, spec)
	if err != nil {
		return editFail(opts, cfg, err)
	}
	if req.ListShortIDs {
		cfg.json = cfg.json || hasFlag(args, "--json")
		if cfg.json {
			return writeJSON(opts, preview)
		}
		for _, link := range preview.ShortIDLinks {
			fmt.Fprintf(opts.Out, "short-id=%q share: %s\n", link.ShortID, link.ShareURI)
		}
		return 0
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	if preview.NoChanges {
		if cfg.json {
			return writeJSON(opts, preview)
		}
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.noChanges"))
		return 0
	}
	if !dryRun && req.RotatePrivateKey {
		// Printed before anything is written and before the prompt: this is the
		// link that stops working the moment the new key is accepted. In JSON
		// mode stdout must stay parseable, so the notice goes to stderr.
		notice := opts.Out
		if cfg.json {
			notice = opts.Err
		}
		if preview.OldShareURI != "" {
			fmt.Fprintf(notice, i18n.T(cfg.lang, "cli.xray.edit.oldShare"), preview.OldShareURI)
		}
		fmt.Fprintln(notice, i18n.T(cfg.lang, "cli.xray.edit.rotateImpact"))
		phrase := strings.TrimSpace(flagValue(args, "--confirm-reality-rotation"))
		if phrase == "" && opts.TTY {
			fmt.Fprintf(notice, i18n.T(cfg.lang, "cli.xray.edit.rotatePrompt"), rotateConfirmPhrase)
			scanner := bufio.NewScanner(opts.In)
			if scanner.Scan() {
				phrase = strings.TrimSpace(scanner.Text())
			}
		}
		if phrase != rotateConfirmPhrase {
			return fail(opts, cfg, &change.UsageError{
				Msg: fmt.Sprintf(i18n.T(cfg.lang, "cli.xray.edit.rotateRequired"), rotateConfirmPhrase), Localized: true})
		}
		spec.RotationConfirmed = true
	}
	if !dryRun && !req.RotatePrivateKey && preview.Disconnect && !hasFlag(args, "--yes") {
		if !opts.TTY {
			return fail(opts, cfg, &change.UsageError{
				Msg: fmt.Sprintf(i18n.T(cfg.lang, "cli.xray.edit.disconnectRequired"), strings.Join(preview.Changed, ", ")), Localized: true})
		}
		fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.disconnectPrompt"), strings.Join(preview.Changed, ", "))
		if !confirmEditLocalized(opts, cfg.lang) {
			fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.cancelled"))
			return 1
		}
	}
	if dryRun {
		if cfg.json {
			return writeJSON(opts, preview)
		}
		printEditPreview(opts, preview, cfg.lang)
		return 0
	}
	spec.DryRun = false
	report, err := deploy.EditConfig(ctx, spec)
	if err != nil {
		// The report still carries failurePoint, the rollback probe and the
		// backup path; JSON consumers must see it even on a non-zero exit.
		if cfg.json {
			_ = writeJSON(opts, report)
		}
		return editFail(opts, cfg, err)
	}
	if _, _, perr := persistShareInfo(cfg.root, report.ConfigPath, xraycfg.ShareOptions{}); perr != nil {
		report.Warnings = append(report.Warnings, "share-info: "+perr.Error())
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	printEditReport(opts, report, cfg.lang)
	return 0
}

func xrayConfigEditRelay(ctx context.Context, opts Options, cfg config, args []string) int {
	port := 0
	if raw := flagValue(args, "--relay-listen-port"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 65535 {
			return fail(opts, cfg, &change.UsageError{Msg: i18n.T(cfg.lang, "cli.xray.edit.relayPortRange"), Localized: true})
		}
		port = v
	}
	target := flagValue(args, "--relay-target")
	if target == "" && port == 0 {
		return fail(opts, cfg, &change.UsageError{Msg: i18n.T(cfg.lang, "cli.xray.edit.relayNeedsTargetOrPort"), Localized: true})
	}
	dryRun := hasFlag(args, "--dry-run")
	spec := deploy.RelayEditSpec{
		Root:                 cfg.root,
		Target:               target,
		ListenPort:           port,
		NoRestart:            hasFlag(args, "--no-restart"),
		DryRun:               true,
		AllowContainerWrites: hasFlag(args, "--container"),
	}
	preview, err := deploy.EditRelay(ctx, spec)
	if err != nil {
		return fail(opts, cfg, err)
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	if preview.NoChanges {
		if cfg.json {
			return writeJSON(opts, preview)
		}
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.relayNoChanges"))
		return 0
	}
	if !dryRun && !hasFlag(args, "--yes") {
		if !opts.TTY {
			return fail(opts, cfg, &change.UsageError{
				Msg: i18n.T(cfg.lang, "cli.xray.edit.relayConfirmRequired"), Localized: true})
		}
		fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.relayConfirmPrompt"), preview.Target, preview.ListenPort)
		if !confirmEditLocalized(opts, cfg.lang) {
			fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.cancelled"))
			return 1
		}
	}
	if dryRun {
		if cfg.json {
			return writeJSON(opts, preview)
		}
		fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.relayPreview"), relayListenLabel(preview), preview.Target)
		return 0
	}
	spec.DryRun = false
	report, err := deploy.EditRelay(ctx, spec)
	if err != nil {
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.relayResult"), relayListenLabel(report), report.Target)
	fmt.Fprintf(opts.Out, "nginx verified=%t\n", report.NginxVerified)
	if report.BackupDir != "" {
		fmt.Fprintf(opts.Out, "backup: %s\n", report.BackupDir)
	}
	if report.NoRestart {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.xray.edit.relayRestartDeferred"))
	}
	return 0
}

func relayListenLabel(r deploy.RelayEditReport) string {
	return fmt.Sprintf(":%d", r.ListenPort)
}

// editRequestFromFlags maps the CLI vocabulary onto the patch request. Every
// value is optional; omitted flags mean keep.
func editRequestFromFlags(args []string, lang string) (xraycfg.EditRequest, error) {
	transport := flagValue(args, "--transport")
	addTransport := flagValue(args, "--add-transport")
	if addTransport != "" {
		if transport != "" {
			return xraycfg.EditRequest{}, &change.UsageError{Msg: "--transport and --add-transport cannot be combined"}
		}
		switch addTransport {
		case xraycfg.TransportWS, xraycfg.TransportGRPC, xraycfg.TransportXHTTP:
		default:
			return xraycfg.EditRequest{}, &change.UsageError{Msg: "--add-transport must be ws, grpc, or xhttp"}
		}
	}
	req := xraycfg.EditRequest{
		Listen:           flagValue(args, "--listen"),
		Transport:        transport,
		AddTransport:     addTransport,
		WSPath:           flagValue(args, "--ws-path"),
		XHTTPPath:        flagValue(args, "--xhttp-path"),
		XHTTPPathSet:     flagPresent(args, "--xhttp-path"),
		GRPCServiceName:  flagValue(args, "--grpc-service-name"),
		Target:           flagValue(args, "--target"),
		UUID:             flagValue(args, "--uuid"),
		UUID5:            flagValue(args, "--uuid5"),
		Domain:           flagValue(args, "--domain"),
		CertFile:         flagValue(args, "--cert"),
		KeyFile:          flagValue(args, "--cert-key"),
		AllowNonLoopback: hasFlag(args, "--allow-non-loopback"),
		ShortIDSet:       flagPresent(args, "--short-id"),
		ShortID:          flagValue(args, "--short-id"),
		ShortIDAuto:      hasFlag(args, "--short-id-auto"),
		ShortIDRemove:    flagValue(args, "--short-id-remove"),
		LinkFPChanged:    flagPresent(args, "--fp"),
		LinkFingerprint:  flagValue(args, "--fp"),
		LinkSpiderXSet:   flagPresent(args, "--spx"),
		LinkSpiderX:      flagValue(args, "--spx"),
		RotatePrivateKey: hasFlag(args, "--rotate-reality-private-key"),
		ListShortIDs:     hasFlag(args, "--short-id-list"),
		Host:             flagValue(args, "--host"),
	}
	if raw := flagValue(args, "--server-names"); raw != "" {
		for _, name := range strings.Split(raw, ",") {
			if name = strings.TrimSpace(name); name != "" {
				req.ServerNames = append(req.ServerNames, name)
			}
		}
	}
	for _, port := range []struct {
		flag string
		dst  *int
	}{
		{"--port", &req.Port},
		{"--public-port", &req.PublicPort},
		{"--redirect-port", &req.RedirectPort},
		{"--ws-port", &req.WSPort},
		{"--grpc-port", &req.GRPCPort},
		{"--xhttp-port", &req.XHTTPPort},
	} {
		raw := flagValue(args, port.flag)
		if raw == "" {
			continue
		}
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 65535 {
			return xraycfg.EditRequest{}, errors.New(fmt.Sprintf(i18n.T(lang, "cli.xray.edit.portRange"), port.flag))
		}
		*port.dst = v
	}
	if flagPresent(args, "--uuid5") {
		mapping := strings.TrimSpace(req.UUID5)
		if mapping == "" {
			generated, err := xraycfg.NewIDC()
			if err != nil {
				return xraycfg.EditRequest{}, err
			}
			mapping = generated
		}
		if len([]rune(mapping)) > 30 {
			return xraycfg.EditRequest{}, errors.New(i18n.T(lang, "cli.xray.edit.uuid5Range"))
		}
		derived := xraycfg.UUIDv5Default(mapping)
		if req.UUID != "" && !strings.EqualFold(req.UUID, derived) {
			return xraycfg.EditRequest{}, errors.New(fmt.Sprintf(i18n.T(lang, "cli.xray.edit.uuid5Mismatch"), mapping, derived))
		}
		req.UUID5 = mapping
		req.UUID = derived
	}
	realityFlag := req.ShortIDSet || req.ShortIDAuto || req.ShortIDRemove != "" ||
		req.RotatePrivateKey || req.ListShortIDs || req.LinkFPChanged || req.LinkSpiderXSet
	if req.Listen == "" && req.Transport == "" && req.AddTransport == "" && req.WSPath == "" && !req.XHTTPPathSet &&
		req.GRPCServiceName == "" && req.Target == "" && len(req.ServerNames) == 0 && req.UUID == "" &&
		req.Domain == "" && req.CertFile == "" && req.KeyFile == "" &&
		req.Port == 0 && req.PublicPort == 0 && req.RedirectPort == 0 && req.WSPort == 0 && req.GRPCPort == 0 && req.XHTTPPort == 0 &&
		!realityFlag {
		return xraycfg.EditRequest{}, errors.New(i18n.T(lang, "cli.xray.edit.nothingToEdit"))
	}
	return req, nil
}

// flagPresent reports whether a value flag was given at all, including
// `--short-id ”` / `--fp=`. flagValue cannot tell those from an omitted flag.
func flagPresent(args []string, name string) bool {
	want := strings.TrimPrefix(name, "--")
	for _, arg := range args {
		got, _, _, ok := splitFlagToken(arg)
		if ok && got == want {
			return true
		}
	}
	return false
}

// rotateConfirmPhrase is a typed phrase, not a y/N prompt: a private-key
// rotation invalidates every existing link and drops live sessions.
const rotateConfirmPhrase = "rotate-reality-key"

func confirmEdit(opts Options) bool {
	return confirmEditLocalized(opts, "en")
}

func confirmEditLocalized(opts Options, lang string) bool {
	fmt.Fprint(opts.Out, i18n.T(lang, "cli.xray.edit.continuePrompt"))
	scanner := bufio.NewScanner(opts.In)
	if !scanner.Scan() {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(scanner.Text()))
	return answer == "y" || answer == "yes"
}

func printEditPreview(opts Options, preview deploy.EditReport, lang string) {
	fmt.Fprintf(opts.Out, "mode=%s transport=%s\n", preview.Mode, preview.Transport)
	fmt.Fprintf(opts.Out, "changed=%s\n", strings.Join(preview.Changed, ","))
	for _, d := range preview.Diff {
		fmt.Fprintf(opts.Out, "diff=%s\n", d)
	}
	if preview.FreedomAllowRule != "" {
		fmt.Fprintf(opts.Out, "freedom-allow-rule=%s\n", preview.FreedomAllowRule)
	}
	printTLSReport(opts, preview, lang)
	fmt.Fprintf(opts.Out, "config: %s sha256=%s -> %s\n", preview.ConfigPath, preview.OldSHA256, preview.NewSHA256)
	if preview.OriginProbe != "" {
		fmt.Fprintf(opts.Out, "origin: %s ok\n", preview.OriginProbe)
	}
	printRealityReport(opts, preview, lang)
	fmt.Fprintln(opts.Out, i18n.T(lang, "cli.xray.edit.dryRunNoWrite"))
}

// printRealityReport prints the Reality credential state. The fp/spx line
// states its scope because it is the one setting that looks like server
// configuration but is not.
func printRealityReport(opts Options, r deploy.EditReport, lang string) {
	if len(r.ShortIDs) > 0 || r.LinkPrefsUpdated {
		fmt.Fprintf(opts.Out, "short-ids=%s\n", strings.Join(r.ShortIDs, ","))
	}
	if r.LinkPrefsUpdated {
		fmt.Fprintf(opts.Out, "link-preferences: fp=%s spx=%s (share link only; server config unchanged)\n",
			r.LinkFingerprint, r.LinkSpiderX)
	}
	if r.RealityProbe != "" {
		fmt.Fprintf(opts.Out, "reality-probe: %s\n", r.RealityProbe)
	}
	if r.RealityRollbackProbe != "" {
		fmt.Fprintf(opts.Out, i18n.T(lang, "cli.xray.edit.rollbackProbe"), r.RealityRollbackProbe)
	}
	if r.FailurePoint != "" {
		fmt.Fprintf(opts.Out, "failurePoint=%s\n", r.FailurePoint)
	}
	if r.UpstreamSHA256 != "" {
		fmt.Fprintf(opts.Out, "upstream: sha256=%s unchanged=%t\n", r.UpstreamSHA256, r.UpstreamUnchanged)
	}
}

// printTLSReport surfaces the front-owned TLS values and the handshake
// verdict. "skipped" is never printed as a pass.
func printTLSReport(opts Options, r deploy.EditReport, lang string) {
	if r.Domain == "" && r.CertFile == "" {
		return
	}
	fmt.Fprintf(opts.Out, "tls: domain=%s cert=%s key=%s\n", r.Domain, r.CertFile, r.CertKeyFile)
	if r.CertNotAfter != "" {
		fmt.Fprintf(opts.Out, "cert: notAfter=%s sans=%s\n", r.CertNotAfter, strings.Join(r.CertSANs, ","))
	}
	if r.TLSProbe != "" {
		if r.TLSServerName == "" {
			fmt.Fprintf(opts.Out, "tls-probe: %s\n", r.TLSProbe)
		} else {
			fmt.Fprintf(opts.Out, "tls-probe: %s sni=%s version=%s systemTrusted=%t\n",
				r.TLSProbe, r.TLSServerName, r.TLSVersion, r.TLSTrusted)
		}
	}
	if r.ScheduleUpdated {
		fmt.Fprintf(opts.Out, i18n.T(lang, "cli.xray.edit.scheduleUpdated"), r.SchedulePath)
	}
}

func printEditReport(opts Options, report deploy.EditReport, lang string) {
	fmt.Fprintf(opts.Out, "mode=%s transport=%s\n", report.Mode, report.Transport)
	fmt.Fprintf(opts.Out, "changed=%s\n", strings.Join(report.Changed, ","))
	for _, d := range report.Diff {
		fmt.Fprintf(opts.Out, "diff=%s\n", d)
	}
	if report.FreedomAllowRule != "" {
		fmt.Fprintf(opts.Out, "freedom-allow-rule=%s\n", report.FreedomAllowRule)
	}
	printTLSReport(opts, report, lang)
	fmt.Fprintf(opts.Out, "config: %s sha256=%s\n", report.ConfigPath, report.NewSHA256)
	if report.OriginProbe != "" {
		fmt.Fprintf(opts.Out, "origin: %s ok\n", report.OriginProbe)
	}
	if report.NginxUpdated {
		fmt.Fprintf(opts.Out, "nginx: updated verified=%t\n", report.NginxVerified)
	}
	if report.ShareURI != "" {
		fmt.Fprintf(opts.Out, "share: %s\n", report.ShareURI)
	}
	printRealityReport(opts, report, lang)
	if report.BackupDir != "" {
		fmt.Fprintf(opts.Out, "backup: %s\n", report.BackupDir)
	}
	if report.NoRestart {
		fmt.Fprintln(opts.Out, i18n.T(lang, "cli.xray.edit.relayRestartDeferred"))
	}
	for _, w := range report.Warnings {
		fmt.Fprintf(opts.Out, "warning=%s\n", w)
	}
}
