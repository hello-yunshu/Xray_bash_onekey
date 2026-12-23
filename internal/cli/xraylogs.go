package cli

import (
	"context"
	"fmt"
	"strconv"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

var (
	xrayLogsEnableRotation  = deploy.EnableLogRotation
	xrayLogsDisableRotation = deploy.DisableLogRotation
)

func xrayLogs(ctx context.Context, opts Options, cfg config, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	action, rest := args[0], args[1:]
	spec := deploy.LogsSpec{Root: cfg.root, AllowContainerWrites: hasFlag(rest, "--container")}
	switch action {
	case "show":
		kind := flagValue(rest, "--kind")
		if kind == "" {
			// Bash opens the access log by default; an omitted --kind follows
			// that default instead of refusing the read-only view.
			kind = "access"
		}
		lines := 20
		if raw := flagValue(rest, "--lines"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 10000 {
				return fail(opts, cfg, &change.UsageError{Msg: "--lines must be an integer between 1 and 10000"})
			}
			lines = n
		}
		if err := deploy.ShowLog(ctx, cfg.root, kind, lines, hasFlag(rest, "--follow"), opts.Out); err != nil {
			return fail(opts, cfg, err)
		}
		return 0
	case "clean":
		if !hasFlag(rest, "--yes") {
			return fail(opts, cfg, &change.UsageError{
				Msg: i18n.T(cfg.lang, "cli.logs.cleanConfirm"), Localized: true,
			})
		}
		report, err := deploy.CleanLogs(ctx, spec)
		if err != nil {
			return fail(opts, cfg, err)
		}
		cfg.json = cfg.json || hasFlag(rest, "--json")
		if cfg.json {
			return writeJSON(opts, report)
		}
		for _, path := range report.Truncated {
			fmt.Fprintf(opts.Out, "truncated: %s\n", path)
		}
		for _, failure := range report.Failed {
			fmt.Fprint(opts.Out, i18n.T(cfg.lang, "cli.logs.truncateFailed", failure.Path, failure.Error))
		}
		fmt.Fprintf(opts.Out, "freedBytes=%d\n", report.Freed)
		if len(report.Failed) > 0 {
			fmt.Fprint(opts.Out, i18n.T(cfg.lang, "cli.logs.notCleaned", len(report.Failed)))
		}
		return 0
	case "rotate":
		if len(rest) == 0 {
			return usage(opts, cfg.lang, "help")
		}
		mode, flags := rest[0], rest[1:]
		spec.AllowContainerWrites = hasFlag(flags, "--container")
		var (
			report deploy.RotationReport
			err    error
		)
		switch mode {
		case "enable":
			report, err = xrayLogsEnableRotation(ctx, spec)
		case "disable":
			report, err = xrayLogsDisableRotation(ctx, spec)
		default:
			return usage(opts, cfg.lang, "help")
		}
		cfg.json = cfg.json || hasFlag(flags, "--json")
		if err != nil {
			if cfg.json && report.Partial {
				_ = writeJSONNoExit(opts.Out, report)
			}
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, report)
		}
		if report.Enabled {
			fmt.Fprintf(opts.Out, "logrotate: %s\n", report.ConfigPath)
			fmt.Fprintf(opts.Out, "dropin: %s\n", report.DropinPath)
			fmt.Fprintf(opts.Out, "timerActive=%t\n", report.TimerActive)
		} else {
			fmt.Fprintf(opts.Out, "removed: %s\n", fmt.Sprint(report.Removed))
		}
		if !report.TimerStateKnown {
			fmt.Fprintln(opts.Out, "timerState=unknown")
		}
		for _, warning := range report.Warnings {
			fmt.Fprintf(opts.Out, "warning=%s\n", warning)
		}
		return 0
	default:
		return usage(opts, cfg.lang, "help")
	}
}
