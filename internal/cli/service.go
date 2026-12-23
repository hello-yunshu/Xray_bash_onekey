package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/service"
)

// serviceCommand is the service-class CLI the legacy Bash menu exposed.
func serviceCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	sub, rest := args[0], args[1:]
	if rc, ok := checkFlags(opts, cfg, rest, "service "+sub); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(rest, "--json")
	unit := flagValue(rest, "--unit")
	if unit == "" {
		unit = "xray"
	}
	// Accept a bare positional unit as well ("service stop all").
	for _, a := range rest {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if a == "all" {
			unit = "all"
			break
		}
		if !strings.HasPrefix(a, "--") && len(a) > 0 && (a[0] >= 'a' && a[0] <= 'z') {
			unit = a
			break
		}
	}

	switch sub {
	case "status":
		rep, err := service.Status(ctx, cfg.root)
		if err != nil {
			fmt.Fprint(opts.Err, err.Error()+"\n")
			return 2
		}
		if cfg.json {
			return writeJSON(opts, rep)
		}
		for _, u := range rep.Units {
			fmt.Fprintf(opts.Out, "%s active=%s enabled=%s\n", u.Unit, u.Active, u.Enabled)
		}
		return 0
	case "start", "stop", "restart", "reload", "enable", "disable":
		if sub == "stop" && unit == "all" {
			return stopAllServices(ctx, opts, cfg, rest)
		}
		if cfg.root != "/" {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.service.realRootOnly")+"\n")
			return 2
		}
		if err := host.RequireSystemWrite(cfg.root, hasFlag(rest, "--container")); err != nil {
			fmt.Fprint(opts.Err, err.Error()+"\n")
			return 2
		}
		if err := service.CheckUnit(unit); err != nil {
			fmt.Fprint(opts.Err, err.Error()+"\n")
			return 2
		}
		rep, err := service.Apply(ctx, cfg.root, service.Action(sub), unit)
		if err != nil {
			fmt.Fprint(opts.Err, err.Error()+"\n")
			return 1
		}
		if cfg.json {
			return writeJSON(opts, rep)
		}
		fmt.Fprintf(opts.Out, "%s exit=%d output=%s\n", rep.Systemctl, rep.ExitCode, rep.Output)
		return 0
	case "logs":
		lines := 50
		if v := flagValue(rest, "--lines"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				lines = n
			}
		}
		rep, err := service.Logs(ctx, cfg.root, unit, lines)
		if err != nil {
			fmt.Fprint(opts.Err, err.Error()+"\n")
			return 1
		}
		if cfg.json {
			return writeJSON(opts, rep)
		}
		fmt.Fprintf(opts.Out, "%s\n", rep.Output)
		return 0
	default:
		return usage(opts, cfg.lang, "help")
	}
}

// stopAllServices converges every managed unit to stopped/inactive. It stops
// Xray and Nginx first, then disables/stops the schedule timer; failures are
// collected per unit instead of aborting halfway.
func stopAllServices(ctx context.Context, opts Options, cfg config, args []string) int {
	if cfg.root != "/" {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.service.realRootOnly")+"\n")
		return 2
	}
	if err := host.RequireSystemWrite(cfg.root, hasFlag(args, "--container")); err != nil {
		fmt.Fprint(opts.Err, err.Error()+"\n")
		return 2
	}
	return stopAllWith(ctx, opts, cfg, service.Units, service.Apply)
}

// stopAllWith is the pure orchestration half of stopAllServices so the
// all-units aggregation and per-unit failure accounting can be tested without
// touching the real host.
func stopAllWith(ctx context.Context, opts Options, cfg config, units []string, apply func(context.Context, string, service.Action, string) (service.ActionReport, error)) int {
	results := []service.ActionReport{}
	failed := 0
	for _, unit := range units {
		rep, err := apply(ctx, cfg.root, service.ActionStop, unit)
		if err != nil {
			failed++
			results = append(results, service.ActionReport{Unit: unit, Action: "stop", ExitCode: 1, Output: err.Error()})
			continue
		}
		results = append(results, rep)
	}
	if cfg.json {
		return writeJSON(opts, map[string]any{"schemaVersion": 1, "stopped": results, "failed": failed})
	}
	for _, rep := range results {
		fmt.Fprintf(opts.Out, "%s %s exit=%d output=%s\n", rep.Unit, rep.Action, rep.ExitCode, rep.Output)
	}
	if failed > 0 {
		return 1
	}
	return 0
}
