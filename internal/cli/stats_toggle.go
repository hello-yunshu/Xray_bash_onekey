package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// statsSetCommand implements the Bash traffic-stats toggle (G05/G06):
// `stats enable` writes api/stats/policy (or repairs missing api.listen on an
// already-enabled config), `stats repair-listen` is the explicit migration and
// `stats disable` removes all three fragments, each through the atomic change
// transaction with validation and service rollback.
func statsSetCommand(ctx context.Context, opts Options, cfg config, action string, args []string) int {
	root := flagValue(args, "--sandbox")
	if root == "" {
		root = cfg.root
	}
	if cfg.root != "/" && cfg.root != root {
		return usage(opts, cfg.lang, "help")
	}
	paths, err := host.NewPaths(root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	validator := flagValue(args, "--validator")
	if validator == "" {
		if p := filepath.Join(paths.Root, "usr/local/bin/xray"); fileExists(p) {
			validator = p
		}
	}
	if validator == "" {
		return fail(opts, cfg, &change.UsageError{Msg: i18n.T(cfg.lang, "cli.stats.validatorRequired")})
	}
	service := flagValue(args, "--service")
	if hasFlag(args, "--managed-systemd") {
		service = "systemd:xray"
	}
	if paths.Root == "/" && service == "" {
		return fail(opts, cfg, &change.UsageError{Msg: i18n.T(cfg.lang, "cli.stats.serviceRequired")})
	}
	listen := flagValue(args, "--listen")
	if listen == "" {
		listen = "127.0.0.1:10085"
	}
	a := &app.App{Paths: paths, Lang: cfg.lang}
	entry, changed, err := a.SetStats(ctx, flagValue(args, "--path"), action, listen, validator, service,
		flagValue(args, "--fault"), hasFlag(args, "--container"))
	legacyStatsRemoved := false
	if err == nil {
		// Bash xray_stats_cleanup_legacy_config removes the pre-Go
		// status_config.json fragment once the native stats toggle succeeds.
		legacy := filepath.Join(paths.Root, "etc/idleleo/conf/xray/status_config.json")
		if info, statErr := os.Lstat(legacy); statErr == nil && info.Mode().IsRegular() {
			if rmErr := os.Remove(legacy); rmErr == nil {
				legacyStatsRemoved = true
			}
		}
	}
	if err != nil {
		if cfg.json {
			_ = writeJSONNoExit(opts.Out, entry)
		}
		return fail(opts, cfg, err)
	}
	report := map[string]any{
		"action": action, "changed": changed, "listen": listen,
		"entry": entry, "enabled": action == "enable" || action == "repair-listen",
		"legacyStatsConfigRemoved": legacyStatsRemoved,
	}
	if action == "disable" {
		report["enabled"] = false
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "action=%s changed=%t listen=%s legacyConfigRemoved=%t\n", action, changed, listen, legacyStatsRemoved)
	return 0
}

// statsResetCommand queries Xray with -reset=true so counters restart from zero
// (the Bash stats helper --reset mode). It is read-only with respect to files.
func statsResetCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	if cfg.root == "/" && os.Geteuid() != 0 {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.notroot"))
		return 5
	}
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	rel := paths.RuntimeConfig()
	if v := flagValue(args, "--path"); v != "" {
		rel = v
	}
	cfgPath, err := paths.Join(rel, false)
	if err != nil {
		return fail(opts, cfg, err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "stats.configUnavailable", cfgPath))
			return 3
		}
		return fail(opts, cfg, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.runtimejson"))
		return 3
	}
	server := statsListen(doc)
	if server == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.nolisten"))
		return 3
	}
	pattern := flagValue(args, "--pattern")
	if pattern == "" {
		pattern = "inbound>>>"
	}
	res, err := statsQuery(ctx, host.ExecSpec{
		Path:    "xray",
		Args:    []string{"api", "statsquery", "--server=" + server, "-pattern", pattern, "-reset=true"},
		Timeout: 0,
	})
	if err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.failed", err.Error()))
		return 8
	}
	if res.ExitCode != 0 {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.failedExit", res.ExitCode, strings.TrimSpace(res.Stderr)))
		return 8
	}
	if cfg.json {
		var parsed any
		if err := json.Unmarshal([]byte(res.Stdout), &parsed); err != nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.badjson"))
			return 8
		}
		return writeJSON(opts, map[string]any{"reset": true, "result": parsed})
	}
	fmt.Fprintf(opts.Out, "server=%s counters=reset\n", server)
	return 0
}
