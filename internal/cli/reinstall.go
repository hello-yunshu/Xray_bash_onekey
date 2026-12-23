package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/reinstall"
)

func flagValues(args []string, name string) []string {
	out := []string{}
	for i, a := range args {
		if a == name && i+1 < len(args) {
			out = append(out, args[i+1])
			continue
		}
		if strings.HasPrefix(a, name+"=") {
			out = append(out, strings.TrimPrefix(a, name+"="))
		}
	}
	return out
}

// xrayReinstall implements the Go-native reinstall workflow: pre-reinstall
// backup, edit menu, deployment validation, preservation verification,
// finalize/rollback. Each step is independently callable for recovery.
func xrayReinstall(ctx context.Context, opts Options, cfg config, args []string) int {
	action := "run"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action, rest = args[0], args[1:]
	}
	cfg.json = cfg.json || hasFlag(rest, "--json")
	switch action {
	case "backup":
		if err := host.RequireSystemWrite(cfg.root, hasFlag(rest, "--container")); err != nil {
			return fail(opts, cfg, err)
		}
		rep, err := reinstall.CreateBackup(cfg.root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, rep)
		}
		fmt.Fprintf(opts.Out, "backup=%s files=%d manifest=%s\n", rep.Dir, rep.Files, rep.Manifest)
		return 0
	case "restore":
		dir := flagValue(rest, "--dir")
		if dir == "" {
			return fail(opts, cfg, &change.UsageError{Msg: "usage: idleleo xray reinstall restore --dir <backup>"})
		}
		if err := host.RequireSystemWrite(cfg.root, hasFlag(rest, "--container")); err != nil {
			return fail(opts, cfg, err)
		}
		if err := reinstall.Restore(cfg.root, dir); err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"restored": true, "backup": dir})
		}
		fmt.Fprintf(opts.Out, "restored=%s\n", dir)
		return 0
	case "edit":
		if err := host.RequireSystemWrite(cfg.root, hasFlag(rest, "--container")); err != nil {
			return fail(opts, cfg, err)
		}
		in, err := reinstall.LoadInputs(cfg.root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		in, err = reinstall.ParseSet(in, flagValues(rest, "--set"))
		if err != nil {
			return fail(opts, cfg, &change.UsageError{Msg: err.Error()})
		}
		path, changed, err := reinstall.ApplyEdit(cfg.root, in)
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"path": path, "changed": changed, "inputs": in})
		}
		fmt.Fprintf(opts.Out, "path=%s changed=%t mode=%s transport=%s domain=%s listen=%s host=%s balanceRole=%s\n",
			path, changed, in.Mode, in.Transport, in.Domain, in.Listen, in.Host, in.BalanceRole)
		return 0
	case "status":
		in, err := reinstall.LoadInputs(cfg.root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		lastPath := filepath.Join(cfg.root, filepath.FromSlash(reinstall.BackupRootRel), reinstall.LastName)
		payload := map[string]any{"inputs": in, "lastReportPath": lastPath}
		if raw, err := os.ReadFile(lastPath); err == nil {
			var last map[string]any
			if json.Unmarshal(raw, &last) == nil {
				payload["lastReport"] = last
			}
		}
		if cfg.json {
			return writeJSON(opts, payload)
		}
		fmt.Fprintf(opts.Out, "mode=%s transport=%s domain=%s listen=%s host=%s balanceRole=%s last=%s\n",
			in.Mode, in.Transport, in.Domain, in.Listen, in.Host, in.BalanceRole, lastPath)
		return 0
	case "run":
		return xrayReinstallRun(ctx, opts, cfg, rest)
	default:
		return usage(opts, cfg.lang, "help")
	}
}

func xrayReinstallRun(ctx context.Context, opts Options, cfg config, args []string) int {
	if hasFlag(args, "--dry-run") {
		// Dry run only reports the edit plan; it never creates directories.
		in, err := reinstall.LoadInputs(cfg.root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		after, err := reinstall.ParseSet(in, flagValues(args, "--set"))
		if err != nil {
			return fail(opts, cfg, &change.UsageError{Msg: err.Error()})
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"dryRun": true, "inputs": after})
		}
		fmt.Fprintf(opts.Out, "dry-run mode=%s transport=%s domain=%s listen=%s\n", after.Mode, after.Transport, after.Domain, after.Listen)
		return 0
	}
	if err := host.RequireSystemWrite(cfg.root, hasFlag(args, "--container")); err != nil {
		return fail(opts, cfg, err)
	}
	backup, err := reinstall.CreateBackup(cfg.root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	// Edit menu step (optional --set pairs).
	if sets := flagValues(args, "--set"); len(sets) > 0 {
		in, err := reinstall.LoadInputs(cfg.root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		in, err = reinstall.ParseSet(in, sets)
		if err != nil {
			return fail(opts, cfg, &change.UsageError{Msg: err.Error()})
		}
		if _, _, err := reinstall.ApplyEdit(cfg.root, in); err != nil {
			return fail(opts, cfg, err)
		}
	}
	before, err := reinstall.Capture(cfg.root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	validation := reinstall.ValidationReport{OK: true}
	if !hasFlag(args, "--skip-validate") {
		validation, err = reinstall.ValidateDeploy(cfg.root, reinstall.DefaultRunner)
		if err != nil {
			return fail(opts, cfg, err)
		}
	}
	preservation, err := reinstall.VerifyPreservation(cfg.root, before)
	if err != nil {
		return fail(opts, cfg, err)
	}
	rep := reinstall.FinalizeReport{BackupDir: backup.Dir, Validation: validation, Preservation: preservation}
	if !validation.OK || !preservation.OK {
		reason := "deployment validation failed"
		if preservation.Reason != "" {
			reason = preservation.Reason
		}
		rep.RolledBack = true
		rep.RollbackReason = reason
		rollbackErr := reinstall.RollbackOnReturn(cfg.root, backup.Dir, reason)
		if _, ferr := reinstall.Finalize(cfg.root, rep); ferr != nil && rollbackErr == nil {
			rollbackErr = ferr
		}
		if rollbackErr != nil {
			return fail(opts, cfg, rollbackErr)
		}
		return fail(opts, cfg, fmt.Errorf("reinstall rolled back: %s", reason))
	}
	finalPath, err := reinstall.Finalize(cfg.root, rep)
	if err != nil {
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, map[string]any{"backup": backup, "validation": validation, "preservation": preservation, "report": finalPath})
	}
	fmt.Fprintf(opts.Out, "reinstall=ok backup=%s report=%s validation=%t preservation=%t\n",
		backup.Dir, finalPath, validation.OK, preservation.OK)
	return 0
}
