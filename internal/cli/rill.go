package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/rill"
)

// rillCommand exposes the Rill handover state without copying agent contents,
// and (M18/W10/W11) provides install/upgrade, two-phase uninstall, mode switch,
// verify/diagnose/timeline delegation and RillML lifecycle commands.
func rillCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	sub, rest := args[0], args[1:]
	key := "rill " + sub
	if rc, ok := checkFlags(opts, cfg, rest, key); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(rest, "--json")
	switch sub {
	case "status":
		info := legacybridge.RillStatus(cfg.root)
		if cfg.json {
			return writeJSON(opts, map[string]any{"schemaVersion": 1, "rill": info})
		}
		fmt.Fprintf(opts.Out, "installed=%t status=%s enabled=%t mode=%s observationAge=%ds\n",
			info.Installed, info.Status, info.Enabled, info.Mode, info.ObservationAgeSeconds)
		if info.Binary != "" {
			fmt.Fprintf(opts.Out, "binary=%s config=%s observation=%s\n", info.Binary, info.ConfigPath, info.ObservationPath)
		}
		if info.Warning != "" {
			fmt.Fprintf(opts.Out, "warning=%s\n", info.Warning)
		}
		return 0
	case "install":
		root := rillRoot(cfg, rest)
		rep, err := rill.Install(ctx, rill.InstallOptions{
			Root:         root,
			Bundle:       flagValue(rest, "--bundle"),
			BundleSHA256: flagValue(rest, "--bundle-sha256"),
			PinPath:      flagValue(rest, "--pin"),
			ReleaseBase:  flagValue(rest, "--release-base"),
			Version:      flagValue(rest, "--version"),
			Upgrade:      hasFlag(rest, "--upgrade"),
			ContainerAck: hasFlag(rest, "--container"),
			KitRoot:      flagValue(rest, "--kit-root"),
		})
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, rep)
		}
		fmt.Fprintf(opts.Out, "status=installed root=%s upgrade=%t bundleSha256=%s helperSha256=%s canonical=%s\n",
			rep.Root, rep.Upgrade, rep.BundleSHA256, rep.HelperSHA256, rep.Canonical)
		return 0
	case "uninstall":
		root := rillRoot(cfg, rest)
		if !hasFlag(rest, "--yes") {
			return fail(opts, cfg, &change.UsageError{Msg: i18n.T(cfg.lang, "cli.rill.uninstallNeedsYes")})
		}
		prep, prepared, err := rill.PrepareUninstall(root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		if !prepared {
			prep.Status = "absent"
			if cfg.json {
				return writeJSON(opts, prep)
			}
			fmt.Fprintln(opts.Out, "status=absent")
			return 0
		}
		rep, err := rill.CommitUninstall(root, hasFlag(rest, "--purge"))
		if err != nil {
			rill.AbortUninstall(root, err.Error())
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, rep)
		}
		fmt.Fprintf(opts.Out, "status=committed phases=%s removed=%s\n",
			strings.Join(rep.Phases, ","), strings.Join(rep.Removed, ","))
		return 0
	case "mode":
		root := rillRoot(cfg, rest)
		mode := positionalArg("rill mode", rest)
		if mode == "" {
			return usage(opts, cfg.lang, "help")
		}
		switch mode {
		case "normal", "observe-only", "safe-disabled":
		default:
			return fail(opts, cfg, &change.UsageError{Msg: i18n.T(cfg.lang, "cli.rill.modeInvalid")})
		}
		out, err := rill.SetMode(ctx, root, mode)
		if err != nil {
			return failWithOutput(opts, cfg, err, out)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"mode": mode, "output": strings.TrimSpace(out)})
		}
		fmt.Fprint(opts.Out, out)
		return 0
	case "verify", "diagnose", "timeline":
		root := rillRoot(cfg, rest)
		out, err := rill.Manager(ctx, root, sub)
		if err != nil {
			return failWithOutput(opts, cfg, err, out)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"action": sub, "output": strings.TrimSpace(out)})
		}
		fmt.Fprint(opts.Out, out)
		return 0
	case "rillml":
		root := rillRoot(cfg, rest)
		action := positionalArg("rill rillml", rest)
		if action == "" {
			return usage(opts, cfg.lang, "help")
		}
		out, err := rill.RillML(ctx, root, action)
		if err != nil {
			return failWithOutput(opts, cfg, err, string(out))
		}
		if cfg.json {
			var parsed any
			if json.Unmarshal(out, &parsed) == nil {
				return writeJSON(opts, parsed)
			}
			return writeJSON(opts, map[string]any{"action": action, "output": strings.TrimSpace(string(out))})
		}
		fmt.Fprint(opts.Out, string(out))
		return 0
	default:
		return usage(opts, cfg.lang, "help")
	}
}

func rillRoot(cfg config, args []string) string {
	if root := flagValue(args, "--sandbox"); root != "" {
		return root
	}
	return cfg.root
}

func positionalArg(key string, args []string) string {
	spec := commandFlags[key]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, "-") {
			name, _, inline, _ := splitFlagToken(a)
			if takes, _ := spec.allowed(name); takes && !inline && i+1 < len(args) {
				i++
			}
			continue
		}
		return a
	}
	return ""
}

func failWithOutput(opts Options, cfg config, err error, out string) int {
	if strings.TrimSpace(out) != "" {
		fmt.Fprint(opts.Err, out)
		if !strings.HasSuffix(out, "\n") {
			fmt.Fprintln(opts.Err)
		}
	}
	return fail(opts, cfg, err)
}
