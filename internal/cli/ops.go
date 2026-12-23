package cli

import (
	"context"
	"fmt"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/ops"
)

// opsCommand prints a read-only operator summary.
func opsCommand(ctx context.Context, opts Options, cfg config, a *app.App, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	if args[0] == "system" {
		if len(args) > 1 {
			if rc, ok := checkFlags(opts, cfg, args[1:], "ops system"); ok && rc != 0 {
				return rc
			}
		}
		cfg.json = cfg.json || hasFlag(args[1:], "--json")
		info := deploy.DetectSystem(cfg.root)
		if cfg.json {
			return writeJSON(opts, info)
		}
		fmt.Fprintf(opts.Out, "system=%s version=%s family=%s major=%d kernel=%s arch=%s supported=%t supportedArch=%t\n",
			info.ID, info.VersionID, info.Family, info.Major, info.Kernel, info.Arch, info.Supported, info.SupportedArch)
		if info.Reason != "" {
			fmt.Fprintf(opts.Out, "reason=%s\n", info.Reason)
		}
		return 0
	}
	if args[0] != "summary" {
		return usage(opts, cfg.lang, "help")
	}
	if rc, ok := checkFlags(opts, cfg, args[1:], "ops summary"); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(args[1:], "--json")
	report, err := ops.Summary(ctx, a)
	if err != nil {
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprint(opts.Out, ops.Text(report))
	return 0
}
