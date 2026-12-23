package cli

import (
	"context"
	"fmt"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
)

// xrayTLS changes the managed Nginx TLS version. It replaces Bash's
// interactive `-tls` entry: no sed-in-place without a rollback.
func xrayTLS(ctx context.Context, opts Options, cfg config, args []string) int {
	version := flagValue(args, "--version")
	if version == "" {
		// Bash -tls opens the TLS menu showing the current choice.
		rep, err := deploy.InspectTLS(cfg.root)
		cfg.json = cfg.json || hasFlag(args, "--json")
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, rep)
		}
		fmt.Fprintf(opts.Out, "mode=%s version=%s file=%s\n", rep.Mode, rep.Version, rep.File)
		for _, w := range rep.Warnings {
			fmt.Fprintf(opts.Out, "warning=%s\n", w)
		}
		return 0
	}
	if version != deploy.TLSVersion13 && version != deploy.TLSVersion12Plus {
		// Unsupported value: print the TLS command's own usage.
		printCommandHelp(opts, cfg.lang, "xray tls", args)
		return 2
	}
	rep, err := deploy.SetTLSVersion(ctx, deploy.TLSSpec{
		Root:                 cfg.root,
		AllowContainerWrites: hasFlag(args, "--container"),
		Version:              version,
	})
	cfg.json = cfg.json || hasFlag(args, "--json")
	if err != nil {
		if cfg.json {
			_ = writeJSONNoExit(opts.Out, rep)
		}
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, rep)
	}
	fmt.Fprintf(opts.Out, "mode=%s version=%s changed=%t file=%s reloaded=%t\n",
		rep.Mode, rep.Version, rep.Changed, rep.File, rep.Reloaded)
	for _, w := range rep.Warnings {
		fmt.Fprintf(opts.Out, "warning=%s\n", w)
	}
	return 0
}
