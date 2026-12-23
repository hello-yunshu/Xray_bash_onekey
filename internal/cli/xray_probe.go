package cli

import (
	"context"
	"fmt"
	"strconv"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func xrayTargetProbe(ctx context.Context, opts Options, cfg config, args []string) int {
	cfg.json = cfg.json || hasFlag(args, "--json")
	host := flagValue(args, "--host")
	if host == "" {
		return usage(opts, cfg.lang, "cli.help.xray")
	}
	port := 443
	if raw := flagValue(args, "--port"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 65535 {
			return usage(opts, cfg.lang, "cli.help.xray")
		}
		port = parsed
	}
	report, err := xraycfg.ProbeCamouflage(ctx, host, port)
	if err != nil {
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "host=%s port=%d tool=%s tls13=%t x25519=%t http2=%t redirect=%t degraded=%s\n",
		report.Host, report.Port, report.Tool, report.TLS13, report.X25519, report.HTTP2, report.Redirect, report.Degraded)
	return 0
}
