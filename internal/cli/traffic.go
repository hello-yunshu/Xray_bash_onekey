package cli

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// Seams for tests; production invokes the real iftop binary.
var (
	trafficLookPath = exec.LookPath
	trafficRun      = func(ctx context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		return host.Run(ctx, spec)
	}
)

// xrayTraffic implements `xray traffic`: realtime per-port traffic through
// iftop, matching Bash's menu_information iftop view. The Go manager never
// installs packages, so a missing iftop fails with an explicit hint.
func xrayTraffic(ctx context.Context, opts Options, cfg config, args []string) int {
	bin, err := trafficLookPath("iftop")
	if err != nil {
		fmt.Fprintln(opts.Err, "iftop is not installed; install it first (Debian/Ubuntu: apt-get install -y iftop) then re-run `idleleo xray traffic`")
		return 2
	}
	iftopArgs := []string{"-nNP"}
	if iface := flagValue(args, "--interface"); iface != "" {
		if iface == "-" || strings.ContainsAny(iface, " \t\r\n/") {
			return fail(opts, cfg, &change.UsageError{Msg: "--interface must name one network interface"})
		}
		iftopArgs = append(iftopArgs, "-i", iface)
	}
	if raw := flagValue(args, "--port"); raw != "" {
		port, convErr := strconv.Atoi(raw)
		if convErr != nil || port < 1 || port > 65535 {
			return fail(opts, cfg, &change.UsageError{Msg: "--port must be between 1 and 65535"})
		}
		iftopArgs = append(iftopArgs, "-f", fmt.Sprintf("tcp port %d", port))
	}
	duration := 0
	if raw := flagValue(args, "--duration"); raw != "" {
		seconds, convErr := strconv.Atoi(raw)
		if convErr != nil || seconds < 1 || seconds > 3600 {
			return fail(opts, cfg, &change.UsageError{Msg: "--duration must be between 1 and 3600 seconds"})
		}
		duration = seconds
		iftopArgs = append(iftopArgs, "-t")
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if duration > 0 {
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(duration)*time.Second)
		defer cancel()
	}
	res, runErr := trafficRun(runCtx, host.ExecSpec{Path: bin, Args: iftopArgs, Timeout: time.Duration(duration+5) * time.Second})
	if res.Stdout != "" {
		fmt.Fprint(opts.Out, res.Stdout)
	}
	if res.Stderr != "" {
		fmt.Fprint(opts.Err, res.Stderr)
	}
	if runErr != nil {
		if duration > 0 && runCtx.Err() == context.DeadlineExceeded {
			return 0
		}
		return fail(opts, cfg, runErr)
	}
	if res.ExitCode != 0 {
		return res.ExitCode
	}
	return 0
}
