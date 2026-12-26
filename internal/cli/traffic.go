package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// Seams for tests; production invokes the real iftop binary and real package
// manager. Missing iftop is installed the same way Bash's ensure helper does,
// but only for a real root; sandbox roots never call a package manager.
var (
	trafficLookPath = exec.LookPath
	trafficRun      = func(ctx context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		return host.Run(ctx, spec)
	}
	trafficInstallPackage = defaultTrafficInstallPackage
	trafficGeteuid        = os.Geteuid
)

func defaultTrafficInstallPackage(ctx context.Context) error {
	candidates := []struct {
		name  string
		calls [][]string
	}{
		{"apt-get", [][]string{{"update"}, {"install", "-y", "iftop"}}},
		{"dnf", [][]string{{"install", "-y", "iftop"}}},
		{"yum", [][]string{{"install", "-y", "iftop"}}},
		{"apk", [][]string{{"add", "--no-cache", "iftop"}}},
		{"zypper", [][]string{{"--non-interactive", "install", "iftop"}}},
	}
	for _, candidate := range candidates {
		exe, err := exec.LookPath(candidate.name)
		if err != nil {
			continue
		}
		for _, args := range candidate.calls {
			res, runErr := host.Run(ctx, host.ExecSpec{
				Path: exe, Args: args, Timeout: 180 * time.Second,
			})
			if runErr != nil {
				return fmt.Errorf("%s %s: %w", candidate.name, strings.Join(args, " "), runErr)
			}
			if res.ExitCode != 0 {
				detail := strings.TrimSpace(res.Stderr)
				if detail == "" {
					detail = strings.TrimSpace(res.Stdout)
				}
				return fmt.Errorf("%s %s failed (exit %d): %s", candidate.name, strings.Join(args, " "), res.ExitCode, detail)
			}
		}
		return nil
	}
	return fmt.Errorf("no supported package manager found")
}

func ensureIftop(ctx context.Context, opts Options, cfg config, args []string) (string, int) {
	const hint = "install it first (Debian/Ubuntu: apt-get install -y iftop) then re-run `idleleo xray traffic`"
	bin, err := trafficLookPath("iftop")
	if err == nil {
		return bin, 0
	}
	if hasFlag(args, "--no-install-package") {
		fmt.Fprintf(opts.Err, "iftop is not installed; automatic installation is disabled by --no-install-package; %s\n", hint)
		return "", 2
	}
	if cfg.root != "/" || trafficGeteuid() != 0 {
		fmt.Fprintf(opts.Err, "iftop is not installed; package installation is only allowed for --root / as root (sandbox roots never call a package manager); %s\n", hint)
		return "", 2
	}
	fmt.Fprintln(opts.Err, "iftop is not installed; installing system package iftop...")
	if installErr := trafficInstallPackage(ctx); installErr != nil {
		fmt.Fprintf(opts.Err, "iftop installation failed: %v; %s\n", installErr, hint)
		return "", 1
	}
	bin, err = trafficLookPath("iftop")
	if err != nil {
		fmt.Fprintf(opts.Err, "iftop installation completed but the binary is still unavailable; %s\n", hint)
		return "", 2
	}
	return bin, 0
}

// xrayTraffic implements `xray traffic`: realtime per-port traffic through
// iftop, matching Bash's menu_information iftop view. Missing iftop is
// auto-installed only for a real root; --no-install-package opts out.
func xrayTraffic(ctx context.Context, opts Options, cfg config, args []string) int {
	bin, rc := ensureIftop(ctx, opts, cfg, args)
	if rc != 0 {
		return rc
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
