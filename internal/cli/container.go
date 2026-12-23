package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/container"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

// containerCommand activates the managed services without assuming systemd.
func containerCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	sub, rest := args[0], args[1:]
	if rc, ok := checkFlags(opts, cfg, rest, "container "+sub); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(rest, "--json")
	spec := container.Spec{
		Root:                 cfg.root,
		AllowContainerWrites: hasFlag(rest, "--container"),
		DryRun:               hasFlag(rest, "--dry-run"),
	}
	switch sub {
	case "status":
		report, err := container.Status(cfg.root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, report)
		}
		printContainerStatus(opts, report.Root, string(report.Mode), report.InContainer, report.Xray, report.Nginx, report.Warnings)
		return 0
	case "up":
		report, err := container.Up(ctx, spec)
		if err != nil {
			if cfg.json {
				_ = writeJSONNoExit(opts.Out, report)
			}
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, report)
		}
		fmt.Fprintf(opts.Out, "mode=%s started=%v skipped=%v\n", report.Mode, report.Started, report.Skipped)
		for _, w := range report.Warnings {
			fmt.Fprintf(opts.Out, "warning=%s\n", w)
		}
		return 0
	case "supervise":
		return containerSupervise(ctx, opts, cfg, spec)
	case "down":
		report, err := container.Down(ctx, spec)
		if err != nil {
			if cfg.json {
				_ = writeJSONNoExit(opts.Out, report)
			}
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, report)
		}
		fmt.Fprintf(opts.Out, "mode=%s stopped=%v\n", report.Mode, report.Stopped)
		for _, w := range report.Warnings {
			fmt.Fprintf(opts.Out, "warning=%s\n", w)
		}
		return 0
	default:
		return usage(opts, cfg.lang, "help")
	}
}

func printContainerStatus(opts Options, root, mode string, inContainer bool, xray, nginx container.ServiceState, warnings []string) {
	fmt.Fprintf(opts.Out, "root=%s inContainer=%t mode=%s\n", root, inContainer, mode)
	for _, svc := range []struct {
		name string
		st   container.ServiceState
	}{{"xray", xray}, {"nginx", nginx}} {
		fmt.Fprintf(opts.Out, "%s: required=%t config=%t pid=%d alive=%t source=%s\n",
			svc.name, svc.st.Required, svc.st.Config, svc.st.Pid, svc.st.Alive, svc.st.Source)
	}
	for _, w := range warnings {
		fmt.Fprintf(opts.Out, "warning=%s\n", w)
	}
}

// containerSupervise is the Go-native container PID 1 supervisor. It replaces
// the legacy Bash menu/watchdog entrypoint: bring managed services up, poll
// their liveness, converge drifted services back up, and stop cleanly on
// SIGTERM/SIGINT.
func containerSupervise(ctx context.Context, opts Options, cfg config, spec container.Spec) int {
	if !spec.AllowContainerWrites {
		return usage(opts, cfg.lang, "help")
	}
	up := func() int {
		rep, err := container.Up(ctx, spec)
		if err != nil {
			var se *store.Error
			if errors.As(err, &se) && se.Kind == store.KindNotFound {
				fmt.Fprintf(opts.Err, "container supervisor: no managed configuration installed: %v\n", err)
				return 0
			}
			fmt.Fprintf(opts.Err, "container up failed: %v\n", err)
			return 1
		}
		for _, w := range rep.Warnings {
			fmt.Fprintf(opts.Err, "warning=%s\n", w)
		}
		return 0
	}
	if rc := up(); rc != 0 {
		return rc
	}
	fmt.Fprintln(opts.Err, "container supervisor: services started")
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(opts.Err, "container supervisor: stopping services")
			if _, err := container.Down(context.Background(), spec); err != nil {
				fmt.Fprintf(opts.Err, "container down failed: %v\n", err)
				return 1
			}
			fmt.Fprintln(opts.Err, "container supervisor: services stopped")
			return 0
		case <-ticker.C:
			rep, err := container.Status(spec.Root)
			if err != nil {
				continue
			}
			drifted := false
			for _, svc := range []container.ServiceState{rep.Xray, rep.Nginx} {
				if svc.Required && svc.Config && !svc.Alive {
					drifted = true
				}
			}
			if drifted {
				fmt.Fprintln(opts.Err, "container supervisor: restarting drifted services")
				if _, err := container.Up(ctx, spec); err != nil {
					fmt.Fprintf(opts.Err, "container converge failed: %v\n", err)
				}
			}
		}
	}
}
