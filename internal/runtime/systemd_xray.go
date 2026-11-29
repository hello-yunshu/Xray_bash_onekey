package runtime

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// SystemdXrayService is the menu-safe service adapter for an already active,
// manager-owned Xray unit. Unit and command arguments are fixed here; callers
// cannot supply an executable, unit name, shell fragment, or arbitrary args.
type SystemdXrayService struct {
	run func(context.Context, host.ExecSpec) (host.ExecResult, error)
}

// NewSystemdXrayService returns the fixed Xray systemd adapter. host.Run uses
// the manager's fixed PATH and never consults the caller's PATH.
func NewSystemdXrayService() SystemdXrayService {
	return SystemdXrayService{run: host.Run}
}

// Description returns the fixed service target without an executable path.
func (SystemdXrayService) Description() string { return "systemd:xray" }

// RequireActive prevents a menu mutation from starting a service that an
// administrator intentionally left stopped. The transaction still restarts
// the unit after committing the validated config.
func (s SystemdXrayService) RequireActive(ctx context.Context) error {
	res, err := s.execute(ctx, "is-active", "--quiet", "xray")
	if err != nil {
		return &ServiceError{ExitCode: -1, Output: "inspect xray service: " + err.Error()}
	}
	if res.ExitCode != 0 {
		state := strings.TrimSpace(res.Stdout)
		if state == "" {
			state = "not active"
		}
		return &ServiceError{ExitCode: res.ExitCode, Output: "xray service must already be active: " + state}
	}
	return nil
}

// Apply restarts the fixed xray unit and verifies systemd reports it active.
func (s SystemdXrayService) Apply(ctx context.Context) error {
	if err := s.RequireActive(ctx); err != nil {
		return err
	}
	res, err := s.execute(ctx, "restart", "xray")
	if err != nil {
		return &ServiceError{ExitCode: -1, Output: "restart xray service: " + err.Error()}
	}
	if res.ExitCode != 0 {
		return &ServiceError{ExitCode: res.ExitCode, Output: "restart xray service failed: " + firstNonEmpty(res.Stderr, res.Stdout)}
	}
	active, err := s.execute(ctx, "is-active", "--quiet", "xray")
	if err != nil {
		return &ServiceError{ExitCode: -1, Output: "verify xray service: " + err.Error()}
	}
	if active.ExitCode != 0 {
		return &ServiceError{ExitCode: active.ExitCode, Output: "xray service is not active after restart: " + firstNonEmpty(active.Stdout, active.Stderr)}
	}
	return nil
}

func (s SystemdXrayService) execute(ctx context.Context, args ...string) (host.ExecResult, error) {
	runner := s.run
	if runner == nil {
		runner = host.Run
	}
	res, err := runner(ctx, host.ExecSpec{Path: "systemctl", Args: args, Timeout: 60 * time.Second})
	if err != nil {
		return res, fmt.Errorf("systemctl: %w", err)
	}
	return res, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return "no diagnostic output"
}
