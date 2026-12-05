package runtime

import (
	"context"
	"fmt"
	"strconv"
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
	state, err := s.inspect(ctx)
	if err != nil {
		return &ServiceError{ExitCode: -1, Output: "inspect xray service: " + err.Error()}
	}
	if !state.running() {
		return &ServiceError{ExitCode: 1, Output: "xray service must already be running: " + state.String()}
	}
	return nil
}

// Apply restarts the fixed xray unit and verifies systemd reports it active.
func (s SystemdXrayService) Apply(ctx context.Context) error {
	before, err := s.inspect(ctx)
	if err != nil {
		return &ServiceError{ExitCode: -1, Output: "inspect xray service: " + err.Error()}
	}
	if !before.running() {
		return &ServiceError{ExitCode: 1, Output: "xray service must already be running: " + before.String()}
	}
	res, err := s.execute(ctx, "restart", "xray")
	if err != nil {
		return &ServiceError{ExitCode: -1, Output: "restart xray service: " + err.Error()}
	}
	if res.ExitCode != 0 {
		return &ServiceError{ExitCode: res.ExitCode, Output: "restart xray service failed: " + firstNonEmpty(res.Stderr, res.Stdout)}
	}
	// A successful restart command can return while systemd still reports the
	// old main process. Require a new MainPID and three stable running samples
	// before the transaction is allowed to commit.
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	stablePID, stableCount := 0, 0
	var last systemdXrayState
	for {
		last, err = s.inspect(ctx)
		if err != nil {
			return &ServiceError{ExitCode: -1, Output: "verify xray service: " + err.Error()}
		}
		if last.running() && last.MainPID != before.MainPID {
			if stablePID == last.MainPID {
				stableCount++
			} else {
				stablePID, stableCount = last.MainPID, 1
			}
			if stableCount >= 3 {
				return nil
			}
		} else {
			stablePID, stableCount = 0, 0
		}
		select {
		case <-ctx.Done():
			return &ServiceError{ExitCode: -1, Output: "verify xray service: " + ctx.Err().Error()}
		case <-deadline.C:
			if last.running() && last.MainPID == before.MainPID {
				return &ServiceError{ExitCode: 1, Output: "xray service kept the previous process after restart: " + last.String()}
			}
			return &ServiceError{ExitCode: 1, Output: "xray service did not reach a stable running state after restart: " + last.String()}
		case <-ticker.C:
		}
	}
}

type systemdXrayState struct {
	ActiveState string
	SubState    string
	MainPID     int
}

func (s systemdXrayState) running() bool {
	return s.ActiveState == "active" && s.SubState == "running" && s.MainPID > 0
}

func (s systemdXrayState) String() string {
	return fmt.Sprintf("%s/%s pid=%d", s.ActiveState, s.SubState, s.MainPID)
}

func (s SystemdXrayService) inspect(ctx context.Context) (systemdXrayState, error) {
	res, err := s.execute(ctx, "show", "--property=ActiveState", "--property=SubState", "--property=MainPID", "xray")
	if err != nil {
		return systemdXrayState{}, err
	}
	if res.ExitCode != 0 {
		return systemdXrayState{}, fmt.Errorf("systemctl show exited %d: %s", res.ExitCode, firstNonEmpty(res.Stderr, res.Stdout))
	}
	values := make(map[string]string, 3)
	for _, line := range strings.Split(res.Stdout, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			values[key] = value
		}
	}
	active, activeOK := values["ActiveState"]
	sub, subOK := values["SubState"]
	mainPID, pidOK := values["MainPID"]
	if !activeOK || !subOK || !pidOK {
		return systemdXrayState{}, fmt.Errorf("unexpected systemctl state output: %s", strings.TrimSpace(res.Stdout))
	}
	pid, err := strconv.Atoi(mainPID)
	if err != nil || pid < 0 {
		return systemdXrayState{}, fmt.Errorf("invalid systemctl MainPID: %s", mainPID)
	}
	return systemdXrayState{ActiveState: active, SubState: sub, MainPID: pid}, nil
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
