package runtime

import (
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestSystemdXrayServiceRequiresActiveUnitBeforeMutation(t *testing.T) {
	var got [][]string
	service := SystemdXrayService{run: func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		got = append(got, append([]string{spec.Path}, spec.Args...))
		return host.ExecResult{ExitCode: 3, Stdout: "inactive\n"}, nil
	}}
	err := service.RequireActive(context.Background())
	if err == nil || !strings.Contains(err.Error(), "must already be active") {
		t.Fatalf("inactive xray preflight error = %v", err)
	}
	if len(got) != 1 || strings.Join(got[0], " ") != "systemctl is-active --quiet xray" {
		t.Fatalf("preflight command = %#v", got)
	}
}

func TestSystemdXrayServiceRestartsAndVerifiesOnlyFixedUnit(t *testing.T) {
	var got [][]string
	service := SystemdXrayService{run: func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		got = append(got, append([]string{spec.Path}, spec.Args...))
		return host.ExecResult{}, nil
	}}
	if err := service.Apply(context.Background()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	want := [][]string{
		{"systemctl", "is-active", "--quiet", "xray"},
		{"systemctl", "restart", "xray"},
		{"systemctl", "is-active", "--quiet", "xray"},
	}
	if len(got) != len(want) {
		t.Fatalf("commands = %#v", got)
	}
	for i := range want {
		if strings.Join(got[i], " ") != strings.Join(want[i], " ") {
			t.Errorf("command %d = %#v, want %#v", i, got[i], want[i])
		}
	}
}

func TestSystemdXrayServiceRejectsFailedRestart(t *testing.T) {
	service := SystemdXrayService{run: func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		if len(spec.Args) > 0 && spec.Args[0] == "restart" {
			return host.ExecResult{ExitCode: 1, Stderr: "unit failed"}, nil
		}
		if len(spec.Args) > 0 && spec.Args[0] == "is-active" {
			return host.ExecResult{}, nil
		}
		t.Fatalf("unexpected command: %#v", spec.Args)
		return host.ExecResult{}, nil
	}}
	err := service.Apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "restart xray service failed") {
		t.Fatalf("failed restart error = %v", err)
	}
}

func TestSystemdXrayServiceDescriptorSurvivesTransactionJournalRecovery(t *testing.T) {
	service, err := ServiceApplierFromDescription("systemd:xray")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := service.(SystemdXrayService); !ok {
		t.Fatalf("restored service type = %T, want SystemdXrayService", service)
	}
	if service.Description() != "systemd:xray" {
		t.Fatalf("restored descriptor = %q", service.Description())
	}
	legacy, err := ServiceApplierFromDescription("/usr/local/bin/idleleo-service-apply")
	if err != nil {
		t.Fatal(err)
	}
	command, ok := legacy.(CommandService)
	if !ok || command.Path != "/usr/local/bin/idleleo-service-apply" {
		t.Fatalf("legacy descriptor restored as %#v", legacy)
	}
}
