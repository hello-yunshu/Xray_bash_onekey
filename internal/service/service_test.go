package service

import (
	"context"
	"errors"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestApplyAcceptsEnableDisable(t *testing.T) {
	original := serviceExec
	defer func() { serviceExec = original }()

	wantArgs := []string{}
	serviceExec = func(ctx context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		wantArgs = spec.Args
		return host.ExecResult{ExitCode: 0, Stdout: "enabled"}, nil
	}

	for _, action := range []Action{ActionEnable, ActionDisable} {
		rep, err := Apply(context.Background(), "/", action, "xray")
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if rep.Systemctl != "systemctl "+string(action)+" xray.service" {
			t.Errorf("systemctl line = %q", rep.Systemctl)
		}
		if len(wantArgs) != 2 || wantArgs[0] != string(action) {
			t.Errorf("systemctl args = %v", wantArgs)
		}
	}
}

func TestApplyRejectsSandboxRootAndUnsupportedAction(t *testing.T) {
	if _, err := Apply(context.Background(), t.TempDir(), ActionStart, "xray"); !errors.Is(err, ErrRealRootOnly) {
		t.Fatalf("sandbox root should be refused: %v", err)
	}
	if _, err := Apply(context.Background(), "/", Action("frobnicate"), "xray"); err == nil {
		t.Fatal("unsupported action accepted")
	}
}
