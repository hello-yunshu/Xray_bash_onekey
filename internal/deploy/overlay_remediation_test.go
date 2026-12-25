package deploy

import (
	"context"
	"errors"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestEditRollbackStatusDistinguishesRestoredAndFailedRollback(t *testing.T) {
	root, _, _ := editSandbox(t)
	port := tempEditPort(t)
	stubXrayTest(t, func(context.Context, string, string, []string) error { return nil })

	// A successful rollback keeps (attempted=true, restored=true), so the CLI
	// maps the original cause (here: service failure -> exit 1, not exit 10).
	// The first restart is the candidate and fails; the rollback restart of the
	// old config must succeed.
	serviceCalls := 0
	stubEditService(t, func(context.Context, ...string) error {
		serviceCalls++
		if serviceCalls == 1 {
			return errors.New("service restart refused")
		}
		return nil
	})
	oldChown := chownFile
	t.Cleanup(func() { chownFile = oldChown })
	chownFile = func(string, int, int) error { return nil }
	_, err := EditConfig(context.Background(), EditSpec{
		Root: root, Request: xraycfg.EditRequest{Port: port}, NoRestart: false,
	})
	if err == nil {
		t.Fatal("service failure did not fail the edit")
	}
	if attempted, restored := EditRollbackStatus(err); !attempted || !restored {
		t.Fatalf("successful rollback classified attempted=%t restored=%t (err=%v)", attempted, restored, err)
	}

	// Make the rollback itself fail after the candidate write: the original
	// write chown succeeds, the rollback chown fails. The CLI must then report
	// attempted=true, restored=false and exit 10.
	root2, _, _ := editSandbox(t)
	port2 := tempEditPort(t)
	stubXrayTest(t, func(context.Context, string, string, []string) error { return nil })
	serviceCalls2 := 0
	stubEditService(t, func(context.Context, ...string) error {
		serviceCalls2++
		if serviceCalls2 == 1 {
			return errors.New("service restart refused")
		}
		return nil
	})
	calls := 0
	chownFile = func(string, int, int) error {
		calls++
		if calls == 1 {
			return nil // candidate write
		}
		return errors.New("simulated chown failure during rollback")
	}
	_, err = EditConfig(context.Background(), EditSpec{
		Root: root2, Request: xraycfg.EditRequest{Port: port2}, NoRestart: false,
	})
	if err == nil {
		t.Fatal("service failure with broken rollback did not fail the edit")
	}
	if attempted, restored := EditRollbackStatus(err); !attempted || restored {
		t.Fatalf("failed rollback classified attempted=%t restored=%t (err=%v)", attempted, restored, err)
	}
	if calls < 2 {
		t.Fatalf("rollback path was not exercised: chown calls=%d", calls)
	}
}
