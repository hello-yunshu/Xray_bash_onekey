package deploy

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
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

// A restart failure during overlay apply must restore config/overlay/manifest/
// metadata and the old service, classified as attempted+restored so the CLI
// keeps the cause code rather than exit 10.
func TestApplyOverlayRestartFailureRestoresEverything(t *testing.T) {
	root, configPath, oldConfig := editSandbox(t)
	stubXrayTest(t, func(context.Context, string, string, []string) error { return nil })
	overlayDoc := []byte(`{"dns":{"servers":["8.8.8.8"]}}`)
	beforeConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	beforeMeta, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	restarts := 0
	stubEditService(t, func(_ context.Context, args ...string) error {
		if len(args) > 0 && args[0] == "restart" {
			restarts++
			if restarts == 1 {
				return errors.New("injected candidate restart failure")
			}
		}
		return nil
	})
	_, err = ApplyOverlay(context.Background(), ConfigApplySpec{
		Root: root, Overlay: overlayDoc, NoProbe: false, NoRestart: false,
	})
	if err == nil {
		t.Fatal("injected restart failure did not fail ApplyOverlay")
	}
	attempted, restored := EditRollbackStatus(err)
	if !attempted || !restored {
		t.Fatalf("restart failure rollback classified attempted=%t restored=%t (err=%v)", attempted, restored, err)
	}
	if restarts < 2 {
		t.Fatalf("rollback restart was not issued: restarts=%d", restarts)
	}
	afterConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterConfig, beforeConfig) || !bytes.Equal(afterConfig, oldConfig) {
		t.Fatalf("config was not restored after restart failure")
	}
	for _, rel := range []string{"etc/idleleo/conf/xray/overlay.json", "etc/idleleo/conf/xray/manifest.json"} {
		if _, statErr := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(statErr) {
			t.Fatalf("rollback left %s behind (err=%v)", rel, statErr)
		}
	}
	afterMeta, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterMeta, beforeMeta) {
		t.Fatalf("metadata changed after rollback:\nbefore=%s\nafter=%s", beforeMeta, afterMeta)
	}
}
