package legacybridge

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestDeactivateRestoresRuntimeConfigOwnerAndMode(t *testing.T) {
	root := sandbox(t, "reality-direct")
	dir := t.TempDir()
	cand := elfCandidate(t)
	rec := stubBin(t, dir, "idleleo-recover")
	xray := stubBin(t, dir, "xray")
	nginx := stubBin(t, dir, "nginx")
	runtime := filepath.Join(root, filepath.FromSlash(runtimeConfigRel))

	var wantUID, wantGID int
	ownerTest := false
	if os.Geteuid() == 0 {
		if nobody, err := user.Lookup("nobody"); err == nil {
			uid, _ := strconv.Atoi(nobody.Uid)
			gid, _ := strconv.Atoi(nobody.Gid)
			if uid > 0 && gid >= 0 {
				if err := os.Chown(runtime, uid, gid); err == nil {
					wantUID, wantGID, ownerTest = uid, gid, true
				}
			}
		}
	}
	before, err := os.Stat(runtime)
	if err != nil {
		t.Fatal(err)
	}
	wantMode := before.Mode().Perm()
	damagedMode := os.FileMode(0o600)
	if wantMode == damagedMode {
		damagedMode = 0o640
	}

	if _, _, err := Prepare(context.Background(), PrepareOptions{Root: root, AcknowledgeCustom: true, Candidate: cand, Recovery: rec}); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(context.Background(), ValidateOptions{Root: root, XrayBin: xray, NginxBin: nginx}); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(context.Background(), ActivateOptions{Root: root}); err != nil {
		t.Fatal(err)
	}

	// Simulate a restore that replaced the config as root:root 0600.
	if ownerTest {
		if err := os.Chown(runtime, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(runtime, damagedMode); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "idleleo-export.json")
	if _, err := ExportMetadata(ExportOptions{Root: root, Out: out}); err != nil {
		t.Fatal(err)
	}
	if _, err := Deactivate(DeactivateOptions{Root: root, Export: out}); err != nil {
		t.Fatal(err)
	}

	after, err := os.Stat(runtime)
	if err != nil {
		t.Fatal(err)
	}
	if got := after.Mode().Perm(); got != wantMode {
		t.Fatalf("runtime config mode after deactivate=%04o, want %04o", got, wantMode)
	}
	if ownerTest {
		st, ok := after.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatal("stat lacks ownership details")
		}
		if int(st.Uid) != wantUID || int(st.Gid) != wantGID {
			t.Fatalf("runtime config owner after deactivate=%d:%d, want %d:%d", st.Uid, st.Gid, wantUID, wantGID)
		}
	}
}
