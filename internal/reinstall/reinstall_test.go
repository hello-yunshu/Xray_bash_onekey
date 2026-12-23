package reinstall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seedRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mk := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mk("etc/idleleo/conf/xray/config.json", `{"inbounds":[{"settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"a@x"}]}}]}`)
	mk("etc/idleleo/conf/xray/install_config.json", `{"mode":"reality","host":"a.example","balanceRole":"primary","unknown":1}`)
	mk("etc/idleleo/conf/xray/identity.json", `{"id":"identity-1"}`)
	mk("etc/nginx/conf.d/site.conf", "server { listen 443 ssl; }\n")
	mk("etc/systemd/system/xray.service", "[Service]\n")
	return root
}

func TestBackupVerifyRestore(t *testing.T) {
	root := seedRoot(t)
	rep, err := CreateBackup(root)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if rep.Files == 0 || rep.ConfigHash == "" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if err := VerifyBackup(rep.Dir); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Mutate live files, then restore.
	if err := os.WriteFile(filepath.Join(root, "etc/idleleo/conf/xray/install_config.json"), []byte(`{"mode":"none"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "etc/nginx/conf.d/site.conf")); err != nil {
		t.Fatal(err)
	}
	if err := Restore(root, rep.Dir); err != nil {
		t.Fatalf("restore: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(root, "etc/idleleo/conf/xray/install_config.json"))
	if !strings.Contains(string(raw), `"mode":"reality"`) {
		t.Fatalf("install config not restored: %s", raw)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/nginx/conf.d/site.conf")); err != nil {
		t.Fatalf("nginx conf not restored: %v", err)
	}
}

func TestVerifyBackupDetectsTamper(t *testing.T) {
	root := seedRoot(t)
	rep, err := CreateBackup(root)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(rep.Dir, "files/etc/nginx/conf.d/site.conf")
	if err := os.WriteFile(p, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBackup(rep.Dir); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch, got %v", err)
	}
}

func TestValidateDeployUsesRunnerAndFailsClosed(t *testing.T) {
	root := seedRoot(t)
	// Add xray binary marker and config so the runner is invoked.
	_ = os.MkdirAll(filepath.Join(root, "usr/local/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/local/bin/xray"), []byte("#!/bin/sh\n"), 0o755)
	calls := []string{}
	runner := func(r, name string, args ...string) (int, string) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return 0, "ok"
	}
	rep, err := ValidateDeploy(root, runner)
	if err != nil || !rep.OK {
		t.Fatalf("validate: %+v err=%v", rep, err)
	}
	if len(calls) != 1 || !strings.Contains(calls[0], "run -test -config") {
		t.Fatalf("unexpected calls: %v", calls)
	}
	failRunner := func(r, name string, args ...string) (int, string) { return 1, "bad config" }
	rep, _ = ValidateDeploy(root, failRunner)
	if rep.OK {
		t.Fatal("failing command must fail validation")
	}
}

func TestPreservationDetectsUUIDLossAndKeepsHost(t *testing.T) {
	root := seedRoot(t)
	before, err := Capture(root)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyPreservation(root, before)
	if err != nil || !rep.OK {
		t.Fatalf("expected preserved: %+v err=%v", rep, err)
	}
	// Drop the user and alter host.
	_ = os.WriteFile(filepath.Join(root, "etc/idleleo/conf/xray/config.json"), []byte(`{"inbounds":[{"settings":{"clients":[]}}]}`), 0o600)
	_ = os.WriteFile(filepath.Join(root, "etc/idleleo/conf/xray/install_config.json"), []byte(`{"mode":"reality","host":"changed.example","balanceRole":"primary"}`), 0o600)
	rep, err = VerifyPreservation(root, before)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK || len(rep.MissingUUIDs) != 1 || rep.Reason == "" {
		t.Fatalf("expected preservation failure: %+v", rep)
	}
}

func TestEditMenuMergesPreservesUnknownAndAtomic(t *testing.T) {
	root := seedRoot(t)
	in, err := LoadInputs(root)
	if err != nil {
		t.Fatal(err)
	}
	if in.Mode != "reality" || in.Host != "a.example" || in.BalanceRole != "primary" {
		t.Fatalf("unexpected inputs: %+v", in)
	}
	in, err = ParseSet(in, []string{"listen=0.0.0.0", "transport=ws"})
	if err != nil {
		t.Fatal(err)
	}
	path, changed, err := ApplyEdit(root, in)
	if err != nil || !changed {
		t.Fatalf("apply: changed=%v err=%v", changed, err)
	}
	raw, _ := os.ReadFile(path)
	text := string(raw)
	if !strings.Contains(text, `"listen": "0.0.0.0"`) || !strings.Contains(text, `"transport": "ws"`) || !strings.Contains(text, `"unknown": 1`) {
		t.Fatalf("merged doc wrong: %s", text)
	}
	if _, err := os.Stat(path + ".reinstall.tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
	_, changed, err = ApplyEdit(root, in)
	if err != nil || changed {
		t.Fatalf("second apply should be no-op: changed=%v err=%v", changed, err)
	}
}

func TestRollbackOnReturnRestoresAfterFailure(t *testing.T) {
	root := seedRoot(t)
	rep, err := CreateBackup(root)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "etc/idleleo/conf/xray/install_config.json"), []byte(`{"mode":"broken"}`), 0o600)
	if err := RollbackOnReturn(root, rep.Dir, "validation failed"); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(root, "etc/idleleo/conf/xray/install_config.json"))
	if !strings.Contains(string(raw), `"mode":"reality"`) {
		t.Fatalf("rollback did not restore config: %s", raw)
	}
	state, err := ReadState(rep.Dir)
	if err != nil || state["schemaVersion"] == nil {
		t.Fatalf("pre_reinstall_state unreadable: %v %v", state, err)
	}
}
