package legacybridge

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestGuardFaultInjectionAllowsOnlySandbox(t *testing.T) {
	if err := guardFaultInjection("/", "disk-full"); err == nil {
		t.Fatal("real root accepted a fault injection")
	}
	if err := guardFaultInjection("/tmp/sandbox", "disk-full"); err != nil {
		t.Fatalf("sandbox rejected fault injection: %v", err)
	}
	if err := guardFaultInjection("/", ""); err != nil {
		t.Fatalf("empty fault should be allowed on any root: %v", err)
	}
}

func TestBuildMetadataPreservesHostAndBalanceRole(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, legacyConfigRel), `{
  "role": "node",
  "port": 443,
  "host": "node.example.com",
  "target": "www.example.org:443",
  "serverNames": "www.example.org",
  "reality_balance_role": "primary",
  "redirect_port": 8080
}
`, 0o640)
	b, err := buildMetadata(Audit{
		Root: root, Role: "node", TLS: "Reality", Transport: "raw",
		RuntimeSHA256: strings.Repeat("a", 64), Port: 443, NginxRequired: true,
	})
	if err != nil {
		t.Fatalf("buildMetadata: %v", err)
	}
	var meta store.Metadata
	if err := json.Unmarshal(b, &meta); err != nil {
		t.Fatalf("metadata JSON: %v", err)
	}
	if meta.BalanceRole != "primary" {
		t.Fatalf("balanceRole = %q, want primary", meta.BalanceRole)
	}
	if meta.Install == nil || meta.Install.Host != "node.example.com" || meta.Install.RedirectPort != 8080 {
		t.Fatalf("install snapshot lost migrated fields: %+v", meta.Install)
	}
}

func TestPrepareRefusesUnfinishedPreparedTransaction(t *testing.T) {
	root := sandbox(t, "reality-direct")
	cand := elfCandidate(t)
	if _, _, err := Prepare(context.Background(), PrepareOptions{Root: root, AcknowledgeCustom: true, Candidate: cand}); err != nil {
		t.Fatalf("first prepare: %v", err)
	}
	_, _, err := Prepare(context.Background(), PrepareOptions{Root: root, AcknowledgeCustom: true, Candidate: cand})
	if err == nil {
		t.Fatal("prepare overwrote an unfinished PREPARED transaction")
	}
	if code := bridgeCode(t, err); code != 3 {
		t.Fatalf("prepare re-entry code = %d, want 3: %v", code, err)
	}
	if _, err := Recover(RecoverOptions{Root: root}); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if _, _, err := Prepare(context.Background(), PrepareOptions{Root: root, AcknowledgeCustom: true, Candidate: cand}); err != nil {
		t.Fatalf("prepare after recover: %v", err)
	}
}

func TestRollbackCleansStagedGoArtifacts(t *testing.T) {
	root := sandbox(t, "reality-direct")
	dir := t.TempDir()
	cand := elfCandidate(t)
	rec := stubBin(t, dir, "idleleo-recover")
	xray := stubBin(t, dir, "xray")
	nginx := stubBin(t, dir, "nginx")
	if _, _, err := Prepare(context.Background(), PrepareOptions{Root: root, AcknowledgeCustom: true, Candidate: cand, Recovery: rec}); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if _, err := Validate(context.Background(), ValidateOptions{Root: root, XrayBin: xray, NginxBin: nginx}); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if _, err := Activate(context.Background(), ActivateOptions{Root: root}); err != nil {
		t.Fatalf("activate: %v", err)
	}
	j, err := readJournal(root)
	if err != nil {
		t.Fatalf("journal: %v", err)
	}
	if state, _, err := rollbackWithActions(root, &j, true); err != nil || state != StateRolledBack {
		t.Fatalf("rollback state=%s err=%v", state, err)
	}
	for _, rel := range []string{installedRel, candidateRel, recoveryBinRel, metadataRel, snapshotRel} {
		if _, err := os.Lstat(filepath.Join(root, rel)); !os.IsNotExist(err) {
			t.Errorf("staged artifact %s survived rollback (err=%v)", rel, err)
		}
	}
}
