package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoverCleansLeftoverRestoreStages(t *testing.T) {
	root := seedRoot(t)

	stage := filepath.Join(root, "var/tmp", "restore-abc123")
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "var/tmp", "restore-other")
	if err := os.MkdirAll(other, 0o750); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(root, "var/tmp", "pre-backup")
	if err := os.MkdirAll(keep, 0o750); err != nil {
		t.Fatal(err)
	}

	rec := restoreRecord{
		SchemaVersion: 1,
		ID:            "abc123",
		State:         RestoreStateCommitted,
		Root:          root,
	}
	if err := saveRestoreRecord(root, &rec); err != nil {
		t.Fatal(err)
	}

	rep, err := Recover(context.Background(), root, RecoverOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Converged {
		t.Fatalf("committed journal should converge: %+v", rep)
	}
	for _, leftover := range []string{"restore-abc123", "restore-other"} {
		if _, err := os.Stat(filepath.Join(root, "var/tmp", leftover)); !os.IsNotExist(err) {
			t.Errorf("leftover stage %s was not removed", leftover)
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("non-restore temp dir was removed: %v", err)
	}
}

func TestRecoverDryRunReportsLeftoverStagesWithoutRemoving(t *testing.T) {
	root := seedRoot(t)
	stage := filepath.Join(root, "var/tmp", "restore-xyz")
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	rec := restoreRecord{SchemaVersion: 1, ID: "xyz", State: RestoreStateCommitted, Root: root}
	if err := saveRestoreRecord(root, &rec); err != nil {
		t.Fatal(err)
	}

	rep, err := Recover(context.Background(), root, RecoverOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stage); err != nil {
		t.Errorf("dry-run must not remove the stage: %v", err)
	}
	found := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "restore-xyz") {
			found = true
		}
	}
	if !found {
		t.Errorf("dry-run report did not list the leftover stage: %+v", rep.Warnings)
	}
}
