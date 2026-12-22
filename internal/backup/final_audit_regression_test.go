package backup

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRestoreRejectsCrossArchitectureUnlessExplicit(t *testing.T) {
	otherArch := "arm64"
	if runtime.GOARCH == "arm64" {
		otherArch = "amd64"
	}
	root := seedRoot(t)
	archive := filepath.Join(t.TempDir(), "state.tar.gz")
	if _, err := Create(context.Background(), root, archive, CreateOptions{SourceArch: otherArch}); err != nil {
		t.Fatalf("create: %v", err)
	}
	_, err := Restore(context.Background(), root, archive, RestoreOptions{DryRun: true})
	if err == nil || !strings.Contains(err.Error(), "cross-architecture") {
		t.Fatalf("Restore without opt-in error = %v, want cross-architecture refusal", err)
	}
	rep, err := Restore(context.Background(), root, archive, RestoreOptions{DryRun: true, AllowCrossArch: true})
	if err != nil {
		t.Fatalf("Restore with explicit opt-in: %v", err)
	}
	if len(rep.Warnings) == 0 {
		t.Fatal("cross-architecture restore did not record a warning")
	}
}
