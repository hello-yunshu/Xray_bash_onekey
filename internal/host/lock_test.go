package host

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateLockHoldsOnlyItsLiveFileAndPath(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "one", "idleleo-update.lock")
	otherPath := filepath.Join(dir, "two", "idleleo-update.lock")
	lock, err := AcquireUpdate(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !lock.Holds(lockPath) {
		t.Fatal("new lock does not report its own path as held")
	}
	if lock.Holds(otherPath) {
		t.Fatal("lock reports a different path as held")
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if lock.Holds(lockPath) {
		t.Fatal("lock reports a replaced path as held")
	}
	lock.Release()
	if lock.Holds(lockPath) {
		t.Fatal("released lock still reports held")
	}
}
