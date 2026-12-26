package deploy

import (
	"os"
	"testing"
)

// TestMain keeps shared-host port occupancy from changing fixture outcomes:
// the deploy tests exercise edit transactions, not the host's port table.
func TestMain(m *testing.M) {
	editPortAvailable = func(string, int) bool { return true }
	os.Exit(m.Run())
}
