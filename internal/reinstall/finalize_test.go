package reinstall

import (
	"os"
	"testing"
)

func TestFinalizeWritesLastReinstallAtomically(t *testing.T) {
	root := seedRoot(t)
	path, err := Finalize(root, FinalizeReport{BackupDir: "backup", Validation: ValidationReport{OK: true}, Preservation: PreservationReport{OK: true}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || !containsAll(string(raw), "schemaVersion", "completedAt", "backupDir", "validation", "preservation") {
		t.Fatalf("last-reinstall.json missing fields: %s", raw)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary finalize file left behind")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("finalize file mode = %o, want 600", info.Mode().Perm())
	}
}

func containsAll(s string, fields ...string) bool {
	for _, f := range fields {
		found := false
		for i := 0; i+len(f) <= len(s); i++ {
			if s[i:i+len(f)] == f {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
