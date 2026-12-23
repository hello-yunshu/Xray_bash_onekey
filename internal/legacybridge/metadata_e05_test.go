package legacybridge

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestDeactivateArchivesIdentitySidecar(t *testing.T) {
	root := sandbox(t, "reality-direct")
	if _, err := ImportMetadata(ImportOptions{Root: root}); err != nil {
		t.Fatal(err)
	}

	identityPath := mustResolve(root, store.IdentityFile)
	if err := os.MkdirAll(filepath.Dir(identityPath), 0o750); err != nil {
		t.Fatal(err)
	}
	identityBody := `{"schemaVersion":1,"realityClients":{}}` + "\n"
	if err := os.WriteFile(identityPath, []byte(identityBody), 0o600); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "idleleo-export.json")
	if _, err := ExportMetadata(ExportOptions{Root: root, Out: out}); err != nil {
		t.Fatal(err)
	}
	rep, err := Deactivate(DeactivateOptions{Root: root, Export: out})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := os.Lstat(identityPath); !os.IsNotExist(err) {
		t.Fatalf("identity sidecar survived deactivation: %v", err)
	}
	identityArchive := filepath.Join(filepath.Dir(rep.MetadataArchive), "identity.deactivated.json")
	archived, err := os.ReadFile(identityArchive)
	if err != nil {
		t.Fatalf("archived identity sidecar missing: %v", err)
	}
	if string(archived) != identityBody {
		t.Fatalf("archived identity content = %q", archived)
	}
}
