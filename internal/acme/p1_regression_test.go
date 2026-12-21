package acme

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIssueRefusesUnmarkedExistingAndUserManaged(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "xray.crt")
	key := filepath.Join(dir, "xray.key")
	if err := os.WriteFile(cert, []byte("CERT"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		DirectoryURL: StagingDirectory, Domain: "example.com", Webroot: dir,
		CertFile: cert, KeyFile: key,
	}
	if _, err := Issue(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "ownership marker") {
		t.Fatalf("unmarked existing cert not protected: %v", err)
	}
	if err := MarkUserManaged(cert); err != nil {
		t.Fatal(err)
	}
	if _, err := Issue(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "user-managed") {
		t.Fatalf("user-managed cert not protected: %v", err)
	}
	if !IsUserManaged(cert) || HasManagedOwnership(cert) {
		t.Fatal("ownership marker state inconsistent")
	}
	// AdoptManaged records native ownership and clears user-managed.
	if err := AdoptManaged(cert, key, ""); err != nil {
		t.Fatal(err)
	}
	if IsUserManaged(cert) || !HasManagedOwnership(cert) {
		t.Fatal("adopt did not flip ownership markers")
	}
}
