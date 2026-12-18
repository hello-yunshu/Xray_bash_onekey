package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeLegacyAccountFixture(t *testing.T, root string) LegacyAccountImport {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	keyPath := filepath.Join(root, "legacy", "account.key")
	caPath := filepath.Join(root, "legacy", "ca.conf")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(keyPEM)
	hash := base64.StdEncoding.EncodeToString(digest[:])
	if err := os.WriteFile(caPath, []byte("ACCOUNT_URL='https://pebble.test:14000/acme/acct/7'\nCA_KEY_HASH='"+hash+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return LegacyAccountImport{
		DirectoryURL: "https://pebble.test:14000/acme/directory?profile=staging",
		CAConfigFile: caPath,
		KeyFile:      keyPath,
		AccountKey:   filepath.Join(root, "go", "account.key"),
		StateFile:    filepath.Join(root, "go", "account.json"),
	}
}

func TestImportLegacyAccountPreservesECKeyAndKID(t *testing.T) {
	root := t.TempDir()
	in := writeLegacyAccountFixture(t, root)
	result, err := ImportLegacyAccountDetailed(in)
	if err != nil {
		t.Fatal(err)
	}
	if !result.AccountKeyCreated || !result.AccountStateCreated || result.AccountKeyIdentity == "" || result.AccountStateIdentity == "" || len(result.AccountKeySHA256) != 64 || len(result.AccountStateSHA256) != 64 {
		t.Fatalf("import result omitted created artifact identities: %#v", result)
	}
	gotKey, err := os.ReadFile(in.AccountKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotKey) != string(mustRead(t, in.KeyFile)) {
		t.Fatal("imported account key bytes differ from acme.sh source")
	}
	if got := readAccountURL(in.StateFile, in.DirectoryURL); got != "https://pebble.test:14000/acme/acct/7" {
		t.Fatalf("imported account URL = %q", got)
	}
	for _, path := range []string{in.AccountKey, in.StateFile} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", path, info.Mode().Perm())
		}
	}
	if err := ImportLegacyAccount(in); err != nil {
		t.Fatalf("identical import should be idempotent: %v", err)
	}
	rawState := string(mustRead(t, in.StateFile))
	if strings.Contains(rawState, "PRIVATE KEY") {
		t.Fatal("account state unexpectedly contains key material")
	}
	var state map[string]any
	if err := json.Unmarshal([]byte(rawState), &state); err != nil {
		t.Fatal(err)
	}
}

func TestImportLegacyAccountRejectsWrongKeyBindingAndAuthority(t *testing.T) {
	t.Run("wrong key hash", func(t *testing.T) {
		in := writeLegacyAccountFixture(t, t.TempDir())
		if err := os.WriteFile(in.CAConfigFile, []byte("ACCOUNT_URL='https://pebble.test:14000/acct/7'\nCA_KEY_HASH='wrong'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ImportLegacyAccount(in); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("wrong key binding error = %v", err)
		}
		assertNoImportedState(t, in)
	})
	t.Run("cross authority KID", func(t *testing.T) {
		in := writeLegacyAccountFixture(t, t.TempDir())
		ca := "ACCOUNT_URL='https://other.test:14000/acct/7'\nCA_KEY_HASH=" + strings.SplitN(string(mustRead(t, in.CAConfigFile)), "CA_KEY_HASH=", 2)[1]
		if err := os.WriteFile(in.CAConfigFile, []byte(ca), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ImportLegacyAccount(in); err == nil || !strings.Contains(err.Error(), "authority") {
			t.Fatalf("cross-authority KID error = %v", err)
		}
		assertNoImportedState(t, in)
	})
}

func TestImportLegacyAccountCleansKeyWhenStateDirectoryCannotBeWritten(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses Linux read-only /proc to fail the state write after key creation")
	}
	root := t.TempDir()
	in := writeLegacyAccountFixture(t, root)
	in.StateFile = filepath.Join("/proc", "idleleo-account-state-"+filepath.Base(root), "account.json")
	err := ImportLegacyAccount(in)
	if err == nil {
		t.Fatal("expected state-file creation to fail")
	}
	var importErr *LegacyAccountImportError
	if !errors.As(err, &importErr) || importErr.ResidualAccountKey || importErr.ResidualAccountState {
		t.Fatalf("failed import ownership details = %#v, err=%v", importErr, err)
	}
	if len(importErr.AccountKeySHA256) != 64 || importErr.AccountKeyIdentity == "" {
		t.Fatalf("import error omitted hex digest or inode identity: %#v", importErr)
	}
	if _, err := os.Lstat(in.AccountKey); !os.IsNotExist(err) {
		t.Fatalf("partial imported key remains after failed state write (err=%v)", err)
	}
}

func TestWritePrivateStateExclusiveDoesNotClaimExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.json")
	want := []byte("pre-existing account state")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	created, _, err := writePrivateStateExclusive(path, []byte("replacement"))
	if err == nil || created {
		t.Fatalf("write existing path created=%t err=%v", created, err)
	}
	if got := mustRead(t, path); string(got) != string(want) {
		t.Fatal("exclusive write changed pre-existing file")
	}
}

func TestImportCleanupRecordsEveryResidualArtifact(t *testing.T) {
	dir := t.TempDir()
	keyPath, statePath := filepath.Join(dir, "account.key"), filepath.Join(dir, "account.json")
	key, state := []byte("key bytes"), []byte("state bytes")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, state, 0o600); err != nil {
		t.Fatal(err)
	}
	keyID, err := FileIdentity(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	stateID, err := FileIdentity(statePath)
	if err != nil {
		t.Fatal(err)
	}
	keyResidual, stateResidual, cleanupErr := removeOwnedImportArtifacts(keyPath, statePath, true, true, sha256Hex([]byte("wrong key")), sha256Hex([]byte("wrong state")), keyID, stateID)
	if cleanupErr == nil || !keyResidual || !stateResidual {
		t.Fatalf("cleanup residual flags key=%t state=%t err=%v", keyResidual, stateResidual, cleanupErr)
	}
	if got := mustRead(t, keyPath); string(got) != string(key) {
		t.Fatal("cleanup changed key when its expected digest did not match")
	}
	if got := mustRead(t, statePath); string(got) != string(state) {
		t.Fatal("cleanup changed state when its expected digest did not match")
	}
}

func assertNoImportedState(t *testing.T, in LegacyAccountImport) {
	t.Helper()
	for _, p := range []string{in.AccountKey, in.StateFile} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("failed import left %s behind (err=%v)", p, err)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
