package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestIdentityRoundTripIsPrivateAndImportsLegacy(t *testing.T) {
	root := t.TempDir()
	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, IdentityFile)); !os.IsNotExist(err) {
		t.Fatalf("identity should start absent: %v", err)
	}
	id, err := LoadIdentity(paths)
	if err != nil {
		t.Fatal(err)
	}
	id.IDC = "mapping-1"
	id.SetRealityClient("11111111-1111-4111-8111-111111111111", RealityClient{ShortIDs: "0123456789abcdef", SpiderXPath: "/assets/a.css"})
	if err := SaveIdentity(paths, id); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, IdentityFile)
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("identity mode=%o, want 600", st.Mode().Perm())
	}
	got, err := LoadIdentity(paths)
	if err != nil {
		t.Fatal(err)
	}
	if got.IDC != "mapping-1" || got.RealityClients["11111111-1111-4111-8111-111111111111"].ShortIDs != "0123456789abcdef" {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if _, ok := got.DeleteRealityClient("11111111-1111-4111-8111-111111111111"); !ok {
		t.Fatal("delete missed entry")
	}
	if err := SaveIdentity(paths, got); err != nil {
		t.Fatal(err)
	}
	if got.RealityClients != nil {
		t.Fatalf("empty map should be dropped: %+v", got.RealityClients)
	}

	// Legacy install_config import preserves per-user reality_clients and idc.
	legacyRoot := t.TempDir()
	legacyPaths, err := host.NewPaths(legacyRoot)
	if err != nil {
		t.Fatal(err)
	}
	legacyCfg := filepath.Join(legacyRoot, legacyPaths.LegacyConfig())
	if err := os.MkdirAll(filepath.Dir(legacyCfg), 0o750); err != nil {
		t.Fatal(err)
	}
	body := `{"idc":"legacy-idc","id":"22222222-2222-4222-8222-222222222222","spiderx_path":"/docs/x/","reality_clients":{"22222222-2222-4222-8222-222222222222":{"shortIds":"0011223344556677","spiderx_path":"/docs/x/"},"33333333-3333-4333-8333-333333333333":{"shortIds":"8899aabbccddeeff","spiderx_path":"/static/y.js"}}}`
	if err := os.WriteFile(legacyCfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	imported := ImportLegacyIdentity(legacyPaths, Identity{SchemaVersion: 1, RealityClients: map[string]RealityClient{}})
	if imported.IDC != "legacy-idc" || len(imported.RealityClients) != 2 {
		t.Fatalf("legacy import lost data: %+v", imported)
	}
	if imported.RealityClients["33333333-3333-4333-8333-333333333333"].SpiderXPath != "/static/y.js" {
		t.Fatalf("legacy per-user spiderX lost: %+v", imported)
	}
}
