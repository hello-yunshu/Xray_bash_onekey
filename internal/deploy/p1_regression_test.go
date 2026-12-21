package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/acme"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestMarkKeptCertificateCreatesUserManagedMarker(t *testing.T) {
	root := t.TempDir()
	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(root, xraycfg.DefaultCertFile)
	key := filepath.Join(root, xraycfg.DefaultKeyFile)
	if err := os.MkdirAll(filepath.Dir(cert), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, []byte("CERT"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	warning, err := markKeptCertificate(paths, InstallSpec{Mode: xraycfg.ModeTLS})
	if err != nil {
		t.Fatalf("mark kept cert: %v", err)
	}
	if warning == "" || !acme.IsUserManaged(cert) {
		t.Fatalf("custom cert not marked user-managed: warning=%q", warning)
	}
	// Second pass must be a no-op and must not warn again.
	if warning, err := markKeptCertificate(paths, InstallSpec{Mode: xraycfg.ModeTLS}); err != nil || warning != "" {
		t.Fatalf("second pass: warning=%q err=%v", warning, err)
	}
	// A manager-owned pair must never be re-marked user-managed.
	root2 := t.TempDir()
	paths2, _ := host.NewPaths(root2)
	cert2 := filepath.Join(root2, xraycfg.DefaultCertFile)
	key2 := filepath.Join(root2, xraycfg.DefaultKeyFile)
	_ = os.MkdirAll(filepath.Dir(cert2), 0o755)
	_ = os.WriteFile(cert2, []byte("CERT2"), 0o644)
	_ = os.WriteFile(key2, []byte("KEY2"), 0o600)
	if err := acme.AdoptManaged(cert2, key2, ""); err != nil {
		t.Fatal(err)
	}
	if warning, err := markKeptCertificate(paths2, InstallSpec{Mode: xraycfg.ModeTLS}); err != nil || warning != "" {
		t.Fatalf("managed cert treated as custom: warning=%q err=%v", warning, err)
	}
	if acme.IsUserManaged(cert2) {
		t.Fatal("managed cert gained user-managed marker")
	}
}

func TestEditConfigUUID5UpdatesIdentitySidecarAndMovesBinding(t *testing.T) {
	root, configPath, old := editSandbox(t)
	stubXrayTest(t, func(context.Context, string, string, []string) error { return nil })
	stubEditService(t, func(context.Context, ...string) error { return nil })
	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(configPath)
	primary, err := xraycfg.InspectPrimary(raw)
	if err != nil {
		t.Fatal(err)
	}
	oldUUID := primary.UUID
	_ = old
	seed := store.Identity{SchemaVersion: 1, IDC: "old-mapping"}
	seed.SetRealityClient(oldUUID, store.RealityClient{ShortIDs: "abcd", SpiderXPath: "/assets/x.css"})
	if err := store.SaveIdentity(paths, seed); err != nil {
		t.Fatal(err)
	}
	newMapping := "new-mapping"
	newUUID := xraycfg.UUIDv5Default(newMapping)
	rep, err := EditConfig(context.Background(), EditSpec{
		Root: root, NoProbe: true,
		Request: xraycfg.EditRequest{UUID: newUUID, UUID5: newMapping},
	})
	if err != nil {
		t.Fatalf("edit uuid5: %v (report=%+v)", err, rep)
	}
	cfgBody, _ := os.ReadFile(configPath)
	if !strings.Contains(string(cfgBody), newUUID) || strings.Contains(string(cfgBody), oldUUID) {
		t.Fatalf("primary UUID not rotated: %s", cfgBody)
	}
	got, err := store.LoadIdentity(paths)
	if err != nil {
		t.Fatal(err)
	}
	if got.IDC != newMapping {
		t.Fatalf("identity IDC=%q, want %q", got.IDC, newMapping)
	}
	if _, still := got.RealityClients[oldUUID]; still {
		t.Fatalf("old UUID binding survived: %+v", got.RealityClients)
	}
	if binding, ok := got.RealityClients[newUUID]; !ok || binding.ShortIDs != "abcd" || binding.SpiderXPath != "/assets/x.css" {
		t.Fatalf("binding not moved: %+v", got.RealityClients)
	}
}
