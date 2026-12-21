package deploy

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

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
