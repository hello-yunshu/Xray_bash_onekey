package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func editNoneSandbox(t *testing.T) (root, configPath string, raw []byte) {
	t.Helper()
	root = t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeNone, Transport: xraycfg.TransportWS, Listen: "127.0.0.1",
		Port: 18124, WSPort: 18124,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "etc/idleleo/conf/xray")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath = filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, g.Config, 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(root, binaryRel)
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o755); err != nil {
		t.Fatal(err)
	}
	seed := `{"schemaVersion":1,"activeEngine":"xray","role":"node","tls":"None","transport":"ws",` +
		`"provenance":"native","runtimeConfigPath":"etc/idleleo/conf/xray/config.json"}` + "\n"
	if err := os.WriteFile(metaPath, []byte(seed), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, configPath, g.Config
}

func addTransportNetworks(t *testing.T, path string) []string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	inbounds, _ := doc["inbounds"].([]any)
	out := make([]string, 0, len(inbounds))
	for _, raw := range inbounds {
		in, _ := raw.(map[string]any)
		stream, _ := in["streamSettings"].(map[string]any)
		network, _ := stream["network"].(string)
		out = append(out, network)
	}
	return out
}

func TestEditConfigAddTransportSuccessAndRollback(t *testing.T) {
	root, configPath, old := editNoneSandbox(t)
	stubXrayTest(t, func(context.Context, string, string, []string) error { return nil })
	restarts := 0
	stubEditService(t, func(_ context.Context, args ...string) error {
		if len(args) > 0 && args[0] == "restart" {
			restarts++
			if restarts == 1 {
				return errors.New("restart failed")
			}
		}
		return nil
	})
	_, err := EditConfig(context.Background(), EditSpec{
		Root: root, Request: xraycfg.EditRequest{AddTransport: xraycfg.TransportGRPC},
	})
	if err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("restart failure must roll back an add-transport edit, got %v", err)
	}
	afterFailure, err := os.ReadFile(configPath)
	if err != nil || string(afterFailure) != string(old) {
		t.Fatalf("add-transport rollback did not restore the original config: %v", err)
	}
	if got := addTransportNetworks(t, configPath); len(got) != 1 || got[0] != xraycfg.TransportWS {
		t.Fatalf("rollback left networks=%v, want primary ws only", got)
	}

	applied, err := EditConfig(context.Background(), EditSpec{
		Root: root, Request: xraycfg.EditRequest{AddTransport: xraycfg.TransportGRPC}, NoRestart: true,
	})
	if err != nil {
		t.Fatalf("add-transport apply failed: %v", err)
	}
	if applied.NoChanges || !hasString(applied.Changed, "add-transport") {
		t.Fatalf("apply report changed=%v, want add-transport", applied.Changed)
	}
	if got := addTransportNetworks(t, configPath); len(got) != 2 || got[0] != xraycfg.TransportWS || got[1] != xraycfg.TransportGRPC {
		t.Fatalf("applied networks=%v, want preserved ws primary plus grpc", got)
	}
	if applied.ShareURI == "" || !strings.Contains(applied.ShareURI, "type=ws") {
		t.Fatalf("apply report share link lost primary ws inbound: %q", applied.ShareURI)
	}
	appliedBytes, _ := os.ReadFile(configPath)
	_, err = EditConfig(context.Background(), EditSpec{
		Root: root, Request: xraycfg.EditRequest{AddTransport: xraycfg.TransportGRPC}, NoRestart: true,
	})
	if err == nil || !strings.Contains(err.Error(), "already configured") {
		t.Fatalf("duplicate add-transport err=%v, want already configured", err)
	}
	afterDuplicate, _ := os.ReadFile(configPath)
	if string(afterDuplicate) != string(appliedBytes) {
		t.Fatal("rejected duplicate add-transport changed the config")
	}
}

func hasString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
