package deploy

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestEditConfigResetsRealityTargetAndRejectsInvalidPorts(t *testing.T) {
	root, configPath, _ := editSandbox(t)
	stubXrayTest(t, func(context.Context, string, string, []string) error { return nil })

	report, err := EditConfig(context.Background(), EditSpec{
		Root:      root,
		Request:   xraycfg.EditRequest{Target: "new.example.org:8443"},
		NoRestart: true,
		NoProbe:   true,
	})
	if err != nil {
		t.Fatalf("target edit: %v", err)
	}
	foundTarget := false
	for _, c := range report.Changed {
		if c == "target" {
			foundTarget = true
		}
	}
	if !foundTarget {
		t.Fatalf("changed=%v, want target", report.Changed)
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	inbounds, _ := cfg["inbounds"].([]any)
	if len(inbounds) == 0 {
		t.Fatalf("no inbounds: %s", raw)
	}
	inbound, _ := inbounds[0].(map[string]any)
	stream, _ := inbound["streamSettings"].(map[string]any)
	reality, _ := stream["realitySettings"].(map[string]any)
	if got := reality["target"]; got != "new.example.org:8443" {
		t.Fatalf("target=%v, want new.example.org:8443", got)
	}
	for _, bad := range []int{-1, 0, 65536} {
		if bad == 0 {
			continue // 0 means "unchanged" in EditRequest.
		}
		if _, err := EditConfig(context.Background(), EditSpec{
			Root: root, Request: xraycfg.EditRequest{Port: bad}, DryRun: true, NoProbe: true,
		}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "port") {
			t.Fatalf("port %d must be rejected with a port error, got %v", bad, err)
		}
	}
	// Invalid Reality targets are rejected before any write, including the
	// explicit config-edit path (C-052/C-367-A-111/A-127).
	for _, bad := range []string{"example.org:abc", "example.org:0", "example.org:70000"} {
		if _, err := EditConfig(context.Background(), EditSpec{
			Root: root, Request: xraycfg.EditRequest{Target: bad}, DryRun: true, NoProbe: true,
		}); err == nil {
			t.Fatalf("invalid target %q must be rejected", bad)
		}
	}
}
