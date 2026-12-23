package netcfg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureRuntimeStateAutoAndConfigured(t *testing.T) {
	root := t.TempDir()
	state, err := EnsureRuntimeState(root)
	if err != nil {
		t.Fatalf("auto state: %v", err)
	}
	if state.NetworkMode != "auto" || state.LocalIPv4 == "" {
		t.Fatalf("expected auto mode with local IPv4, got %+v", state)
	}
	dir := filepath.Join(root, "etc/idleleo/conf/xray")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `{"network_mode":"ipv4","ipv4_address":"203.0.113.11","ipv6_address":"2001:db8::11","resolved_ipv4s":["203.0.113.11"],"resolved_ipv6s":[]}`
	if err := os.WriteFile(filepath.Join(dir, "install_config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err = EnsureRuntimeState(root)
	if err != nil {
		t.Fatalf("configured state: %v", err)
	}
	if state.NetworkMode != "ipv4" || state.IPv4Address != "203.0.113.11" || state.IPv6Address != "2001:db8::11" {
		t.Fatalf("unexpected configured state: %+v", state)
	}
	if len(state.ResolvedIPv4s) != 1 || state.ResolvedIPv4s[0] != "203.0.113.11" {
		t.Fatalf("unexpected resolved IPv4s: %+v", state.ResolvedIPv4s)
	}
}

func TestIsProjectServicePIDRejectsUnknown(t *testing.T) {
	if IsProjectServicePID(t.TempDir(), os.Getpid()) {
		t.Fatal("test process must not be classified as a project service")
	}
}
