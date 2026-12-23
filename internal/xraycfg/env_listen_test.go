package xraycfg

import (
	"strings"
	"testing"
)

func TestWSBackendListenEnvAppliesOnlyToModeNone(t *testing.T) {
	t.Setenv("WS_BACKEND_LISTEN_ADDR", "0.0.0.0")
	spec := Spec{Mode: ModeNone, Transport: TransportWS}
	g, err := Generate(spec)
	if err != nil {
		t.Fatalf("mode none with WS_BACKEND_LISTEN_ADDR: %v", err)
	}
	if g.Listen != "0.0.0.0" {
		t.Fatalf("expected env listen 0.0.0.0, got %q", g.Listen)
	}
	// TLS keeps loopback even when the env is set.
	specTLS := Spec{Mode: ModeTLS, Domain: "example.test"}
	gTLS, err := Generate(specTLS)
	if err != nil {
		t.Fatalf("tls: %v", err)
	}
	if gTLS.Listen != "127.0.0.1" {
		t.Fatalf("tls mode must keep loopback, got %q", gTLS.Listen)
	}
}

func TestWSBackendListenEnvInvalidFallsBackWithWarning(t *testing.T) {
	t.Setenv("WS_BACKEND_LISTEN_ADDR", "not-an-address")
	g, err := Generate(Spec{Mode: ModeNone})
	if err != nil {
		t.Fatalf("invalid env should fall back, got error: %v", err)
	}
	if g.Listen != "127.0.0.1" {
		t.Fatalf("expected fallback 127.0.0.1, got %q", g.Listen)
	}
	found := false
	for _, w := range g.Warnings {
		if strings.Contains(w, "WS_BACKEND_LISTEN_ADDR") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected fallback warning, got %v", g.Warnings)
	}
}
