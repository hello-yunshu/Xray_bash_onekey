package xraycfg

import (
	"strings"
	"testing"
)

func TestGenerateRejectsInvalidRealityTargetPort(t *testing.T) {
	for _, target := range []string{"example.com:abc", "example.com:0", "example.com:65536", "example.com:"} {
		_, err := Generate(Spec{
			Mode:        ModeReality,
			ServerNames: []string{"www.example.org"},
			Target:      target,
			Port:        8443,
		})
		if err == nil {
			t.Fatalf("Generate accepted invalid Reality target %q", target)
		}
		if !strings.Contains(err.Error(), "port must be 1-65535") {
			t.Fatalf("Generate(%q) error = %v, want explicit port diagnostic", target, err)
		}
	}
	generated, err := Generate(Spec{
		Mode:        ModeReality,
		ServerNames: []string{"www.example.org"},
		Target:      "example.com:8443",
		Port:        8443,
	})
	if err != nil {
		t.Fatalf("Generate rejected valid Reality target: %v", err)
	}
	if generated.Target != "example.com:8443" || !strings.Contains(string(generated.Config), "example.com:8443") {
		t.Fatalf("valid Reality target was not preserved: target=%q", generated.Target)
	}
}
