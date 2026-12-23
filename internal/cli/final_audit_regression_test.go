package cli

import (
	"context"
	"strings"
	"testing"
)

func TestSpecFromFlagsRejectsExplicitZeroPorts(t *testing.T) {
	for _, args := range [][]string{
		{"--mode", "reality", "--port", "0"},
		{"--mode", "tls", "--domain", "example.com", "--public-port", "0"},
		{"--mode", "reality", "--ws-port", "0"},
		{"--mode", "reality", "--grpc-port", "0"},
		{"--mode", "reality", "--xhttp-port", "0"},
	} {
		if _, err := specFromFlags(args); err == nil {
			t.Errorf("specFromFlags(%v) accepted zero port", args)
		} else if !strings.Contains(err.Error(), "between 1 and 65535") {
			t.Errorf("specFromFlags(%v) error = %v, want range diagnostic", args, err)
		}
	}
}

func TestManualNginxTestedVersionHonorsExplicitFlags(t *testing.T) {
	version, source := manualNginxTestedVersion(context.Background(), "", []string{
		"--tested-version", "2026.10.15.7679",
		"--tested-manifest-url", "https://example.invalid/release-manifest.json",
	})
	if version != "2026.10.15.7679" || source != "https://example.invalid/release-manifest.json" {
		t.Fatalf("explicit tested target = (%q, %q)", version, source)
	}
}
