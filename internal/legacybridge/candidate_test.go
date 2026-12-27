package legacybridge

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestParseCandidateVersionLine(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		version string
		ok      bool
	}{
		{name: "english", line: "idleleo 0.3.0-rc.3+arm64-audit.20261228 (Go)", version: "0.3.0-rc.3+arm64-audit.20261228", ok: true},
		{name: "chinese attached suffix", line: "idleleo 0.3.0-rc.3+arm64-audit.20261228（Go）", version: "0.3.0-rc.3+arm64-audit.20261228", ok: true},
		{name: "chinese spaced suffix", line: "idleleo 0.3.0-rc.3+arm64-audit.20261228 （Go）", version: "0.3.0-rc.3+arm64-audit.20261228", ok: true},
		{name: "trailing spaces", line: "  idleleo 0.2.0  ", version: "0.2.0", ok: true},
		{name: "wrong program", line: "xray 26.11.9 (Go)", ok: false},
		{name: "missing version", line: "idleleo", ok: false},
		{name: "empty suffix", line: "idleleo (Go)", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseCandidateVersionLine(tt.line)
			if ok != tt.ok || got != tt.version {
				t.Fatalf("parseCandidateVersionLine(%q) = (%q, %v), want (%q, %v)", tt.line, got, ok, tt.version, tt.ok)
			}
		})
	}
}

func TestCandidateSelfVersionAcceptsLocalizedOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fixture")
	}
	script := filepath.Join(t.TempDir(), "candidate")
	body := "#!/bin/sh\nprintf 'idleleo 0.3.0-rc.3+arm64-audit.20261228（Go）\\n'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := candidateSelfVersion(context.Background(), script)
	if err != nil {
		t.Fatalf("candidateSelfVersion: %v", err)
	}
	if want := "0.3.0-rc.3+arm64-audit.20261228"; got != want {
		t.Fatalf("candidateSelfVersion = %q, want %q", got, want)
	}
}
