package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func seedInstallWarningsSandbox(t *testing.T) (root, xrayBin, nginxBin string) {
	t.Helper()
	root, xrayBin = installSandbox(t)
	nginxBin = filepath.Join(t.TempDir(), "nginx")
	if err := os.WriteFile(nginxBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, xrayBin, nginxBin
}

func runInstallWarningsCase(t *testing.T, jsonMode bool, extra ...string) (int, string, string) {
	t.Helper()
	root, xrayBin, nginxBin := seedInstallWarningsSandbox(t)
	args := []string{"--root", root, "--lang", "en"}
	if jsonMode {
		args = append(args, "--json")
	}
	args = append(args, "xray", "install", "--binary", xrayBin,
		"--mode", "reality", "--transport", "raw", "--domain", "203.0.113.7",
		"--server-names", "203.0.113.7", "--port", "18443",
		"--local-ip", "192.0.2.123", "--allow-non-loopback", "--no-service",
		"--external-nginx-managed", "--nginx-bin", nginxBin)
	args = append(args, extra...)
	var out, errOut bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rc := Run(ctx, args, Options{In: strings.NewReader(""), Out: &out, Err: &errOut, TTY: true})
	if ctx.Err() != nil {
		t.Fatal("install blocked waiting for interactive input despite non-blocking warnings")
	}
	return rc, out.String(), errOut.String()
}

func TestInstallRiskWarningsEmitInJSONAndTextWithoutPrompting(t *testing.T) {
	const wantIP = `domain/SNI "203.0.113.7" is an IP literal`
	const wantDial = "share links require --host <address clients dial>"
	const wantLocal = `local-ip "192.0.2.123" is not assigned to a local interface`

	t.Run("json", func(t *testing.T) {
		rc, out, errOut := runInstallWarningsCase(t, true)
		if rc != 0 {
			t.Fatalf("install rc=%d stderr=%s", rc, errOut)
		}
		var report struct {
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("install JSON report invalid: %v\n%s", err, out)
		}
		joined := strings.Join(report.Warnings, "\n")
		for _, want := range []string{wantIP, wantDial, wantLocal} {
			if !strings.Contains(joined, want) {
				t.Fatalf("JSON warnings missing %q: %v", want, report.Warnings)
			}
		}
	})

	t.Run("text", func(t *testing.T) {
		rc, out, errOut := runInstallWarningsCase(t, false)
		if rc != 0 {
			t.Fatalf("install rc=%d stderr=%s", rc, errOut)
		}
		for _, want := range []string{wantIP, wantDial, wantLocal} {
			if !strings.Contains(out, "warning="+want) {
				t.Fatalf("text output missing warning %q: %q", want, out)
			}
		}
		if !strings.Contains(out, "installed: mode=reality") {
			t.Fatalf("install summary missing: %q", out)
		}
	})
}

func TestInstallRiskWarningsCleanSpecStaysEmpty(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		root, bin := installSandbox(t)
		var out, errOut bytes.Buffer
		rc := Run(context.Background(), []string{"--root", root, "--lang", "en", "--json", "xray", "install",
			"--binary", bin, "--mode", "none", "--transport", "ws", "--port", "18080",
			"--domain", "example.com", "--allow-non-loopback", "--no-service"},
			Options{In: strings.NewReader(""), Out: &out, Err: &errOut, TTY: true})
		if rc != 0 {
			t.Fatalf("install rc=%d stderr=%s", rc, errOut.String())
		}
		var report struct {
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("install JSON report invalid: %v\n%s", err, out.String())
		}
		if len(report.Warnings) != 0 {
			t.Fatalf("clean install emitted warnings: %v", report.Warnings)
		}
	})

	t.Run("text", func(t *testing.T) {
		root, bin := installSandbox(t)
		var out, errOut bytes.Buffer
		rc := Run(context.Background(), []string{"--root", root, "--lang", "en", "xray", "install",
			"--binary", bin, "--mode", "none", "--transport", "ws", "--port", "18081",
			"--domain", "example.com", "--allow-non-loopback", "--no-service"},
			Options{In: strings.NewReader(""), Out: &out, Err: &errOut, TTY: true})
		if rc != 0 {
			t.Fatalf("install rc=%d stderr=%s", rc, errOut.String())
		}
		if strings.Contains(out.String(), "warning=") {
			t.Fatalf("clean install printed warnings: %q", out.String())
		}
	})
}
