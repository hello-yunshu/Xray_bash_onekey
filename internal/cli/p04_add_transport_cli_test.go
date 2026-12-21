package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func installNoneForAddTransport(t *testing.T) (root, configPath string) {
	t.Helper()
	root, bin := installSandbox(t)
	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"--root", root, "--lang", "en", "--json", "xray", "install",
		"--binary", bin, "--mode", "none", "--transport", "ws", "--port", "18123",
		"--allow-non-loopback", "--no-service"}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut, TTY: false})
	if rc != 0 {
		t.Fatalf("install rc=%d stderr=%s", rc, errOut.String())
	}
	return root, filepath.Join(root, "etc/idleleo/conf/xray/config.json")
}

func runCLIJSON(t *testing.T, root string, args ...string) (int, string, string) {
	t.Helper()
	full := append([]string{"--root", root, "--lang", "en", "--json"}, args...)
	var out, errOut bytes.Buffer
	rc := Run(context.Background(), full, Options{In: strings.NewReader(""), Out: &out, Err: &errOut, TTY: false})
	return rc, out.String(), errOut.String()
}

func configInboundNetworks(t *testing.T, path string) []string {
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
	var out []string
	for _, raw := range inbounds {
		in, _ := raw.(map[string]any)
		stream, _ := in["streamSettings"].(map[string]any)
		network, _ := stream["network"].(string)
		out = append(out, network)
	}
	return out
}

func TestConfigEditAddTransportPreservesPrimaryAndShare(t *testing.T) {
	root, configPath := installNoneForAddTransport(t)
	initial, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := configInboundNetworks(t, configPath); len(got) != 1 || got[0] != "ws" {
		t.Fatalf("initial networks=%v, want ws", got)
	}

	// Dry-run preview reports the same change without touching the config.
	rc, out, errOut := runCLIJSON(t, root, "xray", "config", "edit", "--add-transport", "grpc", "--dry-run")
	if rc != 0 {
		t.Fatalf("dry-run rc=%d stderr=%s", rc, errOut)
	}
	var preview struct {
		DryRun  bool     `json:"dryRun"`
		Changed []string `json:"changed"`
		NoOp    bool     `json:"noChanges"`
	}
	if err := json.Unmarshal([]byte(out), &preview); err != nil {
		t.Fatalf("dry-run report invalid: %v\n%s", err, out)
	}
	if !preview.DryRun || preview.NoOp || !listHas(preview.Changed, "add-transport") {
		t.Fatalf("dry-run report=%+v", preview)
	}
	afterPreview, _ := os.ReadFile(configPath)
	if string(afterPreview) != string(initial) {
		t.Fatal("dry-run modified the config")
	}

	// Apply appends the requested transport while preserving the ws primary.
	rc, out, errOut = runCLIJSON(t, root, "xray", "config", "edit", "--add-transport", "grpc",
		"--yes", "--no-restart", "--no-probe")
	if rc != 0 {
		t.Fatalf("apply rc=%d stderr=%s", rc, errOut)
	}
	var applied struct {
		Changed  []string `json:"changed"`
		ShareURI string   `json:"shareUri"`
		NoOp     bool     `json:"noChanges"`
	}
	if err := json.Unmarshal([]byte(out), &applied); err != nil {
		t.Fatalf("apply report invalid: %v\n%s", err, out)
	}
	if applied.NoOp || !listHas(applied.Changed, "add-transport") {
		t.Fatalf("apply report=%+v", applied)
	}
	if got := configInboundNetworks(t, configPath); len(got) != 2 || got[0] != "ws" || got[1] != "grpc" {
		t.Fatalf("applied networks=%v, want ws primary plus grpc", got)
	}
	if !strings.Contains(applied.ShareURI, "type=ws") {
		t.Fatalf("apply report share lost primary ws inbound: %q", applied.ShareURI)
	}
	appliedBytes, _ := os.ReadFile(configPath)

	// Appending the same transport again, or the primary transport, is refused.
	for _, tc := range []struct {
		name    string
		add     string
		wantErr string
	}{
		{name: "duplicate added transport", add: "grpc", wantErr: "already configured"},
		{name: "duplicate primary transport", add: "ws", wantErr: "already the primary transport"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, errOut := runCLIJSON(t, root, "xray", "config", "edit", "--add-transport", tc.add,
				"--yes", "--no-restart", "--no-probe")
			if rc == 0 {
				t.Fatalf("add-transport %s unexpectedly succeeded", tc.add)
			}
			if !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr=%q, want %q", errOut, tc.wantErr)
			}
			body, _ := os.ReadFile(configPath)
			if string(body) != string(appliedBytes) {
				t.Fatal("rejected add-transport changed the config")
			}
		})
	}

	// Default share still renders the primary ws inbound, not the added grpc one.
	rc, out, errOut = runCLIJSON(t, root, "xray", "share", "--path", configPath, "--host", "example.com")
	if rc != 0 {
		t.Fatalf("share rc=%d stderr=%s", rc, errOut)
	}
	var primaryShare struct {
		Transport string   `json:"transport"`
		Port      int      `json:"port"`
		ShareURI  string   `json:"shareUri"`
		Warnings  []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(out), &primaryShare); err != nil {
		t.Fatalf("share report invalid: %v\n%s", err, out)
	}
	if primaryShare.Transport != "ws" || primaryShare.Port != 18123 || !strings.Contains(primaryShare.ShareURI, "type=ws") {
		t.Fatalf("default share lost primary inbound: %+v", primaryShare)
	}
	// Explicit --inbound 1 still renders the added grpc transport.
	rc, out, errOut = runCLIJSON(t, root, "xray", "share", "--path", configPath, "--host", "example.com", "--inbound", "1", "--public-security", "none")
	if rc != 0 {
		t.Fatalf("added share rc=%d stderr=%s", rc, errOut)
	}
	var addedShare struct {
		Transport string `json:"transport"`
		Port      int    `json:"port"`
		ShareURI  string `json:"shareUri"`
	}
	if err := json.Unmarshal([]byte(out), &addedShare); err != nil {
		t.Fatalf("added share report invalid: %v\n%s", err, out)
	}
	if addedShare.Transport != "grpc" || addedShare.Port == 0 || addedShare.Port == 18123 || !strings.Contains(addedShare.ShareURI, "type=grpc") {
		t.Fatalf("explicit added inbound share=%+v", addedShare)
	}
}

func TestConfigEditAddTransportSelfCheckFailureLeavesConfigUntouched(t *testing.T) {
	root, configPath := installNoneForAddTransport(t)
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(root, "usr/local/bin/xray")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho 'candidate rejected' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rc, _, errOut := runCLIJSON(t, root, "xray", "config", "edit", "--add-transport", "xhttp",
		"--yes", "--no-restart", "--no-probe")
	if rc == 0 {
		t.Fatal("edit succeeded even though xray -test rejected the candidate")
	}
	if !strings.Contains(errOut, "candidate rejected") && !strings.Contains(errOut, "configuration was not changed") {
		t.Fatalf("self-check failure not reported: %q", errOut)
	}
	after, err := os.ReadFile(configPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("failed apply changed the config: err=%v", err)
	}
	if got := configInboundNetworks(t, configPath); len(got) != 1 || got[0] != "ws" {
		t.Fatalf("failed apply left networks=%v, want ws only", got)
	}
	entries, err := os.ReadDir(filepath.Dir(configPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".edit-candidate-") {
			t.Fatalf("candidate temp file leaked after failed self-check: %s", entry.Name())
		}
	}
}

func listHas(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestEditRequestFromFlagsAcceptsAddTransportAlone(t *testing.T) {
	req, err := editRequestFromFlags([]string{"--add-transport", "grpc"}, "en")
	if err != nil {
		t.Fatalf("--add-transport alone must be a valid edit: %v", err)
	}
	if req.AddTransport != "grpc" || req.Transport != "" {
		t.Fatalf("request=%+v", req)
	}
	if _, err := editRequestFromFlags([]string{"--transport", "ws", "--add-transport", "grpc"}, "en"); err == nil {
		t.Fatal("--transport with --add-transport must be refused")
	}
	if _, err := editRequestFromFlags([]string{"--add-transport", "quic"}, "en"); err == nil {
		t.Fatal("unknown --add-transport value must be refused")
	}
}
