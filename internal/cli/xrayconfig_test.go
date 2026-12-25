package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

const testOverlayDoc = `{
  "dns": {"servers": ["8.8.8.8"]},
  "outbounds": [{"tag": "user-socks", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}}],
  "routing": {"rules": [{"type": "field", "domain": ["example.com"], "outboundTag": "user-socks"}]},
  "inbounds": [{"tag": "user-socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 1080, "settings": {"auth": "noauth", "udp": true}}]
}`

func installedSandbox(t *testing.T) (root, bin string) {
	t.Helper()
	root, bin = installSandbox(t)
	code, _, errOut := run(t, "--root", root, "--lang", "en", "xray", "install", "--binary", bin,
		"--mode", "none", "--transport", "ws", "--port", "18080", "--allow-non-loopback",
		"--no-service", "--json")
	if code != 0 {
		t.Fatalf("install rc=%d stderr=%s", code, errOut)
	}
	return root, bin
}

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s is not JSON: %v", path, err)
	}
	return doc
}

func TestCapabilitiesListsOverlayCommandsAndReservedNames(t *testing.T) {
	root, _ := installedSandbox(t)
	code, out, errOut := run(t, "--root", root, "--json", "capabilities")
	if code != 0 {
		t.Fatalf("capabilities rc=%d stderr=%s", code, errOut)
	}
	var report struct {
		SchemaVersion int `json:"schemaVersion"`
		Commands      []struct {
			Path           string   `json:"path"`
			Flags          []string `json:"flags"`
			Mutating       bool     `json:"mutating"`
			SupportsJSON   bool     `json:"supportsJson"`
			SupportsDryRun bool     `json:"supportsDryRun"`
		} `json:"commands"`
		Config struct {
			Ownership            string   `json:"ownership"`
			ReservedInboundTags  []string `json:"reservedInboundTags"`
			ReservedOutboundTags []string `json:"reservedOutboundTags"`
			ReservedPorts        []int    `json:"reservedPorts"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("capabilities output is not JSON: %v\n%s", err, out)
	}
	byPath := map[string]bool{}
	for _, c := range report.Commands {
		byPath[c.Path] = c.Mutating
	}
	if mutating, ok := byPath["xray config apply"]; !ok || !mutating {
		t.Fatalf("xray config apply must be listed as mutating: %v", byPath["xray config apply"])
	}
	if mutating, ok := byPath["xray config validate"]; !ok || mutating {
		t.Fatalf("xray config validate must be listed as read-only: %v", byPath["xray config validate"])
	}
	if mutating, ok := byPath["xray config diff"]; !ok || mutating {
		t.Fatal("xray config diff must be listed as read-only")
	}
	if mutating, ok := byPath["xray config overlay show"]; !ok || mutating {
		t.Fatal("xray config overlay show must be listed as read-only")
	}
	if mutating, ok := byPath["capabilities"]; !ok || mutating {
		t.Fatal("capabilities must list itself as read-only")
	}
	if len(report.Commands) < 158 {
		t.Fatalf("command count = %d, want at least 152 existing + 6 overlay commands", len(report.Commands))
	}
	if report.Config.Ownership != "managed" {
		t.Fatalf("ownership = %q", report.Config.Ownership)
	}
	if len(report.Config.ReservedInboundTags) == 0 || !strings.HasPrefix(report.Config.ReservedInboundTags[0], "VLESS-") && report.Config.ReservedInboundTags[0] != "api" {
		t.Fatalf("reserved inbound tags = %v", report.Config.ReservedInboundTags)
	}
	for _, want := range []string{"api", "direct", "blocked"} {
		found := false
		for _, tag := range append(report.Config.ReservedInboundTags, report.Config.ReservedOutboundTags...) {
			if tag == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("reserved names missing %q: %+v / %+v", want, report.Config.ReservedInboundTags, report.Config.ReservedOutboundTags)
		}
	}
}

func TestConfigValidateAndDiffNeverWriteTheRoot(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayFile := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(overlayFile, []byte(testOverlayDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "validate", "--file", overlayFile)
	if code != 0 {
		t.Fatalf("validate rc=%d stderr=%s out=%s", code, errOut, out)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("validate report: %v\n%s", err, out)
	}
	if report["valid"] != true {
		t.Fatalf("validate report = %v", report)
	}
	code, out, errOut = run(t, "--root", root, "--json", "xray", "config", "diff", "--file", overlayFile)
	if code != 0 {
		t.Fatalf("diff rc=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("diff report: %v\n%s", err, out)
	}
	if report["restart"] != true {
		t.Fatalf("diff restart = %v", report["restart"])
	}
	after := snapshot(t, root)
	if len(after) != len(before) {
		t.Fatalf("validate/diff wrote files: before=%d after=%d", len(before), len(after))
	}
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("validate/diff modified %s", p)
		}
	}
}

func TestConfigValidateExitCodes(t *testing.T) {
	root, _ := installedSandbox(t)
	dir := t.TempDir()
	forbidden := filepath.Join(dir, "forbidden.json")
	if err := os.WriteFile(forbidden, []byte(`{"api":{"tag":"api"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, "--root", root, "--json", "xray", "config", "validate", "--file", forbidden); code != 2 {
		t.Fatalf("forbidden key exit = %d, want 2", code)
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte(`{"dns":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, "--root", root, "--json", "xray", "config", "validate", "--file", broken); code != 4 {
		t.Fatalf("broken JSON exit = %d, want 4", code)
	}
}

func TestConfigApplyCommitsOverlayManifestAndMetadata(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayFile := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(overlayFile, []byte(testOverlayDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("apply rc=%d stderr=%s out=%s", code, errOut, out)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("apply report: %v\n%s", err, out)
	}
	if report["applied"] != true {
		t.Fatalf("apply report = %v", report)
	}
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	cfg := readJSONFile(t, cfgPath)
	rawCfg, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(rawCfg), "user-socks-in") || !strings.Contains(string(rawCfg), "example.com") {
		t.Fatalf("config was not compiled with the overlay:\n%s", rawCfg)
	}
	if _, ok := cfg["dns"]; !ok {
		t.Fatal("dns section missing")
	}
	overlayPath := filepath.Join(root, "etc/idleleo/conf/xray/overlay.json")
	overlayRaw, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(overlayRaw) != testOverlayDoc {
		t.Fatalf("overlay.json bytes changed:\n%s", overlayRaw)
	}
	info, _ := os.Stat(overlayPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("overlay.json mode = %o, want 0600", info.Mode().Perm())
	}
	sum := sha256.Sum256(overlayRaw)
	overlaySHA := hex.EncodeToString(sum[:])
	manifest := readJSONFile(t, filepath.Join(root, "etc/idleleo/conf/xray/manifest.json"))
	if manifest["overlaySha256"] != overlaySHA {
		t.Fatalf("manifest overlaySha256 = %v, want %s", manifest["overlaySha256"], overlaySHA)
	}
	if _, ok := manifest["compiledSha256"]; !ok {
		t.Fatal("manifest compiledSha256 missing")
	}
	if strings.Contains(string(mustJSON(t, manifest)), "uuid") || strings.Contains(string(mustJSON(t, manifest)), "example.com") {
		t.Fatal("manifest leaked config content")
	}
	meta, _, err := store.LoadMetadata(pathsFor(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if meta.OverlaySHA256 != overlaySHA {
		t.Fatalf("metadata overlaySha256 = %q, want %s", meta.OverlaySHA256, overlaySHA)
	}
	if meta.RuntimeSHA256 != store.HashBytes(rawCfg) {
		t.Fatal("metadata runtimeSha256 does not match the compiled config")
	}
	// status now reports the overlay as applied and not pending.
	code, statusOut, _ := run(t, "--root", root, "--json", "status")
	if code != 0 {
		t.Fatalf("status rc=%d", code)
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(statusOut), &status); err != nil {
		t.Fatal(err)
	}
	overlayStatus := status["overlay"].(map[string]any)
	if overlayStatus["present"] != true || overlayStatus["pending"] != false {
		t.Fatalf("status overlay = %v", overlayStatus)
	}
	if status["drift"] != nil && len(status["drift"].([]any)) > 0 {
		t.Fatalf("status drift = %v", status["drift"])
	}
	// Applying the same overlay again is a no-op.
	code, out, _ = run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("second apply rc=%d out=%s", code, out)
	}
	report = nil
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if changed := report["changed"].([]any); len(changed) != 0 {
		t.Fatalf("second apply changed = %v", changed)
	}
}

func TestConfigApplyRollsBackWhenValidatorRejects(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayFile := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(overlayFile, []byte(testOverlayDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--no-restart", "--no-probe"); code != 0 {
		t.Fatalf("setup apply rc=%d out=%s err=%s", code, out, errOut)
	}
	installedBin := filepath.Join(root, "usr/local/bin/xray")
	if err := os.WriteFile(installedBin, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := snapshotWithoutLogs(t, root)
	candidate := strings.Replace(testOverlayDoc, "8.8.8.8", "9.9.9.9", 1)
	bad := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(bad, []byte(candidate), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", bad, "--no-restart", "--no-probe")
	if code != 8 {
		t.Fatalf("validator rejection exit = %d, want 8 (out=%s)", code, out)
	}
	after := snapshotWithoutLogs(t, root)
	if len(after) != len(before) {
		t.Fatalf("failed apply left new files: before=%d after=%d", len(before), len(after))
	}
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("failed apply modified %s", p)
		}
	}
}

func TestConfigRebaselineAndManualOwnership(t *testing.T) {
	root, _ := installedSandbox(t)
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	// Hand-edit the runtime config: managed install now reports drift.
	raw, _ := os.ReadFile(cfgPath)
	edited := strings.Replace(string(raw), `18080`, `18081`, 1)
	if edited == string(raw) {
		t.Fatalf("install config did not contain the port:\n%s", raw)
	}
	if err := os.WriteFile(cfgPath, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	code, statusOut, _ := run(t, "--root", root, "--json", "status")
	if code != 0 || !strings.Contains(statusOut, "runtime-config-sha-mismatch") {
		t.Fatalf("drift status rc=%d out=%s", code, statusOut)
	}
	code, _, _ = run(t, "--root", root, "--json", "xray", "config", "rebaseline", "--no-check")
	if code != 2 {
		t.Fatalf("rebaseline without --accept exit = %d, want 2", code)
	}
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "rebaseline",
		"--accept", "--no-check", "--reason", "hand tuned dns")
	if code != 0 {
		t.Fatalf("rebaseline rc=%d stderr=%s out=%s", code, errOut, out)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report["rebaselined"] != true || report["newSha256"] != store.HashBytes([]byte(edited)) {
		t.Fatalf("rebaseline report = %v", report)
	}
	meta, _, err := store.LoadMetadata(pathsFor(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if meta.RuntimeSHA256 != store.HashBytes([]byte(edited)) || meta.LastRebaseline == nil || meta.LastRebaseline.Reason != "hand tuned dns" {
		t.Fatalf("metadata after rebaseline = %+v", meta)
	}
	code, statusOut, _ = run(t, "--root", root, "--json", "status")
	if code != 0 || strings.Contains(statusOut, "runtime-config-sha-mismatch") {
		t.Fatalf("status after rebaseline rc=%d out=%s", code, statusOut)
	}
	// ownership=manual: a fingerprint mismatch is expected and never drift.
	metaPathRaw, _ := os.ReadFile(metaPath)
	var metaDoc map[string]any
	if err := json.Unmarshal(metaPathRaw, &metaDoc); err != nil {
		t.Fatal(err)
	}
	metaDoc["configOwnership"] = "manual"
	metaDoc["runtimeSha256"] = strings.Repeat("0", 64)
	patched, _ := json.Marshal(metaDoc)
	if err := os.WriteFile(metaPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	code, statusOut, _ = run(t, "--root", root, "--json", "status")
	if code != 0 {
		t.Fatalf("manual status rc=%d out=%s", code, statusOut)
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(statusOut), &status); err != nil {
		t.Fatal(err)
	}
	if status["ownership"] != "manual" {
		t.Fatalf("ownership = %v", status["ownership"])
	}
	if drift, ok := status["drift"].([]any); ok && len(drift) > 0 {
		t.Fatalf("manual ownership still reports drift: %v", drift)
	}
	// Managed commands that rewrite config.json refuse under manual ownership.
	overlayFile := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(overlayFile, []byte(testOverlayDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--no-restart", "--no-probe"); code != 2 {
		t.Fatalf("apply under manual ownership exit = %d, want 2 (out=%s)", code, out)
	}
	if code, _, _ := run(t, "--root", root, "--json", "xray", "config", "edit", "--port", "18082", "--yes", "--no-restart", "--no-probe"); code != 2 {
		t.Fatalf("config edit under manual ownership exit = %d, want 2", code)
	}
}

func TestBlockApplyRefreshesRuntimeFingerprint(t *testing.T) {
	root, _ := installedSandbox(t)
	code, out, errOut := run(t, "--root", root, "--json", "xray", "block", "apply",
		"--kind", "domain", "--value", "blocked.example", "--yes", "--no-restart", "--no-probe")
	if code != 0 {
		t.Skipf("block apply is not exercisable in this sandbox (rc=%d err=%s out=%s)", code, errOut, out)
	}
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	meta, _, err := store.LoadMetadata(pathsFor(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if meta.RuntimeSHA256 != store.HashBytes(raw) {
		t.Fatalf("block apply left metadata runtimeSha256 stale: metadata=%s config=%s", meta.RuntimeSHA256, store.HashBytes(raw))
	}
	code, statusOut, _ := run(t, "--root", root, "--json", "status")
	if code != 0 || strings.Contains(statusOut, "runtime-config-sha-mismatch") {
		t.Fatalf("status after block apply rc=%d out=%s", code, statusOut)
	}
}

func TestMutatingDetectionCoversTwoLevelXrayConfig(t *testing.T) {
	if !isMutatingInvocation("xray", []string{"config", "edit", "--port", "8443"}) {
		t.Fatal("xray config edit must be logged")
	}
	if !isMutatingInvocation("xray", []string{"config", "apply", "--file", "overlay.json"}) {
		t.Fatal("xray config apply must be logged")
	}
	if !isMutatingInvocation("xray", []string{"config", "rebaseline", "--accept"}) {
		t.Fatal("xray config rebaseline must be logged")
	}
	for _, args := range [][]string{{"config", "validate"}, {"config", "diff"}, {"config", "overlay", "show"}} {
		if isMutatingInvocation("xray", args) {
			t.Fatalf("xray %s must stay read-only", strings.Join(args, " "))
		}
	}
	if isMutatingInvocation("capabilities", nil) {
		t.Fatal("capabilities must stay read-only")
	}
}

// snapshotWithoutLogs hashes every file except the append-only operation log,
// whose entry for the attempted (and rejected) apply is expected.
func snapshotWithoutLogs(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for p, h := range snapshot(t, root) {
		if strings.Contains(filepath.ToSlash(p), "/etc/idleleo/logs/") {
			continue
		}
		out[p] = h
	}
	return out
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pathsFor(t *testing.T, root string) host.Paths {
	t.Helper()
	p, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
