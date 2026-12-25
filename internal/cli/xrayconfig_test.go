package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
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

func TestCapabilitiesContractShape(t *testing.T) {
	root, _ := installedSandbox(t)
	code, out, errOut := run(t, "--root", root, "--lang", "en", "--json", "capabilities")
	if code != 0 {
		t.Fatalf("capabilities rc=%d stderr=%s", code, errOut)
	}
	var report struct {
		SchemaVersion int `json:"schemaVersion"`
		Binary        struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"binary"`
		Commands []struct {
			Path  string `json:"path"`
			Flags []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"flags"`
			Mutating       bool `json:"mutating"`
			SupportsJSON   bool `json:"supportsJson"`
			SupportsDryRun bool `json:"supportsDryRun"`
		} `json:"commands"`
		GlobalFlags []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"globalFlags"`
		ExitCodes map[string]string `json:"exitCodes"`
		Config    struct {
			ConfigPath           string            `json:"configPath"`
			OverlayPath          string            `json:"overlayPath"`
			ManifestPath         string            `json:"manifestPath"`
			MetadataPath         string            `json:"metadataPath"`
			Ownership            string            `json:"ownership"`
			AllowedKeys          []string          `json:"allowedKeys"`
			ForbiddenKeys        []string          `json:"forbiddenKeys"`
			ReservedInboundTags  []string          `json:"reservedInboundTags"`
			ReservedOutboundTags []string          `json:"reservedOutboundTags"`
			ReservedPorts        []int             `json:"reservedPorts"`
			MergeRules           map[string]string `json:"mergeRules"`
			OverlaySchemaVersion int               `json:"overlaySchemaVersion"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("capabilities output is not JSON: %v\n%s", err, out)
	}
	if report.SchemaVersion != 1 || report.Binary.Name != "idleleo" || report.Binary.Version == "" {
		t.Fatalf("capabilities header = %+v / %+v", report.SchemaVersion, report.Binary)
	}
	if len(report.Commands) != len(commandFlags)+2 || len(report.Commands) != 160 {
		t.Fatalf("command count = %d, want len(commandFlags)+2 = %d (160)", len(report.Commands), len(commandFlags)+2)
	}
	byPath := map[string]int{}
	for i, c := range report.Commands {
		if _, dup := byPath[c.Path]; dup {
			t.Fatalf("command %q listed twice", c.Path)
		}
		byPath[c.Path] = i
		seen := map[string]bool{}
		for j, f := range c.Flags {
			if f.Name == "" || strings.HasPrefix(f.Name, "-") || (f.Type != "bool" && f.Type != "value") {
				t.Fatalf("%s flag[%d] malformed (must be bare name + bool|value): %+v", c.Path, j, f)
			}
			if seen[f.Name] {
				t.Fatalf("%s lists --%s twice", c.Path, f.Name)
			}
			seen[f.Name] = true
			if j > 0 && c.Flags[j-1].Name > f.Name {
				t.Fatalf("%s flags not sorted near %q", c.Path, f.Name)
			}
		}
	}
	// Full correspondence with commandFlags: every registered command appears
	// with the exact name->type set (bool/value), no missing, extra or duplicate
	// flags; entries outside commandFlags may only be help/version.
	for path, spec := range commandFlags {
		i, ok := byPath[path]
		if !ok {
			t.Fatalf("commandFlags path %q missing from capabilities", path)
		}
		want := map[string]string{}
		for _, name := range spec.bools {
			want[name] = "bool"
		}
		for _, name := range spec.values {
			if typ, dup := want[name]; dup && typ != "value" {
				t.Fatalf("commandFlags[%q] lists --%s as both bool and value", path, name)
			}
			want[name] = "value"
		}
		got := map[string]string{}
		for _, f := range report.Commands[i].Flags {
			got[f.Name] = f.Type
		}
		if len(got) != len(report.Commands[i].Flags) {
			t.Fatalf("capabilities %q has duplicate flags: %+v", path, report.Commands[i].Flags)
		}
		if len(got) != len(want) {
			t.Fatalf("capabilities %q flag count = %d, commandFlags = %d (got=%v want=%v)", path, len(got), len(want), got, want)
		}
		for name, typ := range want {
			if got[name] != typ {
				t.Fatalf("capabilities %q flag --%s type = %q, commandFlags wants %q (got=%v want=%v)", path, name, got[name], typ, got, want)
			}
		}
	}
	for path, i := range byPath {
		if _, registered := commandFlags[path]; registered {
			continue
		}
		if path != "help" && path != "version" {
			t.Fatalf("capabilities lists unregistered command %q (only help/version may be outside commandFlags)", path)
		}
		c := report.Commands[i]
		if len(c.Flags) != 0 || c.SupportsJSON {
			t.Fatalf("%s entry = %+v, want empty flags and supportsJson=false", path, c)
		}
	}
	flagType := func(path, name string) string {
		i, ok := byPath[path]
		if !ok {
			t.Fatalf("command %q missing", path)
		}
		for _, f := range report.Commands[i].Flags {
			if f.Name == name {
				return f.Type
			}
		}
		return ""
	}
	if got := flagType("xray config apply", "yes"); got != "bool" {
		t.Fatalf("xray config apply --yes type = %q, want bool", got)
	}
	if got := flagType("xray config apply", "file"); got != "value" {
		t.Fatalf("xray config apply --file type = %q, want value", got)
	}
	if got := flagType("xray config rebaseline", "yes"); got != "bool" {
		t.Fatalf("xray config rebaseline --yes type = %q, want bool", got)
	}
	if got := flagType("xray config rebaseline", "accept"); got != "bool" {
		t.Fatalf("xray config rebaseline --accept type = %q, want bool", got)
	}
	for _, path := range []string{"help", "version"} {
		i, ok := byPath[path]
		if !ok {
			t.Fatalf("command %q missing", path)
		}
		c := report.Commands[i]
		if len(c.Flags) != 0 || c.SupportsJSON || c.Mutating || c.SupportsDryRun {
			t.Fatalf("%s entry = %+v", path, c)
		}
	}
	wantMutating := map[string]bool{
		"xray config apply": true, "xray config rebaseline": true, "xray config edit": true,
		"xray config validate": false, "xray config diff": false, "xray config overlay show": false,
		"capabilities": false, "status": false,
	}
	for path, want := range wantMutating {
		i, ok := byPath[path]
		if !ok {
			t.Fatalf("command %q missing", path)
		}
		if report.Commands[i].Mutating != want {
			t.Fatalf("%s mutating = %t, want %t", path, report.Commands[i].Mutating, want)
		}
	}
	if !report.Commands[byPath["xray config apply"]].SupportsDryRun || report.Commands[byPath["xray config validate"]].SupportsDryRun {
		t.Fatal("supportsDryRun does not match the command contract")
	}
	if len(report.GlobalFlags) != 3 || report.GlobalFlags[0].Name != "root" || report.GlobalFlags[1].Name != "lang" || report.GlobalFlags[2].Name != "json" {
		t.Fatalf("globalFlags = %+v", report.GlobalFlags)
	}
	for name, data := range map[string]string{
		"root": "value", "lang": "value", "json": "bool",
	} {
		found := false
		for _, f := range report.GlobalFlags {
			if f.Name == name && f.Type == data {
				found = true
			}
		}
		if !found {
			t.Fatalf("globalFlags missing %s:%s: %+v", name, data, report.GlobalFlags)
		}
	}
	wantExit := map[string]string{
		"0": "ok", "1": "error", "2": "usage-or-unconfirmed", "3": "not-found", "4": "corrupt",
		"5": "schema-too-new", "6": "permission", "7": "conflict-drift-or-managed-violation",
		"8": "validation-failed", "9": "service-failed", "10": "recovery-failed",
		"12": "unsupported", "13": "io-error",
	}
	if len(report.ExitCodes) != len(wantExit) {
		t.Fatalf("exitCodes = %v", report.ExitCodes)
	}
	for k, v := range wantExit {
		if report.ExitCodes[k] != v {
			t.Fatalf("exitCodes[%s] = %q, want %q", k, report.ExitCodes[k], v)
		}
	}
	cfg := report.Config
	resolvedRoot, _ := filepath.EvalSymlinks(root)
	for label, want := range map[string]string{
		"configPath":   filepath.Join(resolvedRoot, "etc/idleleo/conf/xray/config.json"),
		"overlayPath":  filepath.Join(resolvedRoot, "etc/idleleo/conf/xray/overlay.json"),
		"manifestPath": filepath.Join(resolvedRoot, "etc/idleleo/conf/xray/manifest.json"),
		"metadataPath": filepath.Join(resolvedRoot, "etc/idleleo/v1/metadata.json"),
	} {
		var got string
		switch label {
		case "configPath":
			got = cfg.ConfigPath
		case "overlayPath":
			got = cfg.OverlayPath
		case "manifestPath":
			got = cfg.ManifestPath
		case "metadataPath":
			got = cfg.MetadataPath
		}
		if got != want {
			t.Fatalf("%s = %q, want %q", label, got, want)
		}
	}
	if cfg.Ownership != "managed" || cfg.OverlaySchemaVersion != 1 {
		t.Fatalf("ownership/schema = %q/%d", cfg.Ownership, cfg.OverlaySchemaVersion)
	}
	if strings.Join(cfg.AllowedKeys, ",") != "dns,routing,outbounds,inbounds,log,policy,observatory,burstObservatory,fakedns,reverse,metrics,browserForwarder" {
		t.Fatalf("allowedKeys = %v", cfg.AllowedKeys)
	}
	if strings.Join(cfg.ForbiddenKeys, ",") != "api,stats,transport" {
		t.Fatalf("forbiddenKeys = %v", cfg.ForbiddenKeys)
	}
	if strings.Join(cfg.ReservedOutboundTags, ",") != "direct,blocked" {
		t.Fatalf("reservedOutboundTags = %v", cfg.ReservedOutboundTags)
	}
	// The installed sandbox is mode=none/ws: its managed tag plus api are
	// reserved, and the managed listener port plus the reserved ports are
	// reported. No user overlay exists yet.
	for _, tag := range []string{"VLESS-ws-in", "api"} {
		if !containsString2(cfg.ReservedInboundTags, tag) {
			t.Fatalf("reservedInboundTags missing %q: %v", tag, cfg.ReservedInboundTags)
		}
	}
	for _, port := range []int{18080, 9403, 9404, 9443, 9444} {
		found := false
		for _, p := range cfg.ReservedPorts {
			if p == port {
				found = true
			}
		}
		if !found {
			t.Fatalf("reservedPorts missing %d: %v", port, cfg.ReservedPorts)
		}
	}
	wantMerge := map[string]string{
		"routing.rules": "append-before-fallback", "outbounds": "append",
		"inbounds": "append", "dns": "shallow-merge",
	}
	for k, v := range wantMerge {
		if cfg.MergeRules[k] != v {
			t.Fatalf("mergeRules[%s] = %q, want %q (all=%v)", k, cfg.MergeRules[k], v, cfg.MergeRules)
		}
	}
}

func containsString2(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestCapabilitiesWithoutInstallFallsBackToCanonicalReservedNames(t *testing.T) {
	root := t.TempDir()
	code, out, errOut := run(t, "--root", root, "--lang", "en", "--json", "capabilities")
	if code != 0 {
		t.Fatalf("capabilities on a fresh root rc=%d stderr=%s", code, errOut)
	}
	var report struct {
		Config struct {
			Ownership            string   `json:"ownership"`
			ReservedInboundTags  []string `json:"reservedInboundTags"`
			ReservedOutboundTags []string `json:"reservedOutboundTags"`
			ReservedPorts        []int    `json:"reservedPorts"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("capabilities output: %v\n%s", err, out)
	}
	if report.Config.Ownership != "managed" {
		t.Fatalf("ownership on fresh root = %q", report.Config.Ownership)
	}
	for _, tag := range []string{"VLESS-Reality-in", "VLESS-ws-in", "VLESS-gRPC-in", "VLESS-xhttp-in", "api"} {
		if !containsString2(report.Config.ReservedInboundTags, tag) {
			t.Fatalf("canonical reservedInboundTags missing %q: %v", tag, report.Config.ReservedInboundTags)
		}
	}
	for _, port := range []int{9403, 9404, 9443, 9444} {
		if !containsInt(report.Config.ReservedPorts, port) {
			t.Fatalf("canonical reservedPorts missing %d: %v", port, report.Config.ReservedPorts)
		}
	}
}

func TestCapabilitiesExcludesAppliedOverlayUserInbound(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayFile := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(overlayFile, []byte(testOverlayDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe"); code != 0 {
		t.Fatalf("apply rc=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut := run(t, "--root", root, "--lang", "en", "--json", "capabilities")
	if code != 0 {
		t.Fatalf("capabilities rc=%d stderr=%s", code, errOut)
	}
	var report struct {
		Config struct {
			ReservedInboundTags  []string `json:"reservedInboundTags"`
			ReservedOutboundTags []string `json:"reservedOutboundTags"`
			ReservedPorts        []int    `json:"reservedPorts"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("capabilities output: %v\n%s", err, out)
	}
	if containsString2(report.Config.ReservedInboundTags, "user-socks-in") {
		t.Fatalf("applied overlay inbound tag leaked into reservedInboundTags: %v", report.Config.ReservedInboundTags)
	}
	if !containsString2(report.Config.ReservedInboundTags, "VLESS-ws-in") || !containsString2(report.Config.ReservedInboundTags, "api") {
		t.Fatalf("managed tags missing after filtering: %v", report.Config.ReservedInboundTags)
	}
	if containsInt(report.Config.ReservedPorts, 1080) {
		t.Fatalf("applied overlay inbound port leaked into reservedPorts: %v", report.Config.ReservedPorts)
	}
	for _, port := range []int{18080, 9403, 9404, 9443, 9444} {
		if !containsInt(report.Config.ReservedPorts, port) {
			t.Fatalf("reservedPorts missing %d: %v", port, report.Config.ReservedPorts)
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
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe")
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
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe")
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
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe"); code != 0 {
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
		"--file", bad, "--yes", "--no-restart", "--no-probe")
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
	code, _, _ = run(t, "--root", root, "--json", "xray", "config", "rebaseline", "--accept", "--no-check")
	if code != 2 {
		t.Fatalf("rebaseline without --yes exit = %d, want 2", code)
	}
	code, _, _ = run(t, "--root", root, "--json", "xray", "config", "rebaseline", "--yes", "--no-check")
	if code != 2 {
		t.Fatalf("rebaseline without --accept exit = %d, want 2", code)
	}
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "rebaseline",
		"--accept", "--yes", "--no-check", "--reason", "hand tuned dns")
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
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe"); code != 2 {
		t.Fatalf("apply under manual ownership exit = %d, want 2 (out=%s)", code, out)
	}
	if code, _, _ := run(t, "--root", root, "--json", "xray", "config", "edit", "--port", "18082", "--yes", "--no-restart", "--no-probe"); code != 2 {
		t.Fatalf("config edit under manual ownership exit = %d, want 2", code)
	}
}

func TestBlockApplyRefreshesRuntimeFingerprint(t *testing.T) {
	root, _ := installedSandbox(t)
	// Operators cannot combine --no-restart with a real block apply; this seam
	// only removes the systemd dependency so the real change path still runs.
	oldApply, oldOff := applyBlockFn, offBlockFn
	applyBlockFn = func(ctx context.Context, spec deploy.BlockApplySpec) (deploy.BlockReport, error) {
		spec.NoRestart = true
		return oldApply(ctx, spec)
	}
	offBlockFn = func(ctx context.Context, spec deploy.BlockApplySpec) (deploy.BlockReport, error) {
		spec.NoRestart = true
		return oldOff(ctx, spec)
	}
	t.Cleanup(func() { applyBlockFn, offBlockFn = oldApply, oldOff })
	for _, args := range [][]string{
		{"--root", root, "--json", "xray", "block", "custom", "add", "--kind", "domain", "--value", "blocked.example"},
		{"--root", root, "--json", "xray", "block", "custom", "enable", "--kind", "domain"},
	} {
		if code, out, errOut := run(t, args...); code != 0 {
			t.Fatalf("block setup %v rc=%d err=%s out=%s", args, code, errOut, out)
		}
	}
	code, out, errOut := run(t, "--root", root, "--json", "xray", "block", "apply",
		"--yes", "--no-probe")
	if code != 0 {
		t.Fatalf("block apply rc=%d err=%s out=%s", code, errOut, out)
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
	// Taking the block rules off must refresh the fingerprint again and stay drift-free.
	if code, out, errOut := run(t, "--root", root, "--json", "xray", "block", "off",
		"--yes", "--no-probe"); code != 0 {
		t.Fatalf("block off rc=%d err=%s out=%s", code, errOut, out)
	}
	raw, err = os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	meta, _, err = store.LoadMetadata(pathsFor(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if meta.RuntimeSHA256 != store.HashBytes(raw) {
		t.Fatalf("block off left metadata runtimeSha256 stale: metadata=%s config=%s", meta.RuntimeSHA256, store.HashBytes(raw))
	}
	code, statusOut, _ = run(t, "--root", root, "--json", "status")
	if code != 0 || strings.Contains(statusOut, "runtime-config-sha-mismatch") {
		t.Fatalf("status after block off rc=%d out=%s", code, statusOut)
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
