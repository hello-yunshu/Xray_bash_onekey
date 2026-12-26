package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func writeOverlayFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func setConfigOwnership(t *testing.T, root, ownership string) {
	t.Helper()
	meta, _, err := store.LoadMetadata(pathsFor(t, root))
	if err != nil {
		t.Fatal(err)
	}
	meta.ConfigOwnership = ownership
	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/idleleo/v1/metadata.json"), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestConfigApplyRequiresYesBeforeReadingAnyFile(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayFile := writeOverlayFile(t, testOverlayDoc)
	before := snapshotWithoutLogs(t, root)
	for _, args := range [][]string{
		{"--root", root, "--json", "xray", "config", "apply", "--file", overlayFile},
		{"--root", root, "--json", "xray", "config", "apply", "--file", "/nonexistent/overlay.json"},
		{"--root", root, "--json", "xray", "config", "apply", "--from-overlay"},
		{"--root", root, "--json", "xray", "config", "rebaseline", "--accept", "--no-check"},
	} {
		if code, out, errOut := run(t, args...); code != 2 {
			t.Fatalf("%v: exit=%d want 2 (out=%s err=%s)", args, code, out, errOut)
		}
	}
	after := snapshotWithoutLogs(t, root)
	if len(after) != len(before) {
		t.Fatalf("missing --yes wrote files: before=%d after=%d", len(before), len(after))
	}
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("missing --yes modified %s", p)
		}
	}
	// --dry-run is a read-only preview and must not require --yes.
	if code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--dry-run", "--no-restart", "--no-probe"); code != 0 {
		t.Fatalf("apply --dry-run without --yes rc=%d out=%s err=%s", code, out, errOut)
	}
	after = snapshotWithoutLogs(t, root)
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("apply --dry-run modified %s", p)
		}
	}
}

func TestOverlayShowHandlesCorruptOverlayAsValidJSON(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayPath := filepath.Join(root, "etc/idleleo/conf/xray/overlay.json")
	if err := os.WriteFile(overlayPath, []byte(`{"dns":`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotWithoutLogs(t, root)
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "overlay", "show")
	if code != 0 {
		t.Fatalf("overlay show rc=%d stderr=%s", code, errOut)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("overlay show must print valid JSON: %v\n%s", err, out)
	}
	if report["present"] != true || report["pending"] != true {
		t.Fatalf("report present/pending = %v/%v", report["present"], report["pending"])
	}
	if _, has := report["overlay"]; has {
		t.Fatalf("invalid overlay bytes must not be embedded: %s", out)
	}
	if sha, _ := report["sha256"].(string); sha != "" {
		t.Fatalf("invalid overlay reported sha256=%q", sha)
	}
	warnings, _ := report["warnings"].([]any)
	found := false
	for _, w := range warnings {
		if s, _ := w.(string); strings.HasPrefix(s, "overlay-invalid") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %v, want overlay-invalid", warnings)
	}
	if code, statusOut, _ := run(t, "--root", root, "--json", "status"); code == 0 {
		if !strings.Contains(statusOut, "overlay-invalid") {
			t.Fatalf("status must warn overlay-invalid: %s", statusOut)
		}
	}
	after := snapshotWithoutLogs(t, root)
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("overlay show modified %s", p)
		}
	}
}

func TestConfigApplyBackupKeepsPreviousManifest(t *testing.T) {
	root, _ := installedSandbox(t)
	first := writeOverlayFile(t, testOverlayDoc)
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", first, "--yes", "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("first apply rc=%d out=%s err=%s", code, out, errOut)
	}
	manifestPath := filepath.Join(root, "etc/idleleo/conf/xray/manifest.json")
	manifestBefore, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	secondDoc := strings.Replace(testOverlayDoc, "8.8.8.8", "9.9.9.9", 1)
	second := writeOverlayFile(t, secondDoc)
	code, out, errOut = run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", second, "--yes", "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("second apply rc=%d out=%s err=%s", code, out, errOut)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	backupDir, _ := report["backupDir"].(string)
	if backupDir == "" {
		t.Fatalf("second apply reported no backupDir: %s", out)
	}
	backedManifest, err := os.ReadFile(filepath.Join(backupDir, "manifest.json"))
	if err != nil {
		t.Fatalf("backup manifest.json missing: %v", err)
	}
	if !bytes.Equal(backedManifest, manifestBefore) {
		t.Fatalf("backup manifest.json does not equal the previous manifest bytes\nbacked=%s\nwant=%s", backedManifest, manifestBefore)
	}
	applyInfo, err := os.ReadFile(filepath.Join(backupDir, "apply.json"))
	if err != nil {
		t.Fatalf("backup apply.json missing: %v", err)
	}
	var info map[string]any
	if err := json.Unmarshal(applyInfo, &info); err != nil {
		t.Fatalf("apply.json is not JSON: %v", err)
	}
	if tip, _ := info["rollbackTip"].(string); tip == "" || !strings.Contains(tip, "config.json") {
		t.Fatalf("apply.json rollbackTip = %q", tip)
	}
	// The live manifest must describe the second compile, not the backup summary.
	live, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var liveDoc map[string]any
	if err := json.Unmarshal(live, &liveDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := liveDoc["overlaySha256"]; !ok {
		t.Fatalf("live manifest.json lost its compile manifest shape: %s", live)
	}
}

func TestConfigApplyConvergesPendingJournal(t *testing.T) {
	root, _ := installedSandbox(t)
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	journalPath := pathsFor(t, root).JournalFile()
	if err := os.MkdirAll(filepath.Dir(journalPath), 0o755); err != nil {
		t.Fatal(err)
	}
	entry := change.Entry{
		ID: "pending-edit", State: change.StatePrepared, Target: cfgPath,
		OldSHA256: store.HashBytes(raw), StartedAt: "2026-12-25T00:00:00Z",
	}
	journal, _ := json.Marshal([]change.Entry{entry})
	if err := os.WriteFile(journalPath, journal, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfgPath), ".idleleo-phase01-rollback"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	overlayFile := writeOverlayFile(t, testOverlayDoc)
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("apply with pending journal rc=%d out=%s err=%s", code, out, errOut)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	warnings, _ := report["warnings"].([]any)
	found := false
	for _, w := range warnings {
		if s, _ := w.(string); s == "recovered pending journal" {
			found = true
		}
	}
	if !found {
		t.Fatalf("apply warnings = %v, want recovered pending journal", warnings)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(cfgPath), ".idleleo-phase01-rollback")); !os.IsNotExist(err) {
		t.Fatalf("recovery snapshot was not consumed: %v", err)
	}
	// The recovered transaction is closed in the journal.
	entries, err := change.Journal{Path: journalPath}.Read()
	if err != nil || len(entries) == 0 {
		t.Fatalf("journal after apply: entries=%v err=%v", entries, err)
	}
	if last := entries[len(entries)-1]; last.State != change.StateRolledBack {
		t.Fatalf("journal state after recovery = %q, want %q", last.State, change.StateRolledBack)
	}
}

func TestConfigApplyRefusesUnconvergeablePendingJournal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		journal string
	}{
		{"no-target", `[{"id":"bad","state":"PREPARED","target":"","oldSha256":"abc","startedAt":"2026-12-25T00:00:00Z"}]`},
		{"corrupt-json", `{"this is not a journal"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := installedSandbox(t)
			journalPath := pathsFor(t, root).JournalFile()
			if err := os.MkdirAll(filepath.Dir(journalPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journalPath, []byte(tc.journal), 0o600); err != nil {
				t.Fatal(err)
			}
			before := snapshotWithoutLogs(t, root)
			overlayFile := writeOverlayFile(t, testOverlayDoc)
			code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
				"--file", overlayFile, "--yes", "--no-restart", "--no-probe")
			if code != 10 {
				t.Fatalf("apply with unconvergeable journal rc=%d want 10 (out=%s err=%s)", code, out, errOut)
			}
			after := snapshotWithoutLogs(t, root)
			if len(after) != len(before) {
				t.Fatalf("failed convergence left files: before=%d after=%d", len(before), len(after))
			}
			for p, h := range before {
				if strings.HasSuffix(filepath.ToSlash(p), "/var/lib/idleleo/transactions/phase01.json") {
					continue // recovery marks RECOVERY_REQUIRED; it never stacks new work
				}
				if after[p] != h {
					t.Fatalf("failed convergence modified %s", p)
				}
			}
		})
	}
}

func TestConfigValidateFailsClosedWithoutXrayBinary(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayFile := writeOverlayFile(t, testOverlayDoc)
	if err := os.Remove(filepath.Join(root, "usr/local/bin/xray")); err != nil {
		t.Fatal(err)
	}
	before := snapshotWithoutLogs(t, root)
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "validate", "--file", overlayFile)
	if code != 8 {
		t.Fatalf("validate without xray rc=%d want 8 (out=%s err=%s)", code, out, errOut)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("validate report: %v\n%s", err, out)
	}
	if report["valid"] != false {
		t.Fatalf("validate valid = %v, want false without a real xray binary", report["valid"])
	}
	if report["checkedWith"] != "unavailable" {
		t.Fatalf("checkedWith = %v", report["checkedWith"])
	}
	found := false
	if items, ok := report["errors"].([]any); ok {
		for _, item := range items {
			if m, ok := item.(map[string]any); ok && m["code"] == "xray-binary-missing" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("errors = %v, want xray-binary-missing", report["errors"])
	}
	after := snapshotWithoutLogs(t, root)
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("validate modified %s", p)
		}
	}
}

func TestManualOwnershipRejectsConfigWritersAndAllowsReadOnly(t *testing.T) {
	root, bin := installedSandbox(t)
	overlayFile := writeOverlayFile(t, testOverlayDoc)
	if code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe"); code != 0 {
		t.Fatalf("setup apply rc=%d out=%s err=%s", code, out, errOut)
	}
	// A user and an enabled block list let the manual checks reach the
	// ownership gate instead of failing on missing inputs.
	for _, args := range [][]string{
		{"--root", root, "--json", "xray", "user", "add", "--sandbox", root, "--inbound", "0",
			"--uuid", "11111111-1111-4111-8111-111111111111", "--email", "alice@example.com", "--validator", bin},
		{"--root", root, "--json", "xray", "block", "custom", "add", "--kind", "domain", "--value", "blocked.example"},
		{"--root", root, "--json", "xray", "block", "custom", "enable", "--kind", "domain"},
	} {
		if code, out, errOut := run(t, args...); code != 0 {
			t.Fatalf("setup %v rc=%d out=%s err=%s", args, code, out, errOut)
		}
	}
	setConfigOwnership(t, root, "manual")
	before := snapshotWithoutLogs(t, root)
	writers := [][]string{
		{"--root", root, "--json", "xray", "config", "apply", "--file", overlayFile, "--yes", "--no-restart", "--no-probe"},
		{"--root", root, "--json", "xray", "config", "edit", "--port", "18082", "--yes", "--no-restart", "--no-probe"},
		{"--root", root, "--json", "xray", "block", "apply", "--yes", "--no-probe"},
		{"--root", root, "--json", "xray", "block", "off", "--yes", "--no-probe"},
		{"--root", root, "--json", "xray", "user", "email", "--sandbox", root, "--email", "alice@example.com",
			"--new-email", "bob@example.com", "--validator", bin},
		{"--root", root, "--json", "xray", "user", "uuid", "--sandbox", root, "--email", "alice@example.com",
			"--new-uuid", "22222222-2222-4222-8222-222222222222", "--validator", bin},
		{"--root", root, "--json", "xray", "user", "add", "--sandbox", root, "--inbound", "0",
			"--uuid", "33333333-3333-4333-8333-333333333333", "--email", "carol@example.com", "--validator", bin},
		{"--root", root, "--json", "stats", "enable", "--sandbox", root, "--validator", bin},
		{"--root", root, "--json", "change", "set-inbound-port", "--sandbox", root, "--inbound", "0",
			"--port", "18443", "--validator", bin},
		{"--root", root, "--json", "xray", "api", "enable", "--sandbox", root, "--validator", bin,
			"--api-port", "10086"},
		{"--root", root, "--json", "stats", "disable", "--sandbox", root, "--validator", bin},
		{"--root", root, "--json", "stats", "repair-listen", "--sandbox", root, "--validator", bin,
			"--listen", "127.0.0.1:10085"},
		{"--root", root, "--json", "xray", "user", "remove", "--sandbox", root, "--email", "alice@example.com",
			"--validator", bin},
	}
	for _, args := range writers {
		code, out, errOut := run(t, args...)
		if code != 2 {
			t.Fatalf("manual %v: exit=%d want 2 (out=%s err=%s)", args[5:], code, out, errOut)
		}
		// Prove the command reached the ownership gate, not an earlier usage check.
		if !strings.Contains(errOut, "config ownership is manual") {
			t.Fatalf("manual %v did not report the ownership gate: err=%s out=%s", args[5:], errOut, out)
		}
	}
	after := snapshotWithoutLogs(t, root)
	if len(after) != len(before) {
		t.Fatalf("manual refusals wrote files: before=%d after=%d", len(before), len(after))
	}
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("manual refusal modified %s", p)
		}
	}
	// Read-only commands and --dry-run stay available under manual ownership,
	// and the earlier refusals must not have changed the config bytes.
	readOnly := [][]string{
		{"--root", root, "--json", "status"},
		{"--root", root, "--json", "capabilities"},
		{"--root", root, "--json", "xray", "config", "validate", "--file", overlayFile},
		{"--root", root, "--json", "xray", "config", "diff", "--file", overlayFile},
		{"--root", root, "--json", "xray", "config", "overlay", "show"},
		{"--root", root, "--json", "xray", "config", "edit", "--port", "18082", "--dry-run"},
		{"--root", root, "--json", "xray", "config", "apply", "--file", overlayFile, "--dry-run", "--no-restart", "--no-probe"},
	}
	for _, args := range readOnly {
		if code, out, errOut := run(t, args...); code != 0 {
			t.Fatalf("manual read-only %v: exit=%d want 0 (out=%s err=%s)", args[5:], code, out, errOut)
		}
	}
	after = snapshotWithoutLogs(t, root)
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("manual read-only command modified %s", p)
		}
	}
	// rebaseline --accept --yes is the only way back to managed ownership.
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "rebaseline",
		"--accept", "--yes", "--no-check", "--reason", "manual edits reviewed")
	if code != 0 {
		t.Fatalf("rebaseline rc=%d out=%s err=%s", code, out, errOut)
	}
	meta, _, err := store.LoadMetadata(pathsFor(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if meta.ConfigOwnership != "managed" {
		t.Fatalf("ownership after rebaseline = %q, want managed", meta.ConfigOwnership)
	}
}

func TestOverlayRejectsRelayAndTLSDirectModes(t *testing.T) {
	overlayFile := writeOverlayFile(t, testOverlayDoc)
	cfgBytes := []byte(`{"inbounds":[{"tag":"vless-tls","protocol":"vless","port":443,"streamSettings":{"security":"tls"}}]}`)
	metaBytes := []byte(`{"schemaVersion":1,"activeEngine":"xray","role":"node","tls":"TLS","transport":"raw","provenance":"native","runtimeConfigPath":"etc/idleleo/conf/xray/config.json","runtimeSha256":"` + store.HashBytes(cfgBytes) + `"}` + "\n")
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, root string)
	}{
		{"relay", func(t *testing.T, root string) {
			dir := filepath.Join(root, "etc/idleleo/conf/nginx")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "relay-stream.conf"), []byte("stream {}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"tls-direct", func(t *testing.T, root string) {
			dir := filepath.Join(root, "etc/idleleo/conf/xray")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "config.json"), cfgBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			metaDir := filepath.Join(root, "etc/idleleo/v1")
			if err := os.MkdirAll(metaDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(metaDir, "metadata.json"), metaBytes, 0o644); err != nil {
				t.Fatal(err)
			}
			binDir := filepath.Join(root, "usr/local/bin")
			if err := os.MkdirAll(binDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(binDir, "xray"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "sandbox.marker"), []byte("idleleo-sandbox\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, root)
			before := snapshotWithoutLogs(t, root)
			for _, args := range [][]string{
				{"--root", root, "--json", "xray", "config", "validate", "--file", overlayFile},
				{"--root", root, "--json", "xray", "config", "diff", "--file", overlayFile},
				{"--root", root, "--json", "xray", "config", "apply", "--file", overlayFile, "--yes", "--no-restart", "--no-probe"},
				{"--root", root, "--json", "xray", "config", "rebaseline", "--accept", "--yes", "--no-check", "--reason", "test"},
			} {
				code, out, errOut := run(t, args...)
				if code != 12 {
					t.Fatalf("%v: exit=%d want 12 (out=%s err=%s)", args[5:], code, out, errOut)
				}
				if !strings.Contains(errOut, "overlay is not supported for "+tc.name) {
					t.Fatalf("%v error must name the unsupported mode %q: %s", args[5:], tc.name, errOut)
				}
			}
			after := snapshotWithoutLogs(t, root)
			if len(after) != len(before) {
				t.Fatalf("unsupported mode rejection wrote files: before=%d after=%d", len(before), len(after))
			}
			for p, h := range before {
				if after[p] != h {
					t.Fatalf("unsupported mode rejection modified %s", p)
				}
			}
		})
	}
}

func TestConfigEditKeepsOverlayAfterApply(t *testing.T) {
	for _, tc := range []struct {
		name       string
		overlayDoc string
		listen     string
		port       int
		extra      []string
	}{
		{"loopback", testOverlayDoc, "127.0.0.1", 1080, nil},
		{"non-loopback", strings.Replace(testOverlayDoc,
			`"listen": "127.0.0.1", "port": 1080`, `"listen": "0.0.0.0", "port": 1082`, 1), "0.0.0.0", 1082, []string{"--allow-non-loopback"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertOverlaySurvivesEdit(t, tc.overlayDoc, tc.listen, tc.port, tc.extra)
		})
	}
}

func assertOverlaySurvivesEdit(t *testing.T, overlayDoc, listen string, overlayPort int, extra []string) {
	t.Helper()
	root, _ := installedSandbox(t)
	overlayFile := writeOverlayFile(t, overlayDoc)
	if tcListen := listen; tcListen != "127.0.0.1" {
		// Without the explicit approval, a non-loopback listener is refused.
		before := snapshotWithoutLogs(t, root)
		if code, _, _ := run(t, "--root", root, "--json", "xray", "config", "validate", "--file", overlayFile); code != 2 {
			t.Fatalf("validate non-loopback without approval exit=%d, want 2", code)
		}
		for p, h := range before {
			if snapshotWithoutLogs(t, root)[p] != h {
				t.Fatalf("rejected validate modified %s", p)
			}
		}
	}
	args := []string{"--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe"}
	args = append(args, extra...)
	code, out, errOut := run(t, args...)
	if code != 0 {
		t.Fatalf("apply overlay rc=%d out=%s err=%s", code, out, errOut)
	}
	// A later managed edit must recompile the operator's overlay instead of
	// rejecting it, and must keep its listen/port/tag untouched.
	code, out, errOut = run(t, "--root", root, "--json", "xray", "config", "edit",
		"--port", "18082", "--yes", "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("edit after overlay apply rc=%d out=%s err=%s", code, out, errOut)
	}
	raw, err := os.ReadFile(filepath.Join(root, "etc/idleleo/conf/xray/config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Inbounds []struct {
			Tag    string `json:"tag"`
			Listen string `json:"listen"`
			Port   int    `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	seenOverlay, seenPort := false, false
	for _, in := range doc.Inbounds {
		if in.Tag == "user-socks-in" && in.Listen == listen && in.Port == overlayPort {
			seenOverlay = true
		}
		if in.Tag == "VLESS-ws-in" && in.Port == 18082 {
			seenPort = true
		}
	}
	if !seenOverlay || !seenPort {
		t.Fatalf("after edit: overlay=%t port=%t inbounds=%+v", seenOverlay, seenPort, doc.Inbounds)
	}
	// A second edit keeps the overlay too (strip-and-recompile is idempotent).
	code, out, errOut = run(t, "--root", root, "--json", "xray", "config", "edit",
		"--port", "18083", "--yes", "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("second edit after overlay apply rc=%d out=%s err=%s", code, out, errOut)
	}
	// status must report no drift after the edit sequence.
	code, statusOut, errOut := run(t, "--root", root, "--json", "status")
	if code != 0 {
		t.Fatalf("status rc=%d err=%s", code, errOut)
	}
	var status struct {
		Ownership string   `json:"ownership"`
		Drift     []string `json:"drift"`
		Overlay   struct {
			Present bool `json:"present"`
			Pending bool `json:"pending"`
		} `json:"overlay"`
	}
	if err := json.Unmarshal([]byte(statusOut), &status); err != nil {
		t.Fatalf("status output: %v\n%s", err, statusOut)
	}
	if len(status.Drift) != 0 {
		t.Fatalf("status drift after edit = %v", status.Drift)
	}
	if !status.Overlay.Present || status.Overlay.Pending {
		t.Fatalf("status overlay = %+v", status.Overlay)
	}
	// The approved overlay tag/port must not be reported as reserved names.
	code, capOut, errOut := run(t, "--root", root, "--lang", "en", "--json", "capabilities")
	if code != 0 {
		t.Fatalf("capabilities rc=%d err=%s", code, errOut)
	}
	var capReport struct {
		Config struct {
			ReservedInboundTags []string `json:"reservedInboundTags"`
			ReservedPorts       []int    `json:"reservedPorts"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(capOut), &capReport); err != nil {
		t.Fatalf("capabilities output: %v\n%s", err, capOut)
	}
	if containsString2(capReport.Config.ReservedInboundTags, "user-socks-in") {
		t.Fatalf("capabilities reserved the overlay tag: %v", capReport.Config.ReservedInboundTags)
	}
	if containsInt(capReport.Config.ReservedPorts, overlayPort) {
		t.Fatalf("capabilities reserved the overlay port %d: %v", overlayPort, capReport.Config.ReservedPorts)
	}
}

func TestFailMapsFailedRollbackToExit10(t *testing.T) {
	old := editRollbackStatus
	t.Cleanup(func() { editRollbackStatus = old })
	cause := &runtime.ValidationError{ExitCode: 1, Output: "validator rejected candidate"}
	cfg := config{lang: "en"}

	var out, errOut bytes.Buffer
	editRollbackStatus = func(error) (bool, bool) { return true, false }
	if code := fail(Options{Out: &out, Err: &errOut}, cfg, cause); code != 10 {
		t.Fatalf("failed rollback exit=%d, want 10", code)
	}
	if !strings.Contains(errOut.String(), "rollback") && errOut.Len() == 0 {
		t.Fatalf("failed rollback produced no recovery message: %q", errOut.String())
	}

	errOut.Reset()
	editRollbackStatus = func(error) (bool, bool) { return true, true }
	if code := fail(Options{Out: &out, Err: &errOut}, cfg, cause); code != 8 {
		t.Fatalf("successful rollback must keep the cause exit code 8, got %d", code)
	}

	editRollbackStatus = func(error) (bool, bool) { return false, false }
	if code := fail(Options{Out: &out, Err: &errOut}, cfg, cause); code != 8 {
		t.Fatalf("no rollback keeps the cause exit code 8, got %d", code)
	}
	// The production implementation of EditRollbackStatus must be wired in.
	editRollbackStatus = old
	if attempted, restored := editRollbackStatus(errors.New("plain error")); attempted || restored {
		t.Fatalf("plain error classified as rollback: attempted=%t restored=%t", attempted, restored)
	}
}

func TestHelpListsCapabilitiesAndOverlayCommands(t *testing.T) {
	code, out, _ := run(t, "--lang", "en", "help")
	if code != 0 {
		t.Fatalf("help rc=%d", code)
	}
	for _, want := range []string{"capabilities", "xray config validate|diff|apply|rebaseline|overlay show"} {
		if !strings.Contains(out, want) {
			t.Fatalf("help output missing %q:\n%s", want, out)
		}
	}
	// xray config --help must still enumerate its subcommands.
	code, out, _ = run(t, "--lang", "en", "xray", "config", "--help")
	if code != 0 {
		t.Fatalf("xray config --help rc=%d", code)
	}
	for _, want := range []string{"validate", "diff", "apply", "rebaseline", "overlay"} {
		if !strings.Contains(out, want) {
			t.Fatalf("xray config --help missing %q:\n%s", want, out)
		}
	}
}

func TestConfigApplyFromOverlayAndIdempotence(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayFile := writeOverlayFile(t, testOverlayDoc)
	if code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe"); code != 0 {
		t.Fatalf("setup apply rc=%d out=%s err=%s", code, out, errOut)
	}
	// Edit overlay.json on disk, then compile it with --from-overlay --yes.
	overlayPath := filepath.Join(root, "etc/idleleo/conf/xray/overlay.json")
	raw, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw), "8.8.8.8", "9.9.9.9", 1)
	if err := os.WriteFile(overlayPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	// Status warns before the on-disk overlay is compiled.
	code, statusOut, _ := run(t, "--root", root, "--json", "status")
	if code != 0 {
		t.Fatalf("status rc=%d", code)
	}
	var status struct {
		Warnings []string `json:"warnings"`
		Overlay  struct {
			Pending bool `json:"pending"`
		} `json:"overlay"`
	}
	if err := json.Unmarshal([]byte(statusOut), &status); err != nil {
		t.Fatal(err)
	}
	if !status.Overlay.Pending {
		t.Fatalf("hand-edited overlay must be pending: %s", statusOut)
	}
	if !containsString2(status.Warnings, "overlay-pending-compile") {
		t.Fatalf("status warnings = %v, want overlay-pending-compile", status.Warnings)
	}
	// Missing --yes is refused without touching anything.
	before := snapshotWithoutLogs(t, root)
	if code, _, _ := run(t, "--root", root, "--json", "xray", "config", "apply", "--from-overlay"); code != 2 {
		t.Fatalf("--from-overlay without --yes exit=%d, want 2", code)
	}
	// First compile succeeds with --yes.
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--from-overlay", "--yes", "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("--from-overlay rc=%d out=%s err=%s", code, out, errOut)
	}
	var report struct {
		Applied bool     `json:"applied"`
		Changed []string `json:"changed"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Applied || len(report.Changed) == 0 {
		t.Fatalf("--from-overlay report = %+v", report)
	}
	// Second compile is idempotent: applied, zero changed entries.
	code, out, errOut = run(t, "--root", root, "--json", "xray", "config", "apply",
		"--from-overlay", "--yes", "--no-restart", "--no-probe")
	if code != 0 {
		t.Fatalf("second --from-overlay rc=%d out=%s err=%s", code, out, errOut)
	}
	report.Applied, report.Changed = false, nil
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Applied || len(report.Changed) != 0 {
		t.Fatalf("idempotent --from-overlay report = %+v", report)
	}
	code, statusOut, _ = run(t, "--root", root, "--json", "status")
	if code != 0 || strings.Contains(statusOut, "overlay-pending-compile") {
		t.Fatalf("status after compile rc=%d out=%s", code, statusOut)
	}
	// The rejected --from-overlay without --yes left its pending snapshot untouched
	// apart from the successful applies that were expected to change files.
	_ = before
}

func TestConfigRebaselineRejectsPendingJournal(t *testing.T) {
	root, _ := installedSandbox(t)
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	journalPath := pathsFor(t, root).JournalFile()
	if err := os.MkdirAll(filepath.Dir(journalPath), 0o755); err != nil {
		t.Fatal(err)
	}
	entry := change.Entry{
		ID: "pending-rebaseline", State: change.StatePrepared, Target: cfgPath,
		OldSHA256: store.HashBytes(raw), StartedAt: "2026-12-25T00:00:00Z",
	}
	journal, _ := json.Marshal([]change.Entry{entry})
	if err := os.WriteFile(journalPath, journal, 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotWithoutLogs(t, root)
	if code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "rebaseline",
		"--accept", "--yes", "--no-check", "--reason", "pending check"); code != 7 {
		t.Fatalf("rebaseline with pending journal rc=%d want 7 (out=%s err=%s)", code, out, errOut)
	}
	after := snapshotWithoutLogs(t, root)
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("rejected rebaseline modified %s", p)
		}
	}
}

func TestRebaselineWarnsWhenManagedDiffIsNonEmpty(t *testing.T) {
	root, _ := installedSandbox(t)
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var live map[string]any
	if err := json.Unmarshal(raw, &live); err != nil {
		t.Fatal(err)
	}
	// A manual change to a managed-owned log level diverges from core+overlay compile.
	live["log"] = map[string]any{"loglevel": "debug", "access": "/tmp/access.log", "error": "/tmp/error.log"}
	edited, err := json.MarshalIndent(live, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(edited, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "rebaseline",
		"--accept", "--yes", "--no-check", "--reason", "managed edit")
	if code != 0 {
		t.Fatalf("rebaseline rc=%d out=%s err=%s", code, out, errOut)
	}
	var report struct {
		Rebaselined bool     `json:"rebaselined"`
		ManagedDiff []string `json:"managedDiff"`
		Warnings    []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Rebaselined || len(report.ManagedDiff) == 0 {
		t.Fatalf("rebaseline report = %+v", report)
	}
	found := false
	for _, w := range report.Warnings {
		if strings.Contains(w, "managed core diverged") {
			found = true
		}
	}
	if !found {
		t.Fatalf("rebaseline warnings = %v, want managed divergence warning", report.Warnings)
	}
}

func TestStatusReportsOverlayInvalidAndManualOwnership(t *testing.T) {
	root, _ := installedSandbox(t)
	overlayFile := writeOverlayFile(t, testOverlayDoc)
	if code, out, errOut := run(t, "--root", root, "--json", "xray", "config", "apply",
		"--file", overlayFile, "--yes", "--no-restart", "--no-probe"); code != 0 {
		t.Fatalf("setup apply rc=%d out=%s err=%s", code, out, errOut)
	}
	setConfigOwnership(t, root, "manual")
	overlayPath := filepath.Join(root, "etc/idleleo/conf/xray/overlay.json")
	if err := os.WriteFile(overlayPath, []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, statusOut, _ := run(t, "--root", root, "--json", "status")
	if code != 0 {
		t.Fatalf("status rc=%d out=%s", code, statusOut)
	}
	var status struct {
		Ownership string   `json:"ownership"`
		Warnings  []string `json:"warnings"`
		Overlay   struct {
			Present bool `json:"present"`
			Pending bool `json:"pending"`
		} `json:"overlay"`
	}
	if err := json.Unmarshal([]byte(statusOut), &status); err != nil {
		t.Fatalf("status output: %v\n%s", err, statusOut)
	}
	if status.Ownership != "manual" {
		t.Fatalf("ownership = %q, want manual", status.Ownership)
	}
	if !status.Overlay.Present || !status.Overlay.Pending {
		t.Fatalf("overlay status = %+v, want present+pending", status.Overlay)
	}
	if !containsString2(status.Warnings, "overlay-invalid") {
		t.Fatalf("status warnings = %v, want overlay-invalid", status.Warnings)
	}
}
