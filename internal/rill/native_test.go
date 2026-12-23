package rill

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, root, rel, body string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func seeded(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, RelConfig, `{"schemaVersion":4,"mode":"normal"}`)
	writeFile(t, root, RelBinary, "#!/bin/sh\n")
	writeFile(t, root, "etc/idleleo/conf/xray/config.json", `{"inbounds":[]}`)
	writeFile(t, root, RelCapability, `{"schemaVersion":1}`)
	return root
}

func candidateText(extra string) string {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	for _, a := range guardAnchors {
		b.WriteString(a + "() { :; }\n")
	}
	b.WriteString("rxa_reconcile_release_if_needed() { :; }\n")
	b.WriteString("install_xray() { :; }\n")
	for i := 0; i < 12; i++ {
		b.WriteString("rxa_anchor_" + extra + "() { echo filler; }\n")
	}
	b.WriteString(strings.Repeat("# padding line to exceed one kilobyte\n", 40))
	return b.String()
}

func TestCandidateGuardAcceptsValidRejectsBad(t *testing.T) {
	root := t.TempDir()
	good := writeFile(t, root, "good.sh", candidateText("good"))
	rep := CandidateGuard(good)
	if !rep.OK || rep.Capability != "floor-v2" || rep.SHA256 == "" {
		t.Fatalf("expected valid candidate: %+v", rep)
	}
	bad := writeFile(t, root, "bad.sh", "#!/usr/bin/env bash\necho hi\n")
	rep = CandidateGuard(bad)
	if rep.OK || rep.Stage == "" || len(rep.Reasons) == 0 {
		t.Fatalf("short candidate must be rejected: %+v", rep)
	}
	link := filepath.Join(root, "link.sh")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if rep := CandidateGuard(link); rep.OK || rep.Stage != "file-type" {
		t.Fatalf("symlink candidate must be rejected: %+v", rep)
	}
}

func TestEnsureUnitsSelfCheckAndHealth(t *testing.T) {
	root := seeded(t)
	payload := filepath.Join("..", "..", "rill_payload")
	units, err := EnsureRillUnits(root, payload)
	if err != nil {
		t.Fatalf("ensure units: %v", err)
	}
	for _, name := range RequiredUnitNames {
		if units[name] == "" {
			t.Fatalf("missing unit %s", name)
		}
	}
	rep := IntegrationSelfCheck(root)
	if !rep.OK || !rep.HostContract || !rep.Ownership || !rep.Capabilities || len(rep.UnitsMissing) != 0 {
		t.Fatalf("self-check should pass: %+v", rep)
	}
	health := HostHealthy(root)
	if !health.Healthy {
		t.Fatalf("healthy host expected: %+v", health)
	}
	// Failure marker blocks health and post-verify.
	writeFile(t, root, "etc/rill-xray-agent/update_failed.mark", "failed")
	health = HostHealthy(root)
	if health.Healthy || len(health.Markers) == 0 {
		t.Fatalf("marker should fail health: %+v", health)
	}
	if post := HostPostVerify(root); post.OK {
		t.Fatalf("post verify should fail: %+v", post)
	}
}

func TestReconfigureEnterLeaveGuardsHealth(t *testing.T) {
	root := seeded(t)
	// ReconfigureLeave requires units; create them first.
	if _, err := EnsureRillUnits(root, filepath.Join("..", "..", "rill_payload")); err != nil {
		t.Fatal(err)
	}
	enter, err := ReconfigureEnter(root)
	if err != nil || enter.PriorMode != "normal" || enter.Mode != "observe-only" {
		t.Fatalf("reconfigure enter: %+v %v", enter, err)
	}
	// prior mode must be saved and live mode observe-only
	raw, _ := os.ReadFile(NewPaths(root).Config)
	if !strings.Contains(string(raw), "observe-only") {
		t.Fatalf("config not observe-only: %s", raw)
	}
	prior, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(RelPriorMode)))
	if err != nil || strings.TrimSpace(string(prior)) != "normal" {
		t.Fatalf("prior mode not saved: %q %v", prior, err)
	}
	// Make host unhealthy: leave must refuse without force.
	writeFile(t, root, "etc/rill-xray-agent/restore_failed.mark", "x")
	if _, err := ReconfigureLeave(root, false); err == nil {
		t.Fatal("unhealthy host leave must fail")
	}
	leave, err := ReconfigureLeave(root, true)
	if err != nil || !leave.Restored || leave.Mode != "normal" {
		t.Fatalf("forced leave failed: %+v %v", leave, err)
	}
	raw, _ = os.ReadFile(NewPaths(root).Config)
	if !strings.Contains(string(raw), `"mode": "normal"`) {
		t.Fatalf("mode not restored: %s", raw)
	}
}

func TestReconcileReleaseRefusesDowngradeAndWritesMarker(t *testing.T) {
	root := t.TempDir()
	rep, err := ReconcileRelease(root, "stable", "3.4.0", "3.3.9")
	if err != nil || rep.Action != "kept-newer" {
		t.Fatalf("downgrade must be refused: %+v %v", rep, err)
	}
	raw, err := os.ReadFile(rep.ManagedFile)
	if err != nil || !strings.Contains(string(raw), "version=3.3.9") {
		t.Fatalf("managed version not written: %s %v", raw, err)
	}
	rep, err = ReconcileRelease(root, "stable", "3.3.8", "3.3.9")
	if err != nil || rep.Action != "upgraded" {
		t.Fatalf("upgrade: %+v %v", rep, err)
	}
	if _, err := ReconcileRelease(root, "stable", "", "bad-version"); err == nil {
		t.Fatal("invalid version must fail")
	}
}

func TestSyncHelpersVerifiesManifestAndCopies(t *testing.T) {
	root := t.TempDir()
	src := t.TempDir()
	for _, h := range HelperScripts {
		writeFile(t, src, h, "#!/bin/sh\necho "+h+"\n")
	}
	writeFile(t, src, "helper-sha256.json", `{"auto_update.sh":"1111111111111111111111111111111111111111111111111111111111111111"}`)
	rep, err := SyncHelpers(root, src)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Reasons) == 0 {
		t.Fatalf("matching manifest must reject mismatched hash: %+v", rep)
	}
	os.Remove(filepath.Join(src, "helper-sha256.json"))
	rep, err = SyncHelpers(root, src)
	if err != nil || len(rep.Reasons) != 0 || len(rep.Synced)+len(rep.Unchanged) != len(HelperScripts) {
		t.Fatalf("sync should converge all helpers: %+v %v", rep, err)
	}
	for _, h := range HelperScripts {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(RelHelpersDir), h)); err != nil {
			t.Fatalf("helper %s not synced: %v", h, err)
		}
	}
	rep, err = SyncHelpers(root, src)
	if err != nil || len(rep.Synced) != 0 || len(rep.Unchanged) != len(HelperScripts) {
		t.Fatalf("second sync should be unchanged: %+v %v", rep, err)
	}
}

func TestRefreshMainAndReplaceCandidateRollback(t *testing.T) {
	root := t.TempDir()
	main := writeFile(t, root, "usr/local/bin/idleleo", candidateText("old"))
	src := writeFile(t, root, "candidate.sh", candidateText("new"))
	rep := RefreshMain(root, main, src)
	if !rep.OK || rep.BackupPath == "" {
		t.Fatalf("refresh failed: %+v", rep)
	}
	// A candidate failing the guard must not touch main.
	bad := writeFile(t, root, "bad.sh", "#!/bin/sh\n")
	rep = RefreshMain(root, main, bad)
	if rep.OK {
		t.Fatal("bad candidate must be refused")
	}
	cur, _ := os.ReadFile(main)
	if !strings.Contains(string(cur), "rxa_anchor_new") {
		t.Fatal("main changed by rejected candidate")
	}
	failPath := filepath.Join(root, filepath.FromSlash(RelCandidateFail))
	if raw, err := os.ReadFile(failPath); err != nil || !strings.Contains(string(raw), "guard") {
		t.Fatalf("failure log missing: %q %v", raw, err)
	}
}

func TestDownloadCandidateFetchGuardAndFailures(t *testing.T) {
	root := t.TempDir()
	body := []byte(candidateText("dl"))
	good := sha256Hex(body)
	fetch := func(url string) ([]byte, error) { return body, nil }
	rep := DownloadCandidate(root, "https://example.test/main.sh", good, fetch)
	if !rep.OK || rep.Path == "" {
		t.Fatalf("download candidate failed: %+v", rep)
	}
	rep = DownloadCandidate(root, "https://example.test/main.sh", strings.Repeat("0", 64), fetch)
	if rep.OK || !strings.Contains(rep.Error, "sha256 mismatch") {
		t.Fatalf("sha mismatch not detected: %+v", rep)
	}
	rep = DownloadCandidate(root, "", "", fetch)
	if rep.OK || rep.Stage != "metadata" {
		t.Fatalf("metadata guard: %+v", rep)
	}
}

func TestUninstallAndAbortIntent(t *testing.T) {
	root := seeded(t)
	if _, err := EnsureRillUnits(root, filepath.Join("..", "..", "rill_payload")); err != nil {
		t.Fatal(err)
	}
	if _, prepared, err := PrepareUninstall(root); err != nil || !prepared {
		t.Fatalf("prepare: %v %v", prepared, err)
	}
	AbortUninstall(root, "test abort")
	intent, err := LoadIntent(root)
	if err != nil || intent.Phases[len(intent.Phases)-1] != "aborted" {
		t.Fatalf("abort not persisted: %+v %v", intent, err)
	}
	// Config must still exist after abort.
	if _, err := os.Stat(NewPaths(root).Config); err != nil {
		t.Fatal("abort must preserve data")
	}
	// Run again and commit with purge.
	if _, _, err := PrepareUninstall(root); err != nil {
		t.Fatal(err)
	}
	rep, err := CommitUninstall(root, true)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if _, err := os.Stat(NewPaths(root).Binary); !os.IsNotExist(err) {
		t.Fatalf("binary should be removed: %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/system/rill-xray-agent-agent.service")); !os.IsNotExist(err) {
		t.Fatal("unit should be removed on purge")
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestReloadManagerInvokesSystemctlTryRestart(t *testing.T) {
	var gotName string
	var gotArgs []string
	code, out := ReloadManager(func(name string, args ...string) (int, string) {
		gotName = name
		gotArgs = append([]string(nil), args...)
		return 0, "reloaded"
	})
	if code != 0 || out != "reloaded" {
		t.Fatalf("ReloadManager code=%d out=%q", code, out)
	}
	if gotName != "systemctl" || strings.Join(gotArgs, " ") != "try-restart rill-xray-agent-agent.service" {
		t.Fatalf("unexpected reload invocation: %s %v", gotName, gotArgs)
	}
	if code, _ := ReloadManager(nil); code == 0 {
		t.Fatal("nil runner must fail")
	}
}
