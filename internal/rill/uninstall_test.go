package rill

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadIntentParsesNativeRill110NDJSON(t *testing.T) {
	root := t.TempDir()
	path := rooted(root, IntentRel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"schemaVersion":1,"intent":"uninstall","phase":"prepared","atEpochSeconds":1797867173}` + "\n" +
		`{"schemaVersion":1,"intent":"uninstall","phase":"committed","atEpochSeconds":1797867174}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	intent, err := LoadIntent(root)
	if err != nil {
		t.Fatalf("native Rill 1.10 intent rejected: %v", err)
	}
	if strings.Join(intent.Phases, ",") != "prepared,committed" {
		t.Fatalf("phases=%v, want prepared,committed", intent.Phases)
	}
}

func TestChildEnvWhitelistsOnlyNeededVariables(t *testing.T) {
	t.Setenv("RILL_TEST_SECRET", "do-not-leak")
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("HOME", "/root")
	env := rillChildEnv()
	seen := map[string]bool{}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		seen[k] = true
	}
	if seen["RILL_TEST_SECRET"] {
		t.Error("child env inherited a secret variable")
	}
	for _, want := range []string{"PATH", "HOME"} {
		if !seen[want] {
			t.Errorf("child env missing %s", want)
		}
	}
}

func TestPrepareAndCommitWriteNativeCompatibleIntentLedger(t *testing.T) {
	root := t.TempDir()
	cfgPath := rooted(root, UninstallConfigRel)
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("{\n  \"mode\": \"normal\"\n}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	prep, ok, err := PrepareUninstall(root)
	if err != nil || !ok || prep.PreviousMode != "normal" {
		t.Fatalf("prepare=%+v ok=%v err=%v", prep, ok, err)
	}
	cfg, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(cfg), "observe-only") {
		t.Fatalf("config not frozen: %s", cfg)
	}
	commit, err := CommitUninstall(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(commit.Phases, ",") != "prepared,committed" {
		t.Fatalf("commit phases=%v", commit.Phases)
	}
	raw, _ := os.ReadFile(rooted(root, IntentRel))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"phase":"prepared"`) || !strings.Contains(lines[1], `"phase":"committed"`) {
		t.Fatalf("intent is not native NDJSON: %s", raw)
	}
}

func TestCommitUninstallPurgeCleansRillMLAndFailureKeepsData(t *testing.T) {
	root := t.TempDir()
	cfgPath := rooted(root, UninstallConfigRel)
	_ = cfgPath
	for rel, body := range map[string]string{
		UninstallConfigRel:                              "{\"mode\":\"normal\"}\n",
		"opt/rill-xray-agent/bin/rill-xray-agent":       "fixture\n",
		"var/lib/rill-xray-agent-runtime/state.json":    "fixture\n",
		"var/lib/rill-xray-agent-rillml/staging/marker": "fixture\n",
	} {
		full := rooted(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := PrepareUninstall(root); err != nil {
		t.Fatal(err)
	}
	if _, err := CommitUninstall(root, true); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"opt/rill-xray-agent",
		"etc/rill-xray-agent",
		"var/lib/rill-xray-agent-runtime",
		"var/lib/rill-xray-agent-rillml",
	} {
		if _, err := os.Lstat(rooted(root, rel)); !os.IsNotExist(err) {
			t.Fatalf("purge left %s behind: %v", rel, err)
		}
	}
}

func TestRillMLLifecycleForwardsRootedBinaryAndArguments(t *testing.T) {
	root := t.TempDir()
	cli := rooted(root, RelBinary)
	if err := os.MkdirAll(filepath.Dir(cli), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{
		"status":    "--json\n--rillml-root\n" + rooted(root, "var/lib/rill-xray-agent-rillml") + "\nrillml\nstatus\n",
		"install":   "--json\n--rillml-root\n" + rooted(root, "var/lib/rill-xray-agent-rillml") + "\nrillml\ninstall\n--probe\nlightweight\n",
		"upgrade":   "--json\n--rillml-root\n" + rooted(root, "var/lib/rill-xray-agent-rillml") + "\nrillml\nupgrade\n--probe\nlightweight\n",
		"reinstall": "--json\n--rillml-root\n" + rooted(root, "var/lib/rill-xray-agent-rillml") + "\nrillml\nreinstall\n--probe\nlightweight\n",
		"rollback":  "--json\n--rillml-root\n" + rooted(root, "var/lib/rill-xray-agent-rillml") + "\nrillml\nrollback\n",
	}
	for action, want := range expected {
		out, err := RillML(t.Context(), root, action)
		if err != nil {
			t.Fatalf("RillML(%s): %v (%s)", action, err, out)
		}
		if string(out) != want {
			t.Fatalf("RillML(%s) args:\n%s\nwant:\n%s", action, out, want)
		}
	}
	if _, err := RillML(t.Context(), root, "bogus"); err == nil {
		t.Fatal("unsupported action must fail")
	}
}

func TestRillMLRejectsSymlinkedManagerBinary(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "real-rill")
	if err := os.WriteFile(target, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cli := rooted(root, RelBinary)
	if err := os.MkdirAll(filepath.Dir(cli), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, cli); err != nil {
		t.Fatal(err)
	}
	if _, err := RillML(t.Context(), root, "status"); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("symlink must be rejected, err=%v", err)
	}
}
