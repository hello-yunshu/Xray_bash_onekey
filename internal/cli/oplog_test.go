package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMutatingInvocationDetection(t *testing.T) {
	if !isMutatingInvocation("stats", []string{"enable"}) {
		t.Fatal("stats enable should be logged")
	}
	if isMutatingInvocation("stats", []string{"status"}) {
		t.Fatal("stats status is read-only")
	}
	if !isMutatingInvocation("xray", []string{"--json", "install"}) {
		t.Fatal("xray install should be logged through leading flags")
	}
	if isMutatingInvocation("status", nil) {
		t.Fatal("status is read-only")
	}
}

func TestLogInvocationAppendsRedactedRecordWithPrivatePermissions(t *testing.T) {
	root := t.TempDir()
	var warn bytes.Buffer
	logInvocation(root, "xray", []string{"install", "--uuid", "11111111-2222-4333-8444-555555555555", "vless://secret@host:443"}, 1, &warn)
	path := filepath.Join(root, "etc", "idleleo", "logs", "install.log")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "cmd=xray") || !strings.Contains(text, "rc=1") {
		t.Fatalf("missing record fields: %q", text)
	}
	for _, banned := range []string{"11111111-2222-4333-8444-555555555555", "vless://", "secret@"} {
		if strings.Contains(text, banned) {
			t.Fatalf("log leaked %q: %q", banned, text)
		}
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("log perm = %o", info.Mode().Perm())
	}
	if warn.Len() != 0 {
		t.Fatalf("warnings: %s", warn.String())
	}
}

func TestRefusedFail2banInstallWithoutBinaryLeavesNoOperationLog(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".idleleo-phase01-sandbox"),
		[]byte("I_ACCEPT_DISPOSABLE_SANDBOX\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "fail2ban", "install", "--json"},
		Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 1 {
		t.Fatalf("rc=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != ".idleleo-phase01-sandbox" {
		t.Fatalf("refused install must not write files: %v", entries)
	}
}
