package cli

import (
	"bytes"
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
