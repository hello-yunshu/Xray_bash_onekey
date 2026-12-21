package deploy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestAddFail2banCustomRuleRollsBackWhenManifestCommitFails(t *testing.T) {
	stubFail2ban(t, &fail2banStub{}, "")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o644); err != nil {
		t.Fatal(err)
	}
	jailDir := filepath.Join(root, "etc/fail2ban/jail.d")
	if err := os.MkdirAll(jailDir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldSave := saveFail2banManifestFunc
	saveFail2banManifestFunc = func(host.Paths, fail2banManifest) error {
		return errors.New("manifest write failed")
	}
	t.Cleanup(func() { saveFail2banManifestFunc = oldSave })

	_, err := AddFail2banCustomRule(context.Background(), Fail2banRuleSpec{
		Root: root, AllowContainerWrites: true, Name: "new-jail", Filter: "f", LogPath: "/var/log/new.log",
	})
	if err == nil || !strings.Contains(err.Error(), "the new rule was rolled back") {
		t.Fatalf("manifest failure err=%v, want rolled-back error", err)
	}
	if _, statErr := os.Stat(filepath.Join(jailDir, "new-jail.local")); !os.IsNotExist(statErr) {
		t.Fatalf("new jail file survived a failed manifest commit: %v", statErr)
	}

	existing := filepath.Join(jailDir, "old-jail.local")
	const original = "[old-jail]\nenabled = false\n"
	if err := os.WriteFile(existing, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = AddFail2banCustomRule(context.Background(), Fail2banRuleSpec{
		Root: root, AllowContainerWrites: true, Name: "old-jail", Filter: "f", LogPath: "/var/log/old.log", Force: true,
	})
	if err == nil || !strings.Contains(err.Error(), "the new rule was rolled back") {
		t.Fatalf("manifest failure err=%v, want rolled-back error", err)
	}
	body, readErr := os.ReadFile(existing)
	if readErr != nil || string(body) != original {
		t.Fatalf("previous jail content was not restored: body=%q err=%v", string(body), readErr)
	}
}

func TestToggleFail2banModuleValidationFailureKeepsOriginalFile(t *testing.T) {
	stub := stubFail2ban(t, &fail2banStub{}, "")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o644); err != nil {
		t.Fatal(err)
	}
	jailDir := filepath.Join(root, "etc/fail2ban/jail.d")
	if err := os.MkdirAll(jailDir, 0o755); err != nil {
		t.Fatal(err)
	}
	modFile := filepath.Join(jailDir, "sshd.local")
	const original = "[sshd]\nenabled = true\n"
	if err := os.WriteFile(modFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	stub.rejectTest = true
	if _, err := ToggleFail2banModule(context.Background(), Fail2banModuleToggleSpec{
		Root: root, AllowContainerWrites: true, Name: "sshd", Enable: false,
	}); err == nil {
		t.Fatal("validator rejection must fail the toggle")
	}
	body, err := os.ReadFile(modFile)
	if err != nil || string(body) != original {
		t.Fatalf("rejected toggle changed the jail file: body=%q err=%v", string(body), err)
	}
}
