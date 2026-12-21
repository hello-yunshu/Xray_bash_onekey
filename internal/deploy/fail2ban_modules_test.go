package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestFail2banModulesToggleAndCustomRule(t *testing.T) {
	stub := stubFail2ban(t, &fail2banStub{}, "")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".idleleo-phase01-sandbox"), []byte(host.SandboxMarkerValue), 0o644); err != nil {
		t.Fatal(err)
	}
	jailDir := filepath.Join(root, "etc/fail2ban/jail.d")
	if err := os.MkdirAll(jailDir, 0o755); err != nil {
		t.Fatal(err)
	}
	modFile := filepath.Join(jailDir, "sshd.local")
	if err := os.WriteFile(modFile, []byte("[sshd]\nenabled = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mods, err := Fail2banModules(root)
	if err != nil || len(mods) != 1 || mods[0].Name != "sshd" || !mods[0].Enabled {
		t.Fatalf("modules=%+v err=%v", mods, err)
	}
	rep, err := ToggleFail2banModule(context.Background(), Fail2banModuleToggleSpec{
		Root: root, AllowContainerWrites: true, Name: "sshd", Enable: false,
	})
	if err != nil || rep.Enabled {
		t.Fatalf("toggle rep=%+v err=%v", rep, err)
	}
	body, _ := os.ReadFile(modFile)
	if !strings.Contains(string(body), "enabled = false") {
		t.Fatalf("enabled not rewritten: %s", body)
	}
	ruleRep, err := AddFail2banCustomRule(context.Background(), Fail2banRuleSpec{
		Root: root, AllowContainerWrites: true, Name: "custom-jail", Filter: "custom-filter",
		LogPath: "/var/log/custom.log", MaxRetry: 7, BanTime: 3600,
	})
	if err != nil {
		t.Fatalf("add rule: %v", err)
	}
	ruleBody, err := os.ReadFile(ruleRep.File)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[custom-jail]", "filter   = custom-filter", "logpath  = /var/log/custom.log", "maxretry = 7", "bantime  = 3600"} {
		if !strings.Contains(string(ruleBody), want) {
			t.Fatalf("rule missing %q: %s", want, ruleBody)
		}
	}
	if _, err := AddFail2banCustomRule(context.Background(), Fail2banRuleSpec{
		Root: root, AllowContainerWrites: true, Name: "custom-jail", Filter: "f", LogPath: "/tmp/x",
	}); err == nil {
		t.Fatal("existing rule without --force must be refused")
	}
	// Validation seam rejects candidates before any write.
	stub.rejectTest = true
	if _, err := AddFail2banCustomRule(context.Background(), Fail2banRuleSpec{
		Root: root, AllowContainerWrites: true, Name: "rejected", Filter: "f", LogPath: "/tmp/x",
	}); err == nil {
		t.Fatal("validator rejection must fail")
	}
	if _, err := os.Stat(filepath.Join(jailDir, "rejected.local")); !os.IsNotExist(err) {
		t.Fatal("rejected rule must not be written")
	}
}
