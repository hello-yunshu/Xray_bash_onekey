package schedule

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTakeOverLegacyCronRemovesProjectLines(t *testing.T) {
	root := t.TempDir()
	cron := filepath.Join(root, "var/spool/cron/crontabs/root")
	if err := os.MkdirAll(filepath.Dir(cron), 0o750); err != nil {
		t.Fatal(err)
	}
	body := "MAILTO=\"\"\n0 1 * * * /etc/idleleo/scripts/auto_update.sh >/dev/null 2>&1\n30 3 * * * /usr/bin/echo keep-me\n0 2 * * * /etc/idleleo/scripts/ssl_update.sh\n"
	if err := os.WriteFile(cron, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := takeOverLegacyCron(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 2 {
		t.Fatalf("removed=%v, want 2 project lines", removed)
	}
	after, err := os.ReadFile(cron)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(after), "auto_update.sh") || strings.Contains(string(after), "ssl_update.sh") {
		t.Fatalf("legacy cron lines survived: %s", after)
	}
	if !strings.Contains(string(after), "keep-me") || !strings.Contains(string(after), "MAILTO") {
		t.Fatalf("unrelated cron lines lost: %s", after)
	}
	st, _ := os.Stat(cron)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("cron mode=%o, want 600", st.Mode().Perm())
	}
}

func TestInstallTakesOverLegacyCronByDefaultAndBridgeCanPreserveIt(t *testing.T) {
	seed := func() string {
		root := t.TempDir()
		cron := filepath.Join(root, "var/spool/cron/crontabs/root")
		if err := os.MkdirAll(filepath.Dir(cron), 0o750); err != nil {
			t.Fatal(err)
		}
		body := "0 1 * * * /etc/idleleo/scripts/auto_update.sh\n30 3 * * * /usr/bin/echo keep-me\n"
		if err := os.WriteFile(cron, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return root
	}
	root := seed()
	rep, err := Install(context.Background(), InstallOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.LegacyCronRemoved) != 1 {
		t.Fatalf("removed=%v, want 1 legacy cron line", rep.LegacyCronRemoved)
	}
	body, _ := os.ReadFile(filepath.Join(root, "var/spool/cron/crontabs/root"))
	if strings.Contains(string(body), "auto_update.sh") || !strings.Contains(string(body), "keep-me") {
		t.Fatalf("legacy cron takeover wrong: %s", body)
	}
	root2 := seed()
	rep, err = Install(context.Background(), InstallOptions{Root: root2, SkipLegacyCronTakeover: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.LegacyCronRemoved) != 0 {
		t.Fatalf("bridge mode removed cron: %v", rep.LegacyCronRemoved)
	}
	body, _ = os.ReadFile(filepath.Join(root2, "var/spool/cron/crontabs/root"))
	if !strings.Contains(string(body), "auto_update.sh") {
		t.Fatalf("bridge mode lost legacy cron: %s", body)
	}
}

func TestAutoUpdateJobReportsExplicitDegradationWithoutChannels(t *testing.T) {
	res := autoUpdateJob(context.Background(), t.TempDir(), "2026-12-20T00:00:00Z", nil)
	if res.Result != "degraded" || !strings.Contains(res.Detail, "explicit") {
		t.Fatalf("unconfigured auto-update must be an explicit degradation: %+v", res)
	}
}
