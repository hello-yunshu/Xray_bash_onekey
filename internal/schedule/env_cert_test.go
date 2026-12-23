package schedule

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAlertWebhookEnvOverride(t *testing.T) {
	t.Setenv("IDLELEO_ALERT_WEBHOOK", "")
	t.Setenv("ALERT_WEBHOOK", "")
	if got := AlertWebhookEnvOverride(); got != "" {
		t.Fatalf("unexpected override %q", got)
	}
	t.Setenv("ALERT_WEBHOOK", "https://hooks.example.test/a")
	if got := AlertWebhookEnvOverride(); got != "https://hooks.example.test/a" {
		t.Fatalf("ALERT_WEBHOOK not honored: %q", got)
	}
	t.Setenv("IDLELEO_ALERT_WEBHOOK", "https://hooks.example.test/b")
	if got := AlertWebhookEnvOverride(); got != "https://hooks.example.test/b" {
		t.Fatalf("IDLELEO_ALERT_WEBHOOK should win: %q", got)
	}
}

func TestCertRenewalSchedulerStatusAndRenewalDays(t *testing.T) {
	root := t.TempDir()
	// No scheduler configured: assertion must fail but Status still returns.
	rep, err := Status(context.Background(), root)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if rep.CertRenewalAssertErr == "" {
		t.Fatal("expected certRenewalAssertError on empty root")
	}
	lines := strings.Join(rep.SummaryLines(), "\n")
	if !strings.Contains(lines, "certRenewalAssert=failed") {
		t.Fatalf("summary missing assertion failure: %s", lines)
	}

	// Configure an acme.sh cron line in the root crontab and a good renewal day.
	cronDir := filepath.Join(root, "var/spool/cron/crontabs")
	if err := os.MkdirAll(cronDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cron := "0 4 * * * /root/.acme.sh/acme.sh --cron\n"
	if err := os.WriteFile(filepath.Join(cronDir, "root"), []byte(cron), 0o600); err != nil {
		t.Fatal(err)
	}
	acmeDir := filepath.Join(root, "root/.acme.sh")
	if err := os.MkdirAll(acmeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acmeDir, "account.conf"), []byte("Le_RenewalDays=60\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = Status(context.Background(), root)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if len(rep.CertRenewalEntries) == 0 {
		t.Fatalf("expected cert renewal entries, got %+v", rep)
	}
	if rep.CertRenewalAssertErr != "" {
		t.Fatalf("unexpected assertion error: %s", rep.CertRenewalAssertErr)
	}

	// Too-long renewal window must fail the assertion.
	if err := os.WriteFile(filepath.Join(acmeDir, "account.conf"), []byte("Le_RenewalDays=61\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AssertCertRenewalScheduler(root); err == nil || !strings.Contains(err.Error(), "60-day") {
		t.Fatalf("expected renewal-window error, got %v", err)
	}
}
