package legacybridge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const certPlanTestCron = "0 4 * * * /bin/bash /etc/idleleo/scripts/ssl_update.sh >/dev/null 2>&1"

func certPlanFixture(t *testing.T) CertRenewalPlanInput {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{
		"root/.acme.sh/node.local_ecc",
		"root/.acme.sh/ca/acme.example/directory",
		"var/www/acme",
	} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	conf := "Le_API='https://acme.example/directory'\nLe_Webroot='/var/www/acme'\n"
	if err := os.WriteFile(filepath.Join(root, "root/.acme.sh/node.local_ecc/node.local.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECKey(t, key)})
	keyPath := filepath.Join(root, "root/.acme.sh/ca/acme.example/directory/account.key")
	if err := os.WriteFile(keyPath, keyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	keyHash := sha256.Sum256(keyBytes)
	caConf := "ACCOUNT_URL='https://acme.example/acct/1'\nCA_KEY_HASH='" + base64.StdEncoding.EncodeToString(keyHash[:]) + "'\n"
	if err := os.WriteFile(filepath.Join(root, "root/.acme.sh/ca/acme.example/directory/ca.conf"), []byte(caConf), 0o600); err != nil {
		t.Fatal(err)
	}
	return CertRenewalPlanInput{
		Root:                       root,
		Host:                       "node.local",
		CurrentEntryIsLegacy:       true,
		CronSnapshotAvailable:      true,
		Crontab:                    certPlanTestCron,
		CronEnvironment:            []string{"HOME=/root"},
		OtherRenewalSourcesAudited: true,
	}
}

func TestInspectOtherRenewalSources(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/cron.d/acme-renew", "17 3 * * * root /root/.acme.sh/acme.sh --cron\n")
	write("usr/lib/systemd/system/acme-renew.service", "[Service]\nExecStart=/root/.acme.sh/acme.sh --cron\n")
	write("etc/systemd/system/idleleo-schedule.service", "[Service]\nExecStart=/usr/bin/idleleo schedule run\n")
	writers, complete := inspectOtherRenewalSources(root)
	if !complete {
		t.Fatalf("known standard sources were not fully inspected: %v", writers)
	}
	if len(writers) != 3 || writers[0] != "etc/cron.d/acme-renew" || writers[1] != "etc/systemd/system/idleleo-schedule.service" || writers[2] != "usr/lib/systemd/system/acme-renew.service" {
		t.Fatalf("renewal writer inventory = %v", writers)
	}
}

func TestInspectOtherRenewalSourcesAllowsSafeSystemdUnitLinks(t *testing.T) {
	root := t.TempDir()
	unit := filepath.Join(root, "usr/lib/systemd/system/renewal.timer")
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Timer]\nOnCalendar=daily\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wants := filepath.Join(root, "etc/systemd/system/timers.target.wants")
	if err := os.MkdirAll(wants, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(unit, filepath.Join(wants, "renewal.timer")); err != nil {
		t.Fatal(err)
	}
	masked := filepath.Join(root, "lib/systemd/system/disabled.service")
	if err := os.MkdirAll(filepath.Dir(masked), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", masked); err != nil {
		t.Fatal(err)
	}
	writers, complete := inspectOtherRenewalSources(root)
	if !complete || len(writers) != 0 {
		t.Fatalf("safe unit links were not handled: complete=%t writers=%v", complete, writers)
	}
}

func TestInspectOtherRenewalSourcesRejectsExternalSystemdUnitLink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	unit := filepath.Join(outside, "renewal.service")
	if err := os.WriteFile(unit, []byte("[Service]\nExecStart=/usr/bin/true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "etc/systemd/system/renewal.service")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(unit, link); err != nil {
		t.Fatal(err)
	}
	if _, complete := inspectOtherRenewalSources(root); complete {
		t.Fatal("external systemd unit link was trusted")
	}
}

func TestInspectOtherRenewalSourcesAllowsUsrMergeLibAlias(t *testing.T) {
	root := t.TempDir()
	unit := filepath.Join(root, "usr/lib/systemd/system/renewal.timer")
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Timer]\nOnCalendar=daily\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	writers, complete := inspectOtherRenewalSources(root)
	if !complete || len(writers) != 0 {
		t.Fatalf("safe usr-merge alias was not handled: complete=%t writers=%v", complete, writers)
	}
}

func TestInspectOtherRenewalSourcesRejectsSymlinkedDirectory(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "renew"), []byte("acme.sh --cron\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	writers, complete := inspectOtherRenewalSources(root)
	if complete || len(writers) != 0 {
		t.Fatalf("symlinked source directory was trusted: complete=%t writers=%v", complete, writers)
	}
}

func TestInspectOtherRenewalSourcesRejectsNestedCronDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "etc/cron.d/nested/renew")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("acme.sh --cron\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, complete := inspectOtherRenewalSources(root); complete {
		t.Fatal("nested cron source directory was silently omitted from inventory")
	}
}

func TestCertPlanEnvironmentStopsAtRenewalEntry(t *testing.T) {
	got := certPlanEnvironmentBeforeSSL("HOME=/root\n0 2 * * * /bin/true\nPATH=/usr/bin\n0 4 * * * /etc/idleleo/scripts/ssl_update.sh\nHOME=/late\n")
	if strings.Join(got, ",") != "HOME=/root,PATH=/usr/bin" {
		t.Fatalf("environment before ssl entry = %v", got)
	}
}

func TestCertPlanAccountKeyRelativeMatchesAcmeShLayout(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "root/.acme.sh")
	key := filepath.Join(home, "ca/acme.example/directory/account.key")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := certPlanAccountKeyRelative(home, root, "https://acme.example:14000/directory?profile=staging")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join("root", ".acme.sh", "ca", "acme.example", "directory", "account.key"); got != want {
		t.Fatalf("account key path = %q, want %q", got, want)
	}
}

func TestCertPlanAcceptsACMEDirectoryQueryAndIgnoresItForKeyPath(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "root/.acme.sh")
	key := filepath.Join(home, "ca/acme.example/directory/account.key")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	const raw = "https://acme.example:14000/directory?profile=staging"
	if err := certPlanCA(raw); err != nil {
		t.Fatalf("explicit HTTPS CA directory with query was rejected: %v", err)
	}
	got, err := certPlanAccountKeyRelative(home, root, raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join("root", ".acme.sh", "ca", "acme.example", "directory", "account.key"); got != want {
		t.Fatalf("account key path = %q, want %q", got, want)
	}
}

func TestInspectCertRenewalPlanSingleWriter(t *testing.T) {
	in := certPlanFixture(t)
	plan := InspectCertRenewalPlan(in)
	if !plan.InventoryComplete || len(plan.Blockers) != 0 {
		t.Fatalf("valid isolated renewal inventory blocked: %+v", plan)
	}
	if plan.Domain != "node.local" || plan.CronSchedule != "0 4 * * *" || plan.ScannedDomains != 1 {
		t.Fatalf("unexpected plan identity: %+v", plan)
	}
	if plan.ACMEDirectory != "https://acme.example/directory" {
		t.Fatalf("ACME directory = %q", plan.ACMEDirectory)
	}
	if plan.CertWebroot != filepath.Join(in.Root, "var/www/acme") {
		t.Fatalf("webroot = %q", plan.CertWebroot)
	}
	keyBytes, err := os.ReadFile(filepath.Join(in.Root, "root/.acme.sh/ca/acme.example/directory/account.key"))
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(keyBytes)
	if plan.AccountKeyFingerprint != hex.EncodeToString(want[:]) {
		t.Fatalf("account key fingerprint = %q", plan.AccountKeyFingerprint)
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), string(keyBytes)) {
		t.Fatal("account private-key contents leaked into the plan")
	}
}

func mustECKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInspectCertRenewalPlanFailsClosed(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, *CertRenewalPlanInput)
	}{
		{
			name:   "missing host",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) { in.Host = "" },
		},
		{
			name: "multiple cron writers",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) {
				in.Crontab += "\n30 5 * * * /bin/bash /etc/idleleo/scripts/ssl_update.sh >/dev/null 2>&1"
			},
		},
		{
			name: "other renewal source",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) {
				in.OtherRenewalWriters = []string{"/etc/cron.d/acme: acme.sh --cron"}
			},
		},
		{
			name: "multiple acme domains",
			mutate: func(t *testing.T, in *CertRenewalPlanInput) {
				dir := filepath.Join(in.Root, "root/.acme.sh/other.example_ecc")
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				conf := "Le_API='https://acme.example/directory'\nLe_Webroot='/var/www/acme'\n"
				if err := os.WriteFile(filepath.Join(dir, "other.example.conf"), []byte(conf), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "dynamic cron environment",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) {
				in.CronEnvironment = []string{"HOME=$(id)"}
			},
		},
		{
			name: "update lock bypass environment",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) {
				in.CronEnvironment = []string{"HOME=/root", "IDLELEO_UPDATE_LOCK_HELD=1"}
			},
		},
		{
			name:   "non legacy entry",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) { in.CurrentEntryIsLegacy = false },
		},
		{
			name:   "missing root crontab snapshot",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) { in.CronSnapshotAvailable = false },
		},
		{
			name: "account key outside acme home",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) {
				in.AccountKeyPath = "var/www/acme/not-account.key"
				if err := os.WriteFile(filepath.Join(in.Root, in.AccountKeyPath), []byte("not an account key"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "account key permissions too broad",
			mutate: func(t *testing.T, in *CertRenewalPlanInput) {
				key := filepath.Join(in.Root, "root/.acme.sh/ca/acme.example/directory/account.key")
				if err := os.Chmod(key, 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlink webroot",
			mutate: func(t *testing.T, in *CertRenewalPlanInput) {
				webroot := filepath.Join(in.Root, "var/www/acme")
				if err := os.Rename(webroot, filepath.Join(in.Root, "var/www/real-acme")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("real-acme", webroot); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "escaping acme home",
			mutate: func(_ *testing.T, in *CertRenewalPlanInput) {
				in.CronEnvironment = []string{"IDLELEO_ACME_HOME=/../../outside/.acme.sh"}
			},
		},
		{
			name: "unsupported acme config syntax",
			mutate: func(t *testing.T, in *CertRenewalPlanInput) {
				conf := "Le_API=$(curl https://ca.invalid)\nLe_Webroot='/var/www/acme'\n"
				path := filepath.Join(in.Root, "root/.acme.sh/node.local_ecc/node.local.conf")
				if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "missing required config field",
			mutate: func(t *testing.T, in *CertRenewalPlanInput) {
				conf := "Le_API='https://acme.example/directory'\n"
				path := filepath.Join(in.Root, "root/.acme.sh/node.local_ecc/node.local.conf")
				if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := certPlanFixture(t)
			tt.mutate(t, &in)
			plan := InspectCertRenewalPlan(in)
			if plan.InventoryComplete || len(plan.Blockers) == 0 {
				t.Fatalf("unsafe input was accepted: %+v", plan)
			}
		})
	}
}
