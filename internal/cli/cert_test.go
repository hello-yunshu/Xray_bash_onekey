package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/acme"
)

func TestCertStatusIsReadOnlyAndReportsMissing(t *testing.T) {
	root := t.TempDir()
	var out, errOut bytes.Buffer
	code := xrayCertStatus(context.Background(), Options{Out: &out, Err: &errOut},
		config{root: root, lang: "en"}, []string{"--json"})
	if code != 0 {
		t.Fatalf("status code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	var report certStatusReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Certificate.Missing || report.Renewal.Alert || report.Renewal.Timer != "not-installed" {
		t.Fatalf("status report = %+v, want missing cert and no renewal timer", report)
	}
	if report.KeyPresent {
		t.Fatal("status reported keyPresent=true although no key file exists")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("read-only status wrote to root: %v", entries)
	}
}

func TestCertStatusSucceedsWhenManagedConfDirExistsButScheduleMissing(t *testing.T) {
	root := t.TempDir()
	// A normal install creates etc/idleleo before any renewal schedule exists.
	if err := os.MkdirAll(filepath.Join(root, "etc", "idleleo", "schedule"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := xrayCertStatus(context.Background(), Options{Out: &out, Err: &errOut},
		config{root: root, lang: "en"}, []string{"--json"})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("status code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	var report certStatusReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Certificate.Missing || report.Renewal.Timer != "not-installed" || report.Renewal.Configured {
		t.Fatalf("status report = %+v, want missing cert and no renewal configuration", report)
	}
}

func captureCertSpec(t *testing.T, args ...string) acme.Config {
	t.Helper()
	spec, _ := captureCertRun(t, args...)
	return spec
}

func captureCertRun(t *testing.T, args ...string) (acme.Config, string) {
	t.Helper()
	origIssue, origRenew, origPreflight := acmeIssueFn, acmeRenewFn, acmePreflightFn
	t.Cleanup(func() { acmeIssueFn, acmeRenewFn, acmePreflightFn = origIssue, origRenew, origPreflight })

	var captured acme.Config
	stub := func(ctx context.Context, spec acme.Config) (acme.Result, error) {
		captured = spec
		return acme.Result{Domain: spec.Domain, Issued: true}, nil
	}
	acmeIssueFn, acmeRenewFn = stub, stub
	acmePreflightFn = func(context.Context, acme.Config) error { return nil }

	var out, errOut bytes.Buffer
	code := xrayCert(context.Background(),
		Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		append([]string{"issue", "--domain", "example.com", "--webroot", "/tmp/web",
			"--cert-out", "/tmp/xray.crt", "--key-out", "/tmp/xray.key"}, args...))
	if code != 0 {
		t.Fatalf("xrayCert code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	return captured, out.String()
}

func TestCertDefaultsToStaging(t *testing.T) {
	spec := captureCertSpec(t)
	if spec.DirectoryURL != acme.StagingDirectory {
		t.Fatalf("directory=%q", spec.DirectoryURL)
	}
}

func TestCertDNS01AndEABConfigWiring(t *testing.T) {
	origIssue, origRenew, origPreflight := acmeIssueFn, acmeRenewFn, acmePreflightFn
	t.Cleanup(func() { acmeIssueFn, acmeRenewFn, acmePreflightFn = origIssue, origRenew, origPreflight })
	var captured acme.Config
	stub := func(_ context.Context, spec acme.Config) (acme.Result, error) {
		captured = spec
		return acme.Result{Domain: spec.Domain, Issued: true}, nil
	}
	acmeIssueFn, acmeRenewFn = stub, stub
	acmePreflightFn = func(context.Context, acme.Config) error { return nil }

	secret := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"
	var out, errOut bytes.Buffer
	code := xrayCert(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"issue", "--domain", "*.example.com", "--challenge", "dns-01",
			"--dns-provider", "rfc2136", "--dns-nameserver", "127.0.0.1:5353", "--dns-zone", "example.com",
			"--dns-tsig-key", "acme", "--dns-tsig-secret", secret, "--dns-tsig-algorithm", "hmac-sha256",
			"--dns-resolver", "127.0.0.1:5353", "--dns-propagation-timeout", "45s", "--dns-polling-interval", "500ms",
			"--dns-skip-propagation-check",
			"--eab-kid", "kid-1", "--eab-hmac", secret,
			"--cert-out", "/tmp/xray.crt", "--key-out", "/tmp/xray.key",
			"--directory", "https://ca.example/dir"})
	if code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	if captured.Challenge != acme.DNS01Challenge || captured.DNSProvider != acme.DNSProviderRFC2136 ||
		captured.DNSNameserver != "127.0.0.1:5353" || captured.DNSZone != "example.com" ||
		captured.DNSTSIGKey != "acme" || captured.DNSTSIGSecret != secret || captured.DNSResolver != "127.0.0.1:5353" ||
		!captured.DNSSkipPropagationCheck || captured.DNSPropagationTimeout != 45*time.Second ||
		captured.DNSPollingInterval != 500*time.Millisecond || captured.EABKid != "kid-1" || captured.EABHMAC != secret {
		t.Fatalf("captured DNS/EAB spec = %+v", captured)
	}
	if strings.Contains(out.String(), secret) || strings.Contains(errOut.String(), secret) {
		t.Fatalf("secret leaked in cert output: out=%q err=%q", out.String(), errOut.String())
	}

	// Environment variables are the recommended carrier for secrets and mirror
	// the CLI flags.
	t.Setenv("IDLELEO_ACME_DNS_HOOK", "/bin/true")
	t.Setenv("IDLELEO_ACME_DNS_PROVIDER", "exec")
	t.Setenv("IDLELEO_ACME_EAB_KID", "env-kid")
	t.Setenv("IDLELEO_ACME_EAB_HMAC", secret)
	out.Reset()
	errOut.Reset()
	code = xrayCert(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"issue", "--domain", "*.example.com", "--challenge", "dns-01",
			"--cert-out", "/tmp/xray.crt", "--key-out", "/tmp/xray.key", "--directory", "https://ca.example/dir"})
	if code != 0 {
		t.Fatalf("env code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	if captured.DNSProvider != acme.DNSProviderExec || captured.DNSHook != "/bin/true" ||
		captured.EABKid != "env-kid" || captured.EABHMAC != secret {
		t.Fatalf("env captured spec = %+v", captured)
	}
}

func TestCertDNS01DryRunOutput(t *testing.T) {
	var out, errOut bytes.Buffer
	code := xrayCert(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"renew", "--domain", "*.example.com", "--challenge", "dns-01",
			"--dns-provider", "exec", "--dns-hook", "/bin/true", "--eab-kid", "kid-1", "--eab-hmac", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
			"--cert-out", "/tmp/idleleo-missing-dns.crt", "--key-out", "/tmp/idleleo-missing-dns.key",
			"--directory", "https://ca.example/dir", "--dry-run"})
	if code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	got := out.String()
	for _, want := range []string{"challenge: dns-01 (exec hook /bin/true)", "eab: kid=kid-1 (hmac configured)", "directory: https://ca.example/dir"} {
		if !strings.Contains(got, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "http-01") || strings.Contains(got, "MDEyMzQ1") {
		t.Fatalf("dry-run leaked HTTP-01 or EAB HMAC:\n%s", got)
	}
}

func TestCertInvalidChallengeAndDNSDurations(t *testing.T) {
	for _, args := range [][]string{
		{"issue", "--domain", "example.com", "--webroot", "/tmp/web", "--cert-out", "/tmp/c", "--key-out", "/tmp/k", "--challenge", "bogus"},
		{"issue", "--domain", "*.example.com", "--challenge", "dns-01", "--dns-provider", "exec", "--dns-hook", "/bin/true", "--cert-out", "/tmp/c", "--key-out", "/tmp/k", "--dns-propagation-timeout", "nope"},
		{"issue", "--domain", "*.example.com", "--challenge", "dns-01", "--dns-provider", "exec", "--dns-hook", "/bin/true", "--cert-out", "/tmp/c", "--key-out", "/tmp/k", "--dns-polling-interval", "0s"},
	} {
		var out, errOut bytes.Buffer
		if code := xrayCert(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"}, args); code != 2 {
			t.Fatalf("%v code=%d err=%s, want 2", args, code, errOut.String())
		}
	}
}

func TestCertProductionFlag(t *testing.T) {
	spec := captureCertSpec(t, "--production")
	if spec.DirectoryURL != acme.ProductionDirectory {
		t.Fatalf("directory=%q", spec.DirectoryURL)
	}
}

func TestCertDirectoryEnvOverride(t *testing.T) {
	t.Setenv("IDLELEO_ACME_DIRECTORY", "https://ca.example/dir")
	spec := captureCertSpec(t)
	if spec.DirectoryURL != "https://ca.example/dir" {
		t.Fatalf("directory=%q", spec.DirectoryURL)
	}
}

func TestCertExplicitDirectoryWins(t *testing.T) {
	t.Setenv("IDLELEO_ACME_DIRECTORY", "https://ca.example/dir")
	spec := captureCertSpec(t, "--directory", "https://explicit.example/dir")
	if spec.DirectoryURL != "https://explicit.example/dir" {
		t.Fatalf("directory=%q", spec.DirectoryURL)
	}
}

func TestCertAccountStateDefaultsOutsideCertTree(t *testing.T) {
	spec := captureCertSpec(t)
	wantKey := "/etc/idleleo/acme/account.key"
	wantState := "/etc/idleleo/acme/account.json"
	if spec.AccountKeyFile != wantKey || spec.StateFile != wantState {
		t.Fatalf("account paths = %q, %q; want %q, %q",
			spec.AccountKeyFile, spec.StateFile, wantKey, wantState)
	}
}

func TestCertProductionRunsStagingPreflightByDefault(t *testing.T) {
	origIssue, origPreflight := acmeIssueFn, acmePreflightFn
	t.Cleanup(func() { acmeIssueFn, acmePreflightFn = origIssue, origPreflight })
	calls := 0
	acmeIssueFn = func(_ context.Context, spec acme.Config) (acme.Result, error) {
		return acme.Result{Domain: spec.Domain, Issued: true}, nil
	}
	acmePreflightFn = func(_ context.Context, spec acme.Config) error {
		calls++
		if spec.DirectoryURL != acme.ProductionDirectory {
			t.Fatalf("preflight directory=%q", spec.DirectoryURL)
		}
		return nil
	}
	var out, errOut bytes.Buffer
	code := xrayCert(context.Background(),
		Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"issue", "--domain", "example.com", "--webroot", "/tmp/web",
			"--cert-out", "/tmp/xray.crt", "--key-out", "/tmp/xray.key", "--production"})
	if code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	if calls != 1 {
		t.Fatalf("staging preflight calls = %d, want 1", calls)
	}
}

func runCertExpectPreflight(t *testing.T, want bool, extra ...string) {
	t.Helper()
	origIssue, origPreflight := acmeIssueFn, acmePreflightFn
	t.Cleanup(func() { acmeIssueFn, acmePreflightFn = origIssue, origPreflight })
	acmeIssueFn = func(_ context.Context, spec acme.Config) (acme.Result, error) {
		return acme.Result{Domain: spec.Domain, Issued: true}, nil
	}
	called := false
	acmePreflightFn = func(context.Context, acme.Config) error { called = true; return nil }

	var out, errOut bytes.Buffer
	args := append([]string{"issue", "--domain", "example.com", "--webroot", "/tmp/web",
		"--cert-out", "/tmp/xray.crt", "--key-out", "/tmp/xray.key", "--production"}, extra...)
	if code := xrayCert(context.Background(), Options{Out: &out, Err: &errOut},
		config{root: "/", lang: "en"}, args); code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	if called != want {
		t.Fatalf("staging preflight called=%v, want %v", called, want)
	}
}

func TestCertNoStagingCheckSkipsPreflight(t *testing.T) {
	runCertExpectPreflight(t, false, "--no-staging-check")
}

func TestCertExplicitDirectorySkipsPreflight(t *testing.T) {
	runCertExpectPreflight(t, false, "--directory", "https://harness.example/dir")
}

func TestCertRenewDryRunDoesNotContactCA(t *testing.T) {
	origIssue, origRenew, origPreflight := acmeIssueFn, acmeRenewFn, acmePreflightFn
	t.Cleanup(func() { acmeIssueFn, acmeRenewFn, acmePreflightFn = origIssue, origRenew, origPreflight })
	acmeIssueFn = func(context.Context, acme.Config) (acme.Result, error) {
		t.Fatal("issue must not run during dry-run")
		return acme.Result{}, nil
	}
	acmeRenewFn = func(context.Context, acme.Config) (acme.Result, error) {
		t.Fatal("renew must not run during dry-run")
		return acme.Result{}, nil
	}
	acmePreflightFn = func(context.Context, acme.Config) error { return nil }

	var out, errOut bytes.Buffer
	code := xrayCert(context.Background(),
		Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"renew", "--domain", "example.com", "--webroot", "/tmp/web",
			"--cert-out", "/tmp/idleleo-missing-test.crt", "--key-out", "/tmp/idleleo-missing-test.key",
			"--dry-run"})
	if code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	got := out.String()
	for _, want := range []string{"state=missing", "challenge: http-01", "directory:", "reload:"} {
		if !strings.Contains(got, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, got)
		}
	}
}

// A user-managed pair without --takeover is refused by Issue, so the CLI must
// not spend a staging order before failing.
func TestCertUserManagedSkipsStagingPreflight(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "xray.crt")
	if err := acme.MarkUserManaged(certFile); err != nil {
		t.Fatal(err)
	}

	origIssue, origPreflight := acmeIssueFn, acmePreflightFn
	t.Cleanup(func() { acmeIssueFn, acmePreflightFn = origIssue, origPreflight })
	issueCalls := 0
	acmeIssueFn = func(_ context.Context, spec acme.Config) (acme.Result, error) {
		issueCalls++
		return acme.Result{Domain: spec.Domain, Issued: true}, nil
	}
	preflightCalls := 0
	acmePreflightFn = func(context.Context, acme.Config) error {
		preflightCalls++
		return nil
	}

	var out, errOut bytes.Buffer
	code := xrayCert(context.Background(),
		Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"issue", "--domain", "example.com", "--webroot", "/tmp/web",
			"--cert-out", certFile, "--key-out", filepath.Join(dir, "xray.key"),
			"--production"})
	if code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	if preflightCalls != 0 || issueCalls != 1 {
		t.Fatalf("preflight=%d issue=%d, want 0/1", preflightCalls, issueCalls)
	}
}

// --takeover means the operator asked this manager to adopt the pair, so the
// staging preflight must run again before the production order.
func TestCertTakeoverRunsStagingPreflight(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "xray.crt")
	if err := acme.MarkUserManaged(certFile); err != nil {
		t.Fatal(err)
	}

	origIssue, origPreflight := acmeIssueFn, acmePreflightFn
	t.Cleanup(func() { acmeIssueFn, acmePreflightFn = origIssue, origPreflight })
	acmeIssueFn = func(_ context.Context, spec acme.Config) (acme.Result, error) {
		if !spec.Takeover {
			t.Fatal("spec.Takeover = false, want true")
		}
		return acme.Result{Domain: spec.Domain, Issued: true}, nil
	}
	preflightCalls := 0
	acmePreflightFn = func(context.Context, acme.Config) error {
		preflightCalls++
		return nil
	}

	var out, errOut bytes.Buffer
	code := xrayCert(context.Background(),
		Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"issue", "--domain", "example.com", "--webroot", "/tmp/web",
			"--cert-out", certFile, "--key-out", filepath.Join(dir, "xray.key"),
			"--production", "--takeover"})
	if code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	if preflightCalls != 1 {
		t.Fatalf("preflight=%d, want 1", preflightCalls)
	}
}

// TestRunLegacyScriptDoesNotInheritCallerEnv pins F-02: the legacy acme.sh
// subprocess must not receive the caller's proxy variables, BASH_ENV or other
// operator environment; only the fixed minimal env is passed.
func TestRunLegacyScriptDoesNotInheritCallerEnv(t *testing.T) {
	dir := t.TempDir()
	envLog := filepath.Join(dir, "env.log")
	hook := filepath.Join(dir, "hook.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n/usr/bin/env >> '"+envLog+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDLELEO_AUDIT_LEAK", "present")
	t.Setenv("http_proxy", "http://127.0.0.1:9999")
	out, err := runLegacyScript(context.Background(), dir, []string{hook})
	if err != nil {
		t.Fatalf("run legacy script: %v: %s", err, out)
	}
	raw, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"IDLELEO_AUDIT_LEAK", "http_proxy"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("caller env leaked into subprocess: %q in %q", leak, raw)
		}
	}
	for _, want := range []string{
		"HOME=" + dir,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("minimal env missing %q in %q", want, raw)
		}
	}
}
