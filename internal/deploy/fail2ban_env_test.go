package deploy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// These tests make the sshd-jail environment dependency deterministic: the
// init system is injected through serviceQuery/serviceCommand and the journal
// probe through sshJournalReadable, so every branch can be exercised without a
// real sshd, systemd or journal. They complement F20's real-host integration
// run, which keeps using the actual /etc/fail2ban tree.

func treeDigest(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	var paths []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		paths = append(paths, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	sort.Strings(paths)
	for _, rel := range paths {
		body, readErr := os.ReadFile(filepath.Join(root, rel))
		if readErr != nil {
			t.Fatalf("read %s: %v", rel, readErr)
		}
		fmt.Fprintf(h, "%s\x00%x\n", rel, sha256.Sum256(body))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func jailByName(report Fail2banReport) map[string]JailState {
	out := map[string]JailState{}
	for _, jail := range report.Jails {
		out[jail.Name] = jail
	}
	return out
}

// stubSSHEnvironment drives the sshd predicate: active maps a unit name to the
// string systemctl would print; anything else answers "inactive". journalOK
// controls whether journalctl is treated as readable, and calls records the
// probed units.
func stubSSHEnvironment(t *testing.T, active map[string]string, journalOK bool) *[]string {
	t.Helper()
	calls := []string{}
	stubService(t,
		func(context.Context, ...string) error { return nil },
		func(_ context.Context, args ...string) string {
			if len(args) == 2 && args[0] == "is-active" {
				if state, ok := active[args[1]]; ok {
					return state
				}
				return "inactive"
			}
			return ""
		})
	old := sshJournalReadable
	sshJournalReadable = func(_ context.Context, unit string) bool {
		calls = append(calls, unit)
		return journalOK
	}
	t.Cleanup(func() { sshJournalReadable = old })
	return &calls
}

func TestFail2banSSHMatrix(t *testing.T) {
	cases := []struct {
		name           string
		active         map[string]string
		journalOK      bool
		wantWritten    bool
		wantReason     string
		wantProbedUnit string
	}{
		{
			name:           "sshd service active with readable journal writes sshd jail",
			active:         map[string]string{"sshd": "active"},
			journalOK:      true,
			wantWritten:    true,
			wantProbedUnit: "sshd",
		},
		{
			name:           "ssh service active with readable journal writes sshd jail",
			active:         map[string]string{"ssh": "active"},
			journalOK:      true,
			wantWritten:    true,
			wantProbedUnit: "ssh",
		},
		{
			name:        "no active ssh unit skips sshd jail even if logs exist",
			active:      map[string]string{},
			journalOK:   true,
			wantWritten: false,
			wantReason:  "no active ssh/sshd unit",
		},
		{
			name:           "active unit without readable SSH journal skips sshd jail",
			active:         map[string]string{"sshd": "active"},
			journalOK:      false,
			wantWritten:    false,
			wantReason:     "journal is not readable",
			wantProbedUnit: "sshd",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := sandbox(t)
			seedFail2banPackage(t, root)
			seedNginxLogs(t, root, "access.log", "sni_error.log", "tls_error.log")
			stubFail2ban(t, &fail2banStub{}, "203.0.113.7")
			calls := stubSSHEnvironment(t, tc.active, tc.journalOK)

			report, err := InstallFail2ban(context.Background(), Fail2banSpec{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			sshd := jailByName(report)["sshd"]
			if sshd.Written != tc.wantWritten {
				t.Fatalf("sshd.Written = %v, want %v (reason=%q)", sshd.Written, tc.wantWritten, sshd.Reason)
			}
			if tc.wantWritten {
				if sshd.Reason != "" {
					t.Fatalf("written sshd jail carries a reason: %q", sshd.Reason)
				}
				if report.SSHClientIP != "203.0.113.7" {
					t.Fatalf("SSHClientIP = %q, want the active-sshd hint", report.SSHClientIP)
				}
			} else {
				if !strings.Contains(sshd.Reason, tc.wantReason) {
					t.Fatalf("sshd.Reason = %q, want %q", sshd.Reason, tc.wantReason)
				}
				if report.SSHClientIP != "" || report.TrustHint != "" {
					t.Fatalf("skipped sshd jail must not suggest trust: ip=%q hint=%q", report.SSHClientIP, report.TrustHint)
				}
			}
			sshdPath := filepath.Join(root, "etc/fail2ban/jail.d/sshd.local")
			_, statErr := os.Stat(sshdPath)
			if tc.wantWritten && statErr != nil {
				t.Fatalf("sshd.local missing: %v", statErr)
			}
			if !tc.wantWritten && !os.IsNotExist(statErr) {
				t.Fatalf("sshd.local must not be written when skipped (stat err=%v)", statErr)
			}
			manifest := loadFail2banManifest(mustPaths(t, root))
			if got := manifest.contains("etc/fail2ban/jail.d/sshd.local"); got != tc.wantWritten {
				t.Fatalf("manifest sshd entry = %v, want %v", got, tc.wantWritten)
			}
			if tc.wantProbedUnit == "" {
				if len(*calls) != 0 {
					t.Fatalf("journal probe must not run without an active unit, calls=%v", *calls)
				}
			} else if len(*calls) != 1 || (*calls)[0] != tc.wantProbedUnit {
				t.Fatalf("journal probe calls = %v, want [%s]", *calls, tc.wantProbedUnit)
			}
		})
	}
}

func TestFail2banReusesPackageSSHDJail(t *testing.T) {
	root := sandbox(t)
	seedFail2banPackage(t, root)
	seedNginxLogs(t, root, "access.log", "sni_error.log", "tls_error.log")
	stubFail2ban(t, &fail2banStub{}, "203.0.113.7")
	stubSSHEnvironment(t, map[string]string{"sshd": "active"}, true)

	// Debian 13 ships jail.d/defaults-debian.conf with an enabled [sshd] jail.
	// Writing a second [sshd] section in jail.d makes fail2ban 1.1 refuse to
	// start (DuplicateJailException), so the manager must reuse the package one.
	defaults := filepath.Join(root, "etc/fail2ban/jail.d/defaults-debian.conf")
	if err := os.MkdirAll(filepath.Dir(defaults), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defaults, []byte("[DEFAULT]\nbanaction = nftables\n\n[sshd]\nbackend = systemd\nenabled = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := InstallFail2ban(context.Background(), Fail2banSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	sshd := jailByName(report)["sshd"]
	if sshd.Written {
		t.Fatalf("sshd jail must not be duplicated: %+v", sshd)
	}
	if !strings.Contains(sshd.Reason, "already defined in etc/fail2ban/jail.d/defaults-debian.conf") {
		t.Fatalf("sshd.Reason = %q, want the package-definition reason", sshd.Reason)
	}
	if _, statErr := os.Stat(filepath.Join(root, "etc/fail2ban/jail.d/sshd.local")); !os.IsNotExist(statErr) {
		t.Fatal("sshd.local must not be written when the package already defines [sshd]")
	}
	if strings.Contains(strings.Join(report.Warnings, "|"), "defaults-debian.conf") {
		t.Fatalf("reusing a package jail must not warn: %v", report.Warnings)
	}
}

func TestFail2banSandboxRootSkipsSystemdJournal(t *testing.T) {
	root := sandbox(t)
	seedFail2banPackage(t, root)
	seedNginxLogs(t, root, "access.log", "sni_error.log", "tls_error.log")
	stubFail2ban(t, &fail2banStub{}, "")
	stubSSHEnvironment(t, map[string]string{"sshd": "active"}, true)
	oldManaged := serviceManaged
	serviceManaged = func(string) bool { return false }
	t.Cleanup(func() { serviceManaged = oldManaged })

	report, err := InstallFail2ban(context.Background(), Fail2banSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	sshd := jailByName(report)["sshd"]
	if sshd.Written || !strings.Contains(sshd.Reason, "sandbox root: systemd journal is not reachable") {
		t.Fatalf("sandbox root sshd = %+v", sshd)
	}
	if report.ServiceRestarted {
		t.Fatal("sandbox root must not report a service restart")
	}
}

func TestFail2banNotInstalledState(t *testing.T) {
	oldLook := lookPathFail2ban
	lookPathFail2ban = func() (string, error) { return "", errors.New("executable file not found") }
	t.Cleanup(func() { lookPathFail2ban = oldLook })

	status, err := Fail2banStatusReport(context.Background())
	if err != nil {
		t.Fatalf("status must not fail when the package is absent: %v", err)
	}
	if status.Installed || len(status.Jails) != 0 {
		t.Fatalf("status = %+v, want installed=false", status)
	}
	root := sandbox(t)
	_, installErr := InstallFail2ban(context.Background(), Fail2banSpec{Root: root})
	if installErr == nil || !strings.Contains(installErr.Error(), "apt-get install -y fail2ban") {
		t.Fatalf("install err = %v, want copy-paste hint", installErr)
	}
	if _, statErr := os.Stat(filepath.Join(root, "etc/fail2ban")); !os.IsNotExist(statErr) {
		t.Fatal("install without fail2ban-client must write nothing")
	}
}

func TestFail2banInstalledButNotRunning(t *testing.T) {
	root := sandbox(t)
	seedFail2banPackage(t, root)
	seedNginxLogs(t, root, "access.log", "sni_error.log", "tls_error.log")
	stub := stubFail2ban(t, &fail2banStub{}, "")
	stubSSHEnvironment(t, map[string]string{"sshd": "active"}, true)
	oldRun := runFail2ban
	runFail2ban = func(_ context.Context, _ string, args ...string) (host.ExecResult, error) {
		stub.calls = append(stub.calls, strings.Join(args, " "))
		if len(args) > 0 && args[0] == "-c" {
			return host.ExecResult{}, nil
		}
		if len(args) > 0 && args[0] == "status" {
			return host.ExecResult{ExitCode: 255, Stderr: "Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?"}, nil
		}
		return host.ExecResult{}, nil
	}
	t.Cleanup(func() { runFail2ban = oldRun })

	if _, err := Fail2banStatusReport(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "fail2ban-client status failed") ||
		!strings.Contains(err.Error(), "Is fail2ban running") {
		t.Fatalf("status err = %v, want an explicit fail2ban-not-running error", err)
	}

	// A stopped daemon must not stop the config transaction; the restart
	// attempt is reported as a warning instead of a fake success.
	oldCmd := serviceCommand
	serviceCommand = func(_ context.Context, args ...string) error {
		if len(args) > 0 && args[0] == "restart" {
			return errors.New("systemctl restart fail2ban failed: Unit fail2ban.service not found")
		}
		return nil
	}
	t.Cleanup(func() { serviceCommand = oldCmd })
	report, err := InstallFail2ban(context.Background(), Fail2banSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if report.ServiceRestarted {
		t.Fatal("restart failure must not be reported as serviceRestarted=true")
	}
	if !strings.Contains(strings.Join(report.Warnings, "|"), "restart fail2ban failed") {
		t.Fatalf("warnings = %v, want an explicit restart warning", report.Warnings)
	}
	for _, rel := range []string{"jail.d/sshd.local", "jail.d/nginx-badbots.local", "jail.local"} {
		if _, statErr := os.Stat(filepath.Join(root, "etc/fail2ban", rel)); statErr != nil {
			t.Fatalf("%s missing after restart failure: %v", rel, statErr)
		}
	}
}

func TestFail2banRepeatInstallIsIdempotent(t *testing.T) {
	root := sandbox(t)
	seedFail2banPackage(t, root)
	seedNginxLogs(t, root, "access.log", "sni_error.log", "tls_error.log")
	stubFail2ban(t, &fail2banStub{}, "203.0.113.7")
	stubSSHEnvironment(t, map[string]string{"sshd": "active"}, true)

	first, err := InstallFail2ban(context.Background(), Fail2banSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !jailByName(first)["sshd"].Written {
		t.Fatal("first install did not write sshd.local")
	}
	tree1 := treeDigest(t, filepath.Join(root, "etc/fail2ban"))
	manifest1 := loadFail2banManifest(mustPaths(t, root))

	second, err := InstallFail2ban(context.Background(), Fail2banSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !jailByName(second)["sshd"].Written {
		t.Fatal("second install lost the sshd jail")
	}
	if tree2 := treeDigest(t, filepath.Join(root, "etc/fail2ban")); tree2 != tree1 {
		t.Fatalf("second install changed the tree: %s != %s", tree2, tree1)
	}
	manifest2 := loadFail2banManifest(mustPaths(t, root))
	if strings.Join(manifest2.Files, ",") != strings.Join(manifest1.Files, ",") {
		t.Fatalf("manifest drifted: %v -> %v", manifest1.Files, manifest2.Files)
	}
	seen := map[string]bool{}
	for _, rel := range manifest2.Files {
		if seen[rel] {
			t.Fatalf("manifest contains duplicate entry %s: %v", rel, manifest2.Files)
		}
		seen[rel] = true
	}
	if len(manifest2.Files) != 10 {
		t.Fatalf("manifest with sshd = %d files, want 10: %v", len(manifest2.Files), manifest2.Files)
	}
}

func TestFail2banForeignSSHDJailIsNotClobbered(t *testing.T) {
	root := sandbox(t)
	seedFail2banPackage(t, root)
	seedNginxLogs(t, root, "access.log", "sni_error.log", "tls_error.log")
	stubFail2ban(t, &fail2banStub{}, "")
	stubSSHEnvironment(t, map[string]string{"sshd": "active"}, true)

	foreign := filepath.Join(root, "etc/fail2ban/jail.d/sshd.local")
	if err := os.MkdirAll(filepath.Dir(foreign), 0o755); err != nil {
		t.Fatal(err)
	}
	const body = "[sshd]\nenabled = true\nmaxretry = 3\n"
	if err := os.WriteFile(foreign, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	report, err := InstallFail2ban(context.Background(), Fail2banSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	sshd := jailByName(report)["sshd"]
	if sshd.Written || !strings.Contains(sshd.Reason, "existing unowned file left untouched") {
		t.Fatalf("foreign sshd jail = %+v", sshd)
	}
	if got, _ := os.ReadFile(foreign); string(got) != body {
		t.Fatalf("foreign sshd.local was modified: %q", string(got))
	}
	if !strings.Contains(strings.Join(report.Warnings, "|"), "left "+foreign+" untouched") {
		t.Fatalf("warnings = %v, want the untouched-file warning", report.Warnings)
	}
	if loadFail2banManifest(mustPaths(t, root)).contains("etc/fail2ban/jail.d/sshd.local") {
		t.Fatal("a foreign sshd.local must not be recorded as owned")
	}
}

func TestFail2banUninstallPreservesOperatorConfigWithSSHD(t *testing.T) {
	root := sandbox(t)
	seedFail2banPackage(t, root)
	seedNginxLogs(t, root, "access.log", "sni_error.log", "tls_error.log")
	stubFail2ban(t, &fail2banStub{}, "")
	stubSSHEnvironment(t, map[string]string{"sshd": "active"}, true)

	if _, err := InstallFail2ban(context.Background(), Fail2banSpec{Root: root}); err != nil {
		t.Fatal(err)
	}
	operatorFile := filepath.Join(root, "etc/fail2ban/jail.d/user-custom.local")
	const operatorBody = "[user-custom]\nenabled = true\n"
	if err := os.WriteFile(operatorFile, []byte(operatorBody), 0o644); err != nil {
		t.Fatal(err)
	}

	report, err := UninstallFail2ban(context.Background(), UninstallFail2banSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	removed := strings.Join(report.Removed, "|")
	for _, rel := range []string{"jail.d/sshd.local", "jail.d/nginx-badbots.local", "jail.local",
		"filter.d/nginx-no-host.conf"} {
		if !strings.Contains(removed, filepath.Join(root, "etc/fail2ban", rel)) {
			t.Fatalf("uninstall did not remove %s: %v", rel, report.Removed)
		}
	}
	if _, statErr := os.Stat(filepath.Join(root, "etc/fail2ban/jail.d/sshd.local")); !os.IsNotExist(statErr) {
		t.Fatal("owned sshd.local survived uninstall")
	}
	if got, _ := os.ReadFile(operatorFile); string(got) != operatorBody {
		t.Fatalf("operator file changed: %q", string(got))
	}
	if len(report.Preserved) != 1 || report.Preserved[0] != operatorFile {
		t.Fatalf("preserved = %v, want [%s]", report.Preserved, operatorFile)
	}

	second, err := UninstallFail2ban(context.Background(), UninstallFail2banSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !second.NeedForce || len(second.Removed) != 0 {
		t.Fatalf("second uninstall without manifest = %+v, want needForce and no removals", second)
	}
	if got, _ := os.ReadFile(operatorFile); string(got) != operatorBody {
		t.Fatalf("operator file changed by refused uninstall: %q", string(got))
	}
}
