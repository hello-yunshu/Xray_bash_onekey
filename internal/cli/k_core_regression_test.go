package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

var errBinaryNotFound = errors.New("binary not found")

func TestDepsCheckReportsMissingBinaries(t *testing.T) {
	originalResolve := depsResolveBinary
	originalExec := depsExec
	defer func() {
		depsResolveBinary = originalResolve
		depsExec = originalExec
	}()
	depsResolveBinary = func(name string) error { return errBinaryNotFound }

	root := t.TempDir()
	rc, _, errOut := run(t, "--root", root, "deps", "check")
	if rc != 1 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut)
	}
	if !strings.Contains(errOut, "curl") {
		t.Fatalf("stderr does not list missing binaries: %s", errOut)
	}
}

func TestDepsInstallRefusesSandboxRoot(t *testing.T) {
	root := t.TempDir()
	rc, _, errOut := run(t, "--root", root, "deps", "install")
	if rc != 2 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut)
	}
	if !strings.Contains(errOut, "sandbox") && !strings.Contains(errOut, "沙箱") {
		t.Fatalf("stderr does not report sandbox refusal: %s", errOut)
	}
}

func TestLanguageHelpDiscoversSetSubcommand(t *testing.T) {
	root := t.TempDir()
	rc, out, _ := run(t, "--root", root, "language", "--help")
	if rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	if !strings.Contains(out, "language set") {
		t.Fatalf("language help does not list set: %s", out)
	}
}

func TestStatsHelpEnumeratesHiddenChildren(t *testing.T) {
	root := t.TempDir()
	rc, out, _ := run(t, "--root", root, "stats", "--help")
	if rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	for _, child := range []string{"enable", "disable", "repair-listen", "reset"} {
		if !strings.Contains(out, child) {
			t.Errorf("stats help does not enumerate %s: %s", child, out)
		}
	}
}

func TestLogsShowDefaultsToAccessLog(t *testing.T) {
	root := t.TempDir()
	rc, _, errOut := run(t, "--root", root, "xray", "logs", "show")
	if rc == 0 {
		t.Fatal("logs show should fail on a sandbox root with no access log")
	}
	if strings.Contains(errOut, "--kind is required") {
		t.Fatalf("logs show still demands --kind: %s", errOut)
	}
}

func TestUninstallDispatchesToManagedUninstallFlow(t *testing.T) {
	root := t.TempDir()
	rc, _, errOut := run(t, "--root", root, "uninstall")
	// The sandbox root gate belongs to the managed uninstall flow; the command
	// must not be rejected as an unknown top-level command.
	if rc == 2 && strings.Contains(errOut, "unknown command") {
		t.Fatalf("uninstall not routed: %s", errOut)
	}
}

func TestG03ASCIIHelpFallsBackToEnglish(t *testing.T) {
	os.Setenv("IDLELEO_ASCII", "1")
	defer os.Unsetenv("IDLELEO_ASCII")
	root := t.TempDir()
	rc, out, _ := run(t, "--root", root, "--lang", "zh", "language", "--help")
	if rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	if strings.Contains(out, "用法") {
		t.Fatalf("ASCII help still renders CJK: %q", out)
	}
	if !strings.Contains(out, "Usage") {
		t.Fatalf("ASCII help did not fall back to English: %q", out)
	}
}

func TestG05UnknownKeyOnNotInstalledMenuReportsInvalid(t *testing.T) {
	root := t.TempDir()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("zzz\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errOut.String())
	}
	if strings.Contains(errOut.String(), "Not applicable") {
		t.Fatalf("unknown key mapped to not-applicable: %q", errOut.String())
	}
	if !strings.Contains(errOut.String(), "Invalid choice") {
		t.Fatalf("expected invalid choice: %q", errOut.String())
	}
}
