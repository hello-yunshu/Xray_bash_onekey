package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestDepsInstallRequiresYesBeforeRunningPackageManager(t *testing.T) {
	oldExec, oldResolve, oldDetect, oldEuid, oldGuard := depsExec, depsResolveBinary, depsDetectPackage, depsGeteuid, depsRequireSystemWrite
	defer func() {
		depsExec, depsResolveBinary, depsDetectPackage, depsGeteuid, depsRequireSystemWrite = oldExec, oldResolve, oldDetect, oldEuid, oldGuard
	}()
	called := false
	depsExec = func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		called = true
		return host.ExecResult{}, nil
	}
	depsResolveBinary = func(name string) error {
		if name == "curl" {
			return nil
		}
		return errBinaryNotFound
	}
	depsDetectPackage = func() (packageFamily, string) { return familyDebian, "apt-get" }
	depsGeteuid = func() int { return 0 }
	depsRequireSystemWrite = func(string, bool) error { return nil }

	var out, errOut bytes.Buffer
	rc := depsInstall(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"}, nil)
	if rc != 2 || called {
		t.Fatalf("without --yes rc=%d called=%v stderr=%s", rc, called, errOut.String())
	}
	if !strings.Contains(strings.ToLower(errOut.String()), "yes") && !strings.Contains(errOut.String(), "确认") {
		t.Fatalf("missing confirmation message: %s", errOut.String())
	}
}

func TestDepsInstallInvokesWhitelistedPackageManagerWithYes(t *testing.T) {
	oldExec, oldResolve, oldDetect, oldEuid, oldGuard := depsExec, depsResolveBinary, depsDetectPackage, depsGeteuid, depsRequireSystemWrite
	defer func() {
		depsExec, depsResolveBinary, depsDetectPackage, depsGeteuid, depsRequireSystemWrite = oldExec, oldResolve, oldDetect, oldEuid, oldGuard
	}()
	var got host.ExecSpec
	depsExec = func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		got = spec
		return host.ExecResult{ExitCode: 0}, nil
	}
	depsResolveBinary = func(name string) error {
		if name == "curl" {
			return nil
		}
		return errBinaryNotFound
	}
	depsDetectPackage = func() (packageFamily, string) { return familyDebian, "apt-get" }
	depsGeteuid = func() int { return 0 }
	depsRequireSystemWrite = func(string, bool) error { return nil }

	var out, errOut bytes.Buffer
	rc := depsInstall(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"}, []string{"--yes"})
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut.String())
	}
	if got.Path != "apt-get" || len(got.Args) < 3 || got.Args[0] != "-y" || got.Args[1] != "install" {
		t.Fatalf("unexpected package command: %+v", got)
	}
	for _, arg := range got.Args[2:] {
		if !safePackageName.MatchString(arg) {
			t.Fatalf("unsafe package argument %q", arg)
		}
	}
}

func TestDepsInstallRefusesNonRoot(t *testing.T) {
	oldExec, oldEuid, oldGuard := depsExec, depsGeteuid, depsRequireSystemWrite
	defer func() { depsExec, depsGeteuid, depsRequireSystemWrite = oldExec, oldEuid, oldGuard }()
	depsExec = func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		t.Fatal("package manager must not run")
		return host.ExecResult{}, nil
	}
	depsGeteuid = func() int { return 1000 }
	depsRequireSystemWrite = func(string, bool) error { return nil }
	var out, errOut bytes.Buffer
	rc := depsInstall(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"}, []string{"--yes"})
	if rc != 6 {
		t.Fatalf("rc=%d want 6; stderr=%s", rc, errOut.String())
	}
}

func TestDepsCheckLooksForDbusDaemonBinary(t *testing.T) {
	oldResolve := depsResolveBinary
	defer func() { depsResolveBinary = oldResolve }()
	seen := map[string]bool{}
	depsResolveBinary = func(name string) error {
		seen[name] = true
		if name == "dbus-daemon" {
			return errBinaryNotFound
		}
		return nil
	}
	missing := missingDeps()
	if len(missing) != 1 || missing[0].binary != "dbus-daemon" {
		t.Fatalf("missing=%+v, want a single dbus-daemon entry", missing)
	}
	if seen["dbus"] {
		t.Fatal("deps check must not probe a non-existent `dbus` binary")
	}
}
