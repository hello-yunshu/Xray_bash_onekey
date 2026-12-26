package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func stubTrafficInstallSeams(t *testing.T) (*int, *int) {
	t.Helper()
	oldLook, oldRun := trafficLookPath, trafficRun
	oldEuid, oldInstall := trafficGeteuid, trafficInstallPackage
	t.Cleanup(func() {
		trafficLookPath, trafficRun = oldLook, oldRun
		trafficGeteuid, trafficInstallPackage = oldEuid, oldInstall
	})
	installCalls := 0
	runCalls := 0
	trafficRun = func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		runCalls++
		return host.ExecResult{Stdout: "iftop-ok\n"}, nil
	}
	return &installCalls, &runCalls
}

func TestTrafficAutoInstallsIftopOnRealRoot(t *testing.T) {
	installCalls, runCalls := stubTrafficInstallSeams(t)
	installed := false
	trafficGeteuid = func() int { return 0 }
	trafficLookPath = func(string) (string, error) {
		if installed {
			return "/usr/bin/iftop", nil
		}
		return "", errors.New("not found")
	}
	trafficInstallPackage = func(context.Context) error {
		(*installCalls)++
		installed = true
		return nil
	}
	var out, errOut bytes.Buffer
	rc := xrayTraffic(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"--duration", "1"})
	if rc != 0 || *installCalls != 1 || *runCalls != 1 {
		t.Fatalf("rc=%d installs=%d runs=%d out=%q err=%q", rc, *installCalls, *runCalls, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "iftop-ok") {
		t.Fatalf("iftop output missing: %q", out.String())
	}
}

func TestTrafficNoInstallPackageOptOut(t *testing.T) {
	installCalls, _ := stubTrafficInstallSeams(t)
	trafficGeteuid = func() int { return 0 }
	trafficLookPath = func(string) (string, error) { return "", errors.New("not found") }
	trafficInstallPackage = func(context.Context) error {
		(*installCalls)++
		return nil
	}
	var out, errOut bytes.Buffer
	rc := xrayTraffic(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"--no-install-package"})
	if rc != 2 || *installCalls != 0 {
		t.Fatalf("rc=%d installs=%d err=%q", rc, *installCalls, errOut.String())
	}
	if !strings.Contains(errOut.String(), "--no-install-package") {
		t.Fatalf("opt-out reason missing: %q", errOut.String())
	}
}

func TestTrafficSandboxRootNeverCallsPackageManager(t *testing.T) {
	for _, tc := range []struct {
		name string
		root string
		euid int
	}{
		{name: "sandbox root even as root", root: t.TempDir(), euid: 0},
		{name: "real root but non-root caller", root: "/", euid: 1001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installCalls, _ := stubTrafficInstallSeams(t)
			trafficGeteuid = func() int { return tc.euid }
			trafficLookPath = func(string) (string, error) { return "", errors.New("not found") }
			trafficInstallPackage = func(context.Context) error {
				(*installCalls)++
				return nil
			}
			var out, errOut bytes.Buffer
			rc := xrayTraffic(context.Background(), Options{Out: &out, Err: &errOut},
				config{root: tc.root, lang: "en"}, nil)
			if rc != 2 || *installCalls != 0 {
				t.Fatalf("rc=%d installs=%d err=%q", rc, *installCalls, errOut.String())
			}
			if !strings.Contains(errOut.String(), "apt-get install -y iftop") {
				t.Fatalf("install hint missing: %q", errOut.String())
			}
		})
	}
}

func TestTrafficReportsPackageInstallFailure(t *testing.T) {
	installCalls, runCalls := stubTrafficInstallSeams(t)
	trafficGeteuid = func() int { return 0 }
	trafficLookPath = func(string) (string, error) { return "", errors.New("not found") }
	trafficInstallPackage = func(context.Context) error {
		(*installCalls)++
		return errors.New("apt-get failed (exit 100): unavailable")
	}
	var out, errOut bytes.Buffer
	rc := xrayTraffic(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"}, nil)
	if rc != 1 || *installCalls != 1 || *runCalls != 0 {
		t.Fatalf("rc=%d installs=%d runs=%d", rc, *installCalls, *runCalls)
	}
	if !strings.Contains(errOut.String(), "iftop installation failed") || !strings.Contains(errOut.String(), "exit 100") {
		t.Fatalf("failure detail missing: %q", errOut.String())
	}
}

func TestTrafficExistingIftopDoesNotCallPackageManager(t *testing.T) {
	installCalls, runCalls := stubTrafficInstallSeams(t)
	trafficGeteuid = func() int { return 0 }
	trafficLookPath = func(string) (string, error) { return "/usr/bin/iftop", nil }
	trafficInstallPackage = func(context.Context) error {
		(*installCalls)++
		return nil
	}
	var out, errOut bytes.Buffer
	rc := xrayTraffic(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"--duration", "1", "--port", "443"})
	if rc != 0 || *installCalls != 0 || *runCalls != 1 {
		t.Fatalf("rc=%d installs=%d runs=%d err=%q", rc, *installCalls, *runCalls, errOut.String())
	}
}
