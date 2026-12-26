package deploy

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestEnsureFail2banClientInstallsPackageOnlyWhenAllowed(t *testing.T) {
	oldLook, oldInstall, oldAllowed := lookPathFail2ban, installFail2banPackage, fail2banPackageAllowed
	t.Cleanup(func() {
		lookPathFail2ban, installFail2banPackage, fail2banPackageAllowed = oldLook, oldInstall, oldAllowed
	})

	installed := false
	lookPathFail2ban = func() (string, error) {
		if installed {
			return "/usr/bin/fail2ban-client", nil
		}
		return "", errors.New("not found")
	}
	installCalls := 0
	installFail2banPackage = func(context.Context) error {
		installCalls++
		installed = true
		return nil
	}
	fail2banPackageAllowed = func(root string) bool { return root == "/" }

	// Sandbox roots and opt-out calls never touch a package manager.
	if _, _, err := ensureFail2banClient(context.Background(), "/tmp/sandbox", true); err == nil || installCalls != 0 {
		t.Fatalf("sandbox install: err=%v calls=%d", err, installCalls)
	}
	if _, _, err := ensureFail2banClient(context.Background(), "/", false); err == nil || installCalls != 0 {
		t.Fatalf("disabled install: err=%v calls=%d", err, installCalls)
	}
	bin, didInstall, err := ensureFail2banClient(context.Background(), "/", true)
	if err != nil || !didInstall || bin != "/usr/bin/fail2ban-client" || installCalls != 1 {
		t.Fatalf("real-root install: bin=%q didInstall=%v calls=%d err=%v", bin, didInstall, installCalls, err)
	}
}

func TestEnsureFail2banClientSurfacesPackageManagerFailure(t *testing.T) {
	oldLook, oldInstall, oldAllowed := lookPathFail2ban, installFail2banPackage, fail2banPackageAllowed
	t.Cleanup(func() {
		lookPathFail2ban, installFail2banPackage, fail2banPackageAllowed = oldLook, oldInstall, oldAllowed
	})
	lookPathFail2ban = func() (string, error) { return "", errors.New("not found") }
	fail2banPackageAllowed = func(string) bool { return true }
	installFail2banPackage = func(context.Context) error { return errors.New("apt-get failed") }
	if _, _, err := ensureFail2banClient(context.Background(), "/", true); err == nil || !strings.Contains(err.Error(), "apt-get failed") {
		t.Fatalf("package failure must be reported, got %v", err)
	}
}
