package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestXrayTrafficUsesIftopAndValidates(t *testing.T) {
	oldLook, oldRun, oldEuid, oldInstall := trafficLookPath, trafficRun, trafficGeteuid, trafficInstallPackage
	t.Cleanup(func() {
		trafficLookPath, trafficRun, trafficGeteuid, trafficInstallPackage = oldLook, oldRun, oldEuid, oldInstall
	})
	trafficGeteuid = func() int { return 1001 }
	trafficInstallPackage = func(context.Context) error { t.Fatal("package manager must not run without real root"); return nil }
	var got host.ExecSpec
	trafficLookPath = func(string) (string, error) { return "/usr/bin/iftop", nil }
	trafficRun = func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		got = spec
		return host.ExecResult{Stdout: "iftop output\n"}, nil
	}
	var out, errOut bytes.Buffer
	rc := xrayTraffic(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"},
		[]string{"--port", "443", "--interface", "eth0", "--duration", "1"})
	if rc != 0 || !strings.Contains(out.String(), "iftop output") {
		t.Fatalf("rc=%d out=%q err=%q", rc, out.String(), errOut.String())
	}
	joined := strings.Join(got.Args, " ")
	for _, want := range []string{"-nNP", "-i eth0", "-f tcp port 443", "-t"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("iftop args missing %q: %v", want, got.Args)
		}
	}
	trafficLookPath = func(string) (string, error) { return "", errors.New("not found") }
	out.Reset()
	errOut.Reset()
	rc = xrayTraffic(context.Background(), Options{Out: &out, Err: &errOut}, config{root: "/", lang: "en"}, nil)
	if rc != 2 || !strings.Contains(errOut.String(), "apt-get install -y iftop") {
		t.Fatalf("missing iftop rc=%d err=%q", rc, errOut.String())
	}
}
