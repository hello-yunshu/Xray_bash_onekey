package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestRillReloadManagerCLIForwardsTryRestart(t *testing.T) {
	root := rillSandboxRoot(t)
	var got host.ExecSpec
	oldRun := rillRun
	t.Cleanup(func() { rillRun = oldRun })
	rillRun = func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		got = spec
		return host.ExecResult{ExitCode: 0, Stdout: "reloaded\n"}, nil
	}
	code, out, errOut := runRillCLI(t, root, "reload-manager", "--json")
	if code != 0 {
		t.Fatalf("reload-manager rc=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, `"reloaded": true`) {
		t.Fatalf("unexpected output: %s", out)
	}
	if got.Path != "systemctl" || strings.Join(got.Args, " ") != "try-restart rill-xray-agent-agent.service" {
		t.Fatalf("unexpected reload invocation: %+v", got)
	}
}

func TestRillMLCLIForwardsLifecycleCommand(t *testing.T) {
	root := rillSandboxRoot(t)
	cliPath := filepath.Join(root, "opt/rill-xray-agent/bin/rill-xray-agent")
	if err := os.MkdirAll(filepath.Dir(cliPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliPath, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runRillCLI(t, root, "rillml", "install")
	if code != 0 {
		t.Fatalf("rillml install rc=%d out=%q err=%q", code, out, errOut)
	}
	for _, want := range []string{"--json", "--rillml-root", "rillml", "install", "--probe", "lightweight"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rillml output missing %q: %s", want, out)
		}
	}
	if !strings.Contains(out, filepath.Join(root, "var/lib/rill-xray-agent-rillml")) {
		t.Fatalf("rillml root was not rooted under --root: %s", out)
	}
	code, _, _ = runRillCLI(t, root, "rillml", "not-an-action")
	if code == 0 {
		t.Fatal("unsupported rillml action must fail")
	}
}
