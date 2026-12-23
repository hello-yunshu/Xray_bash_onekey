package rill

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func seedStaticTree(t *testing.T, executable bool) string {
	t.Helper()
	root := t.TempDir()
	for _, rel := range staticRequiredFiles {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		body, mode := []byte("stub\n"), os.FileMode(0o644)
		switch rel {
		case staticRequiredFiles[0]:
			body = []byte("#!/bin/sh\nexit 0\n")
		case "opt/rill-xray-agent/bin/rill-xray-agent-manage":
			if executable {
				mode = 0o755
			}
		}
		if err := os.WriteFile(path, body, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(staticApplyStagingDir)), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestStaticVerifyRunsSyntaxAndNativeVerifyStatic(t *testing.T) {
	root := seedStaticTree(t, true)
	var calls []host.ExecSpec
	run := func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		calls = append(calls, spec)
		return host.ExecResult{}, nil
	}
	if err := StaticVerify(context.Background(), root, run, []string{"PATH=/bin", "RILL_XRAY_AGENT_MANAGE=/stale"}); err != nil {
		t.Fatalf("StaticVerify: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(calls))
	}
	if calls[0].Path != "bash" || len(calls[0].Args) != 2 || calls[0].Args[0] != "-n" || !strings.HasSuffix(calls[0].Args[1], "rill_xray_agent_manager.sh") {
		t.Fatalf("bash call = %+v", calls[0])
	}
	manage := filepath.Join(root, "opt", "rill-xray-agent", "bin", "rill-xray-agent-manage")
	if calls[1].Path != manage || len(calls[1].Args) != 2 || calls[1].Args[0] != "verify-static" || calls[1].Args[1] != root {
		t.Fatalf("native call = %+v", calls[1])
	}
	env := strings.Join(calls[1].Env, "\n")
	if !strings.Contains(env, "RILL_XRAY_AGENT_VERIFY_REQUIRE_CONFIG=1") || !strings.Contains(env, "RILL_XRAY_AGENT_MANAGE="+manage) {
		t.Fatalf("native env = %v", calls[1].Env)
	}
	if strings.Count(env, "RILL_XRAY_AGENT_MANAGE=") != 1 {
		t.Fatalf("duplicate native manage env = %v", calls[1].Env)
	}
}

func TestStaticVerifyRejectsMissingFilesAndStaging(t *testing.T) {
	root := seedStaticTree(t, true)
	if err := os.Remove(filepath.Join(root, "opt", "rill-xray-agent", "share", "release-capabilities.json")); err != nil {
		t.Fatal(err)
	}
	err := StaticVerify(context.Background(), root, func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		t.Fatal("runner called despite missing file")
		return host.ExecResult{}, nil
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "missing required Rill file") {
		t.Fatalf("missing file error = %v", err)
	}

	root = seedStaticTree(t, true)
	if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(staticApplyStagingDir))); err != nil {
		t.Fatal(err)
	}
	err = StaticVerify(context.Background(), root, func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		t.Fatal("runner called despite missing staging directory")
		return host.ExecResult{}, nil
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "staging directory") {
		t.Fatalf("missing staging error = %v", err)
	}
}

func TestStaticVerifyPropagatesCommandFailures(t *testing.T) {
	root := seedStaticTree(t, false)
	err := StaticVerify(context.Background(), root, func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		return host.ExecResult{}, nil
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("non-executable manage error = %v", err)
	}

	root = seedStaticTree(t, true)
	err = StaticVerify(context.Background(), root, func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		return host.ExecResult{ExitCode: 1, Stderr: "syntax error"}, nil
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "syntax check failed") || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("bash -n error = %v", err)
	}

	root = seedStaticTree(t, true)
	err = StaticVerify(context.Background(), root, func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		if spec.Path == "bash" {
			return host.ExecResult{}, nil
		}
		return host.ExecResult{ExitCode: 2, Stdout: "schema failed"}, nil
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "verify-static failed") || !strings.Contains(err.Error(), "schema failed") {
		t.Fatalf("native failure error = %v", err)
	}

	root = seedStaticTree(t, true)
	err = StaticVerify(context.Background(), root, func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		if spec.Path == "bash" {
			return host.ExecResult{}, nil
		}
		return host.ExecResult{}, errors.New("exec refused")
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "verify-static") {
		t.Fatalf("runner error = %v", err)
	}
}
