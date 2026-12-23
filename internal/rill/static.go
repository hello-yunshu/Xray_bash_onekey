package rill

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// Runner executes one native/helper command. The CLI supplies host.Run; tests
// inject a recorder so static verification can be checked without a live Rill
// payload.
type Runner func(context.Context, host.ExecSpec) (host.ExecResult, error)

// staticRequiredFiles mirrors scripts/rill_xray_agent_verify.sh's required
// list. Paths are slash-separated and resolved under the DESTDIR root.
var staticRequiredFiles = []string{
	"etc/rill-xray-agent/scripts/rill_xray_agent_manager.sh",
	"opt/rill-xray-agent/bin/rill-xray-agent",
	"opt/rill-xray-agent/bin/rill-xray-agent-runtime",
	"opt/rill-xray-agent/bin/rill-xray-agent-agent",
	"opt/rill-xray-agent/bin/rill-xray-agent-auto-evaluate",
	"opt/rill-xray-agent/bin/rill-xray-agent-manage",
	"etc/systemd/system/rill-xray-agent-runtime.service",
	"etc/systemd/system/rill-xray-agent-agent.service",
	"etc/systemd/system/rill-xray-agent-apply.path",
	"etc/systemd/system/rill-xray-agent-apply.service",
	"etc/systemd/system/rill-xray-agent-auto-evaluate.path",
	"etc/systemd/system/rill-xray-agent-auto-evaluate.service",
	"opt/rill-xray-agent/share/release-capabilities.json",
}

const staticApplyStagingDir = "var/spool/rill-xray-agent-apply"

// StaticVerify mirrors Bash static_check for a non-live DESTDIR root: required
// files, apply staging directory, manager script syntax, and the native
// manager's verify-static contract with RILL_XRAY_AGENT_VERIFY_REQUIRE_CONFIG=1.
func StaticVerify(ctx context.Context, root string, run Runner, baseEnv []string) error {
	if root == "" {
		root = "/"
	}
	for _, rel := range staticRequiredFiles {
		path := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("missing required Rill file: /%s", rel)
		}
	}
	staging := filepath.Join(root, filepath.FromSlash(staticApplyStagingDir))
	if info, err := os.Stat(staging); err != nil || !info.IsDir() {
		return fmt.Errorf("missing Rill apply staging directory: /%s", staticApplyStagingDir)
	}
	managerScript := filepath.Join(root, filepath.FromSlash(staticRequiredFiles[0]))
	res, err := run(ctx, host.ExecSpec{
		Path:    "bash",
		Args:    []string{"-n", managerScript},
		Timeout: 30 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("run bash -n for Rill manager script: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("Rill manager script syntax check failed: %s", commandDetail(res))
	}
	manage := NewPaths(root).Manage
	if info, err := os.Stat(manage); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("Rill native manage binary is missing or not executable: %s", manage)
	}
	env := mergeEnv(baseEnv,
		"RILL_XRAY_AGENT_VERIFY_REQUIRE_CONFIG=1",
		"RILL_XRAY_AGENT_MANAGE="+manage,
	)
	res, err = run(ctx, host.ExecSpec{
		Path:    manage,
		Args:    []string{"verify-static", root},
		Env:     env,
		Timeout: 120 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("run Rill native verify-static: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("Rill native verify-static failed (exit %d): %s", res.ExitCode, commandDetail(res))
	}
	return nil
}

func commandDetail(res host.ExecResult) string {
	if detail := strings.TrimSpace(res.Stderr); detail != "" {
		return detail
	}
	detail := strings.TrimSpace(res.Stdout)
	if detail == "" {
		return "no output"
	}
	return detail
}

func mergeEnv(base []string, updates ...string) []string {
	out := append([]string{}, base...)
	for _, kv := range updates {
		key := strings.SplitN(kv, "=", 2)[0]
		filtered := out[:0]
		for _, item := range out {
			if !strings.HasPrefix(item, key+"=") {
				filtered = append(filtered, item)
			}
		}
		out = append(filtered, kv)
	}
	return out
}
