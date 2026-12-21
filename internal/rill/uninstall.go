package rill

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Uninstall intent and phase markers mirror the Bash host two-phase uninstall
// protocol. The intent file is durable state, not configuration.
const (
	IntentRel          = "var/lib/rill-xray-agent-runtime/uninstall.intent.json"
	UninstallConfigRel = "etc/rill-xray-agent/config.json"
)

// UninstallReport is the install/uninstall JSON contract for the two-phase
// protocol.
type UninstallReport struct {
	SchemaVersion int      `json:"schemaVersion"`
	Status        string   `json:"status"`
	Root          string   `json:"root,omitempty"`
	Phases        []string `json:"phases,omitempty"`
	PreviousMode  string   `json:"previousMode,omitempty"`
	Removed       []string `json:"removed,omitempty"`
	IntentPath    string   `json:"intentPath,omitempty"`
}

// Intent is the durable uninstall ledger mirrored from Bash.
type Intent struct {
	SchemaVersion int      `json:"schemaVersion"`
	Phases        []string `json:"phases"`
	PreviousMode  string   `json:"previousMode,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	UpdatedAt     string   `json:"updatedAt"`
}

func rooted(root, rel string) string {
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

func writeAtomic(path string, body []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rill-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// PrepareUninstall is phase 1: freeze the agent in observe-only and persist a
// durable prepared intent. It never deletes anything and fails closed (W11).
func PrepareUninstall(root string) (UninstallReport, bool, error) {
	rep := UninstallReport{SchemaVersion: 1, Status: "prepared", Root: root}
	cfgPath := rooted(root, UninstallConfigRel)
	raw, err := os.ReadFile(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		rep.Status = "absent"
		return rep, false, nil
	}
	if err != nil {
		return rep, false, fmt.Errorf("read Rill config: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return rep, false, fmt.Errorf("Rill config is not valid JSON: %w", err)
	}
	prev, _ := doc["mode"].(string)
	rep.PreviousMode = prev
	doc["mode"] = "observe-only"
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return rep, false, err
	}
	body = append(body, '\n')
	if err := writeAtomic(cfgPath, body, 0o640); err != nil {
		return rep, false, fmt.Errorf("freeze Rill in observe-only: %w", err)
	}
	intent := Intent{
		SchemaVersion: 1, Phases: []string{"prepared"}, PreviousMode: prev,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	intentBody, _ := json.MarshalIndent(intent, "", "  ")
	intentPath := rooted(root, IntentRel)
	if err := writeAtomic(intentPath, append(intentBody, '\n'), 0o640); err != nil {
		// Restore the prior config so a failed prepare leaves no half state.
		_ = writeAtomic(cfgPath, raw, 0o640)
		return rep, false, fmt.Errorf("persist Rill uninstall intent: %w", err)
	}
	rep.Phases = intent.Phases
	rep.IntentPath = intentPath
	return rep, true, nil
}

// AbortUninstall records an aborted phase best-effort while preserving data.
func AbortUninstall(root, reason string) {
	intent, _ := LoadIntent(root)
	intent.SchemaVersion = 1
	intent.Phases = append(intent.Phases, "aborted")
	intent.Reason = reason
	intent.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	body, _ := json.MarshalIndent(intent, "", "  ")
	_ = writeAtomic(rooted(root, IntentRel), append(body, '\n'), 0o640)
}

// LoadIntent reads the durable uninstall intent.
func LoadIntent(root string) (Intent, error) {
	var intent Intent
	b, err := os.ReadFile(rooted(root, IntentRel))
	if err != nil {
		return intent, err
	}
	if err := json.Unmarshal(b, &intent); err != nil {
		return intent, err
	}
	return intent, nil
}

// CommitUninstall is phase 2: persist the committed marker BEFORE any purge,
// remove the Rill runtime and verify it is gone. Diagnostics/config stay unless
// purge is requested.
func CommitUninstall(root string, purge bool) (UninstallReport, error) {
	rep := UninstallReport{SchemaVersion: 1, Status: "committed", Root: root}
	intent, err := LoadIntent(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return rep, fmt.Errorf("read uninstall intent: %w", err)
	}
	intent.SchemaVersion = 1
	intent.Phases = append(intent.Phases, "committed")
	intent.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	body, _ := json.MarshalIndent(intent, "", "  ")
	intentPath := rooted(root, IntentRel)
	if err := writeAtomic(intentPath, append(body, '\n'), 0o640); err != nil {
		return rep, fmt.Errorf("persist committed intent: %w", err)
	}
	rep.Phases = intent.Phases
	rep.IntentPath = intentPath
	targets := []string{
		"opt/rill-xray-agent",
		"var/spool/rill-xray-agent-apply",
		"run/rill-xray-agent",
	}
	if purge {
		targets = append(targets,
			"etc/rill-xray-agent",
			"var/lib/rill-xray-agent-runtime",
			"var/lib/rill-xray-agent-root",
			"var/lib/rill-xray-agent-xray",
			"var/lib/rill-xray-agent-rillml",
		)
	}
	for _, rel := range targets {
		full := rooted(root, rel)
		if _, err := os.Lstat(full); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.RemoveAll(full); err != nil {
			return rep, fmt.Errorf("remove %s: %w", rel, err)
		}
		rep.Removed = append(rep.Removed, rel)
	}
	if purge {
		removeRillUnits(root, &rep)
	}
	if NewPaths(root).Installed() {
		return rep, errors.New("Rill binary is still present after uninstall")
	}
	return rep, nil
}

func removeRillUnits(root string, rep *UninstallReport) {
	unitDir := rooted(root, "etc/systemd/system")
	entries, err := os.ReadDir(unitDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "rill-xray-agent") {
			continue
		}
		full := filepath.Join(unitDir, name)
		if err := os.RemoveAll(full); err == nil {
			rep.Removed = append(rep.Removed, filepath.ToSlash(filepath.Join("etc/systemd/system", name)))
		}
	}
}

// RillML invokes the installed native agent CLI's root-only rillml subcommand.
func RillML(ctx context.Context, root, action string) ([]byte, error) {
	cli := rooted(root, RelBinary)
	if _, err := os.Stat(cli); err != nil {
		return nil, fmt.Errorf("Rill agent binary is not installed: %w", err)
	}
	args := []string{"--json", "--rillml-root", rooted(root, "var/lib/rill-xray-agent-rillml"), "rillml"}
	switch action {
	case "status":
		args = append(args, "status")
	case "install", "upgrade", "reinstall":
		args = append(args, action, "--probe", "lightweight")
	case "rollback":
		args = append(args, "rollback")
	default:
		return nil, fmt.Errorf("unsupported RillML action %q", action)
	}
	cmd := exec.CommandContext(ctx, cli, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("RillML %s failed: %w", action, err)
	}
	return out, nil
}
