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

// loadIntentEvents parses either the native NDJSON ledger (one JSON object
// per phase, as written by rill-xray-agent-manage uninstall-intent) or the
// earlier single-object Go representation with a phases array.
func loadIntentEvents(root string) ([]map[string]any, error) {
	raw, err := os.ReadFile(rooted(root, IntentRel))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	var direct map[string]any
	if json.Unmarshal(raw, &direct) == nil {
		if rawPhases, ok := direct["phases"].([]any); ok {
			events := make([]map[string]any, 0, len(rawPhases))
			for _, item := range rawPhases {
				phase, _ := item.(string)
				if phase == "" {
					continue
				}
				event := map[string]any{"schemaVersion": 1, "intent": "uninstall", "phase": phase}
				if prev, _ := direct["previousMode"].(string); prev != "" {
					event["previousMode"] = prev
				}
				if reason, _ := direct["reason"].(string); reason != "" && phase == "aborted" {
					event["reason"] = reason
				}
				events = append(events, event)
			}
			return events, nil
		}
		if phase, _ := direct["phase"].(string); phase != "" {
			return []map[string]any{direct}, nil
		}
	}
	events := []map[string]any{}
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return nil, fmt.Errorf("uninstall intent line is not valid JSON: %w", err)
		}
		if phase, _ := event["phase"].(string); phase != "" {
			events = append(events, event)
		}
	}
	return events, nil
}

func writeIntentEvents(root string, events []map[string]any) error {
	var sb strings.Builder
	for _, event := range events {
		body, err := json.Marshal(event)
		if err != nil {
			return err
		}
		sb.Write(body)
		sb.WriteByte('\n')
	}
	return writeAtomic(rooted(root, IntentRel), []byte(sb.String()), 0o640)
}

func intentFromEvents(events []map[string]any) Intent {
	intent := Intent{SchemaVersion: 1}
	for _, event := range events {
		if phase, _ := event["phase"].(string); phase != "" {
			intent.Phases = append(intent.Phases, phase)
		}
		if prev, _ := event["previousMode"].(string); prev != "" {
			intent.PreviousMode = prev
		}
		if reason, _ := event["reason"].(string); reason != "" {
			intent.Reason = reason
		}
		if epoch, ok := event["atEpochSeconds"].(float64); ok {
			intent.UpdatedAt = time.Unix(int64(epoch), 0).UTC().Format(time.RFC3339)
		}
	}
	return intent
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
	events, loadErr := loadIntentEvents(root)
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		_ = writeAtomic(cfgPath, raw, 0o640)
		return rep, false, fmt.Errorf("read Rill uninstall intent: %w", loadErr)
	}
	events = append(events, map[string]any{
		"schemaVersion": 1, "intent": "uninstall", "phase": "prepared",
		"previousMode": prev, "atEpochSeconds": time.Now().Unix(),
	})
	if err := writeIntentEvents(root, events); err != nil {
		// Restore the prior config so a failed prepare leaves no half state.
		_ = writeAtomic(cfgPath, raw, 0o640)
		return rep, false, fmt.Errorf("persist Rill uninstall intent: %w", err)
	}
	rep.Phases = []string{"prepared"}
	rep.IntentPath = rooted(root, IntentRel)
	return rep, true, nil
}

// AbortUninstall records an aborted phase best-effort while preserving data.
func AbortUninstall(root, reason string) {
	events, err := loadIntentEvents(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		events = nil
	}
	events = append(events, map[string]any{
		"schemaVersion": 1, "intent": "uninstall", "phase": "aborted",
		"reason": reason, "atEpochSeconds": time.Now().Unix(),
	})
	_ = writeIntentEvents(root, events)
}

// LoadIntent reads the durable uninstall intent in either native NDJSON or the
// earlier single-object Go format.
func LoadIntent(root string) (Intent, error) {
	events, err := loadIntentEvents(root)
	if err != nil {
		return Intent{}, err
	}
	return intentFromEvents(events), nil
}

// CommitUninstall is phase 2: persist the committed marker BEFORE any purge,
// remove the Rill runtime and verify it is gone. Diagnostics/config stay unless
// purge is requested.
func CommitUninstall(root string, purge bool) (UninstallReport, error) {
	rep := UninstallReport{SchemaVersion: 1, Status: "committed", Root: root}
	events, err := loadIntentEvents(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return rep, fmt.Errorf("read uninstall intent: %w", err)
	}
	events = append(events, map[string]any{
		"schemaVersion": 1, "intent": "uninstall", "phase": "committed",
		"atEpochSeconds": time.Now().Unix(),
	})
	intentPath := rooted(root, IntentRel)
	if err := writeIntentEvents(root, events); err != nil {
		return rep, fmt.Errorf("persist committed intent: %w", err)
	}
	intent := intentFromEvents(events)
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
	if _, statErr := os.Lstat(rooted(root, RelBinary)); statErr == nil {
		return rep, errors.New("Rill binary is still present after uninstall")
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return rep, fmt.Errorf("verify Rill binary removal: %w", statErr)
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
// The external agent binary cannot be removed from this boundary today, so the
// invocation is tightened to a minimal environment, a pinned working
// directory and a bounded timeout (Rill boundary hardening).
func RillML(ctx context.Context, root, action string) ([]byte, error) {
	cli := rooted(root, RelBinary)
	info, err := os.Lstat(cli)
	if err != nil {
		return nil, fmt.Errorf("Rill agent binary is not installed: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("Rill agent binary is not a regular file")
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
	runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(runCtx, cli, args...)
	cmd.Dir = root
	cmd.Env = rillChildEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("RillML %s failed: %w", action, err)
	}
	return out, nil
}

// rillChildEnv keeps only the variables a read-only agent CLI needs; the child
// must not inherit the parent's full process environment (secrets, proxy
// settings, developer paths).
func rillChildEnv() []string {
	keep := map[string]bool{
		"PATH": true, "HOME": true, "LANG": true, "LC_ALL": true, "TZ": true,
	}
	env := make([]string, 0, len(keep))
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok && keep[k] {
			env = append(env, kv)
		}
	}
	return env
}
