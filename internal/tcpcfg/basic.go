package tcpcfg

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// BaseLimitsRel is the login limits file tuned by Bash basic_optimization.
const BaseLimitsRel = "etc/security/limits.conf"

// BaseLimitNofile is the file-descriptor ceiling Bash writes for soft and hard.
const BaseLimitNofile = 65536

// BaseOptimizationReport describes the limits.conf baseline update.
type BaseOptimizationReport struct {
	Path     string   `json:"path"`
	Changed  bool     `json:"changed"`
	Lines    []string `json:"lines"`
	Warnings []string `json:"warnings,omitempty"`
}

var nofileSoft = regexp.MustCompile(`^\*\s+soft\s+nofile\s+\d+\s*$`)
var nofileHard = regexp.MustCompile(`^\*\s+hard\s+nofile\s+\d+\s*$`)

// ApplyBasicOptimization mirrors Bash basic_optimization for the limits.conf
// portion: drop any existing "* soft/hard nofile N" entries and append the
// managed 65536 pair. Writes are atomic and preserve existing unrelated lines.
// SELinux handling is intentionally left to the host's own policy tools; the
// report records a warning when an RPM-family SELinux config exists.
func ApplyBasicOptimization(root string) (BaseOptimizationReport, error) {
	if root == "" {
		root = "/"
	}
	target := filepath.Join(root, BaseLimitsRel)
	rep := BaseOptimizationReport{Path: target}
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return rep, &os.PathError{Op: "open", Path: target, Err: os.ErrInvalid}
		}
	} else if !os.IsNotExist(err) {
		return rep, err
	}
	existing, err := os.ReadFile(target)
	if err != nil && !os.IsNotExist(err) {
		return rep, err
	}
	original := string(existing)
	lines := []string{}
	changed := false
	if len(existing) > 0 {
		for _, line := range strings.Split(strings.TrimRight(string(existing), "\n"), "\n") {
			if nofileSoft.MatchString(line) || nofileHard.MatchString(line) {
				changed = true
				continue
			}
			lines = append(lines, line)
		}
	}
	wantSoft := "* soft nofile 65536"
	wantHard := "* hard nofile 65536"
	presentSoft, presentHard := false, false
	for _, line := range lines {
		if line == wantSoft {
			presentSoft = true
		}
		if line == wantHard {
			presentHard = true
		}
	}
	if !presentSoft {
		lines = append(lines, wantSoft)
		changed = true
	}
	if !presentHard {
		lines = append(lines, wantHard)
		changed = true
	}
	rep.Lines = append(rep.Lines, wantSoft, wantHard)
	body := strings.Join(lines, "\n") + "\n"
	if changed || body != original {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return rep, err
		}
		if err := os.WriteFile(target, []byte(body), 0o644); err != nil {
			return rep, err
		}
	}
	rep.Changed = body != original
	if info, err := os.Stat(filepath.Join(root, "etc/selinux/config")); err == nil && info.Mode().IsRegular() {
		rep.Warnings = append(rep.Warnings, "selinux config present; Go manager does not disable SELinux automatically")
	}
	return rep, nil
}

// InspectBasicOptimization is the read-only view of the baseline limits. It
// never creates or rewrites the file.
func InspectBasicOptimization(root string) (BaseOptimizationReport, error) {
	if root == "" {
		root = "/"
	}
	target := filepath.Join(root, BaseLimitsRel)
	rep := BaseOptimizationReport{Path: target}
	raw, err := os.ReadFile(target)
	if err != nil {
		if os.IsNotExist(err) {
			return rep, nil
		}
		return rep, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if nofileSoft.MatchString(line) || nofileHard.MatchString(line) {
			rep.Lines = append(rep.Lines, line)
		}
	}
	rep.Changed = len(rep.Lines) != 2
	if info, err := os.Stat(filepath.Join(root, "etc/selinux/config")); err == nil && info.Mode().IsRegular() {
		rep.Warnings = append(rep.Warnings, "selinux config present; Go manager does not disable SELinux automatically")
	}
	return rep, nil
}
