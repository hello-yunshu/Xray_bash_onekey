package schedule

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ComponentFailuresDirRel is the durable per-component failure store. One file
// per component mirrors Bash auto_update.sh's per-component record and keeps a
// repeated failure from overwriting another component's context.
const ComponentFailuresDirRel = "etc/idleleo/alerts/components"

var componentPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ComponentFailure is the durable record of one failed automatic component
// update. It is intentionally small: enough to suppress a futile blind retry,
// to show the operator what failed, and to provide an exact retry command.
type ComponentFailure struct {
	SchemaVersion int    `json:"schemaVersion"`
	Component     string `json:"component"`
	Version       string `json:"version,omitempty"`
	// Source and ManifestSHA256 are the manifest identity for this target.
	// Automatic retries are suppressed only while version and identity both
	// match, so republishing a different signed manifest re-enables the attempt.
	Source         string `json:"source,omitempty"`
	ManifestSHA256 string `json:"manifestSha256,omitempty"`
	Error          string `json:"error"`
	FailedAt       string `json:"failedAt"`
	Attempts       int    `json:"attempts"`
	FirstFailedAt  string `json:"firstFailedAt,omitempty"`
	RetryHint      string `json:"retryHint"`
	ManualRetry    string `json:"manualRetry"`
}

func componentFailureRel(component string) string {
	if !componentPattern.MatchString(component) {
		component = "invalid"
	}
	return ComponentFailuresDirRel + "/" + component + ".json"
}

func componentFailurePath(root, component string) string {
	return path(root, componentFailureRel(component))
}

// RecordComponentFailure upserts the per-component record without manifest
// identity. Callers that know the signed manifest should use
// RecordComponentFailureWithIdentity so same-target retries can be suppressed.
func RecordComponentFailure(root, component, version, detail, at, manualRetry string) (ComponentFailure, error) {
	return RecordComponentFailureWithIdentity(root, component, version, "", "", detail, at, manualRetry)
}

// RecordComponentFailureWithIdentity upserts the per-component record and
// increments the attempt counter when the same component/version/manifest
// identity is recorded again. A corrupt or different-target record starts a
// fresh one.
func RecordComponentFailureWithIdentity(root, component, version, source, manifestSHA256, detail, at, manualRetry string) (ComponentFailure, error) {
	rec := ComponentFailure{
		SchemaVersion:  SchemaVersion,
		Component:      component,
		Version:        version,
		Source:         strings.TrimSpace(source),
		ManifestSHA256: strings.ToLower(strings.TrimSpace(manifestSHA256)),
		Error:          detail,
		FailedAt:       at,
		Attempts:       1,
		FirstFailedAt:  at,
		ManualRetry:    manualRetry,
	}
	rec.RetryHint = "automatic retry is suppressed for this target until the version/manifest changes or the failure record is cleared; fix the cause, then run the manual retry command (or delete the failure record to force an immediate retry)"
	if !componentPattern.MatchString(component) {
		return rec, fmt.Errorf("invalid component name %q", component)
	}
	p := componentFailurePath(root, component)
	if b, err := os.ReadFile(p); err == nil {
		var prev ComponentFailure
		if json.Unmarshal(b, &prev) == nil && prev.Component == component {
			sameTarget := strings.TrimPrefix(prev.Version, "v") == strings.TrimPrefix(version, "v") &&
				strings.TrimSpace(prev.Source) == rec.Source &&
				strings.ToLower(strings.TrimSpace(prev.ManifestSHA256)) == rec.ManifestSHA256
			if sameTarget {
				if prev.Attempts > 0 {
					rec.Attempts = prev.Attempts + 1
				}
				if prev.FirstFailedAt != "" {
					rec.FirstFailedAt = prev.FirstFailedAt
				}
			}
		}
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return rec, fmt.Errorf("encode component failure %s: %w", component, err)
	}
	if err := writeAtomic(p, append(b, '\n'), 0o640); err != nil {
		return rec, fmt.Errorf("persist component failure %s: %w", component, err)
	}
	return rec, nil
}

// ShouldSkipComponentFailure reports whether an identical target (component,
// version and manifest identity) already failed and automatic retry must be
// suppressed. Empty versions (manifest-load failures) and legacy records
// without identity are not suppressed.
func ShouldSkipComponentFailure(root, component, version, source, manifestSHA256 string) (ComponentFailure, bool) {
	if strings.TrimSpace(version) == "" {
		return ComponentFailure{}, false
	}
	b, err := os.ReadFile(componentFailurePath(root, component))
	if err != nil {
		return ComponentFailure{}, false
	}
	var rec ComponentFailure
	if json.Unmarshal(b, &rec) != nil || rec.Component != component {
		return ComponentFailure{}, false
	}
	if strings.TrimSpace(rec.Version) == "" ||
		strings.TrimPrefix(rec.Version, "v") != strings.TrimPrefix(strings.TrimSpace(version), "v") {
		return rec, false
	}
	if rec.Source == "" && rec.ManifestSHA256 == "" {
		return rec, false
	}
	if strings.TrimSpace(rec.Source) == strings.TrimSpace(source) &&
		strings.EqualFold(rec.ManifestSHA256, strings.TrimSpace(manifestSHA256)) {
		return rec, true
	}
	return rec, false
}

// ClearComponentFailure removes a component's record after a successful update
// (or a successful explicit retry).
func ClearComponentFailure(root, component string) error {
	err := os.Remove(componentFailurePath(root, component))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// ComponentFailures returns every readable per-component failure sorted by
// component name. Missing directory means no failures. Corrupt records are
// returned as an error alongside the readable records so a lost record never
// looks like a clean state.
func ComponentFailures(root string) ([]ComponentFailure, error) {
	dir := path(root, ComponentFailuresDirRel)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read component failure directory: %w", err)
	}
	out := []ComponentFailure{}
	var firstErr error
	note := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			note(fmt.Errorf("read component failure %s: %w", entry.Name(), err))
			continue
		}
		var rec ComponentFailure
		if err := json.Unmarshal(b, &rec); err != nil {
			note(fmt.Errorf("parse component failure %s: %w", entry.Name(), err))
			continue
		}
		if rec.Component == "" {
			note(fmt.Errorf("parse component failure %s: missing component", entry.Name()))
			continue
		}
		if !componentPattern.MatchString(rec.Component) || rec.Component+".json" != entry.Name() {
			note(fmt.Errorf("parse component failure %s: component %q does not match filename", entry.Name(), rec.Component))
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Component < out[j].Component })
	return out, firstErr
}

// ComponentRetryHint returns the human-facing retry hint stored for a
// component, if any.
func ComponentRetryHint(root, component string) string {
	b, err := os.ReadFile(componentFailurePath(root, component))
	if err != nil {
		return ""
	}
	var rec ComponentFailure
	if json.Unmarshal(b, &rec) != nil || rec.Component != component {
		return ""
	}
	return rec.RetryHint
}
