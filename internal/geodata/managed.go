package geodata

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultCron and DefaultSourceBase mirror the canonical managed geodata object
// from the Bash manager (geodata_managed_json).
const (
	DefaultCron       = "0 3 * * 1"
	DefaultSourceBase = DefaultURL
)

// RuntimeConfigRel is the live Xray runtime config that carries .geodata.
const RuntimeConfigRel = "etc/idleleo/conf/xray/config.json"

// State is the four-way GeoData configuration classification.
type State string

const (
	StateAbsent  State = "absent"
	StateInvalid State = "invalid"
	StateManaged State = "managed"
	StateCustom  State = "custom"
)

// Asset describes one canonical managed GeoData asset.
type Asset struct {
	URL  string `json:"url"`
	File string `json:"file"`
}

// Managed is the canonical .geodata object written into the Xray config.
type Managed struct {
	Cron   string  `json:"cron"`
	Assets []Asset `json:"assets"`
}

// ManagedConfig returns the canonical object for the source base and cron.
func ManagedConfig(base, cron string) Managed {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = DefaultSourceBase
	}
	if strings.TrimSpace(cron) == "" {
		cron = DefaultCron
	}
	return Managed{
		Cron: cron,
		Assets: []Asset{
			{URL: base + "/geoip.dat", File: "geoip.dat"},
			{URL: base + "/geosite.dat", File: "geosite.dat"},
		},
	}
}

// canonicalJSON marshals v with deterministic key ordering (encoding/json sorts
// map keys) and compact separators, matching jq -S -c.
func canonicalJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	var normalized any
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return "", err
	}
	out, err := json.Marshal(normalized)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ConfigState classifies the live config's .geodata block:
//   - invalid: config present but unparsable, or .geodata is not an object/array shape
//   - absent: config missing or .geodata missing/null
//   - managed: .geodata equals the canonical managed object
//   - custom: any other user-authored value (preserved untouched)
func ConfigState(cfgPath, base, cron string) State {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return StateAbsent
		}
		return StateInvalid
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return StateInvalid
	}
	value, exists := doc["geodata"]
	if !exists || value == nil {
		return StateAbsent
	}
	got, err := canonicalJSON(value)
	if err != nil {
		return StateInvalid
	}
	want, err := canonicalJSON(ManagedConfig(base, cron))
	if err != nil {
		return StateInvalid
	}
	if got == want {
		return StateManaged
	}
	return StateCustom
}

// ApplyConfig writes the canonical .geodata block only when the current state
// is absent. Managed is idempotent; custom and invalid are left untouched.
// The original file bytes and mode are restored on any write failure.
func ApplyConfig(cfgPath, base, cron string) (State, bool, error) {
	state := ConfigState(cfgPath, base, cron)
	switch state {
	case StateManaged, StateCustom, StateInvalid:
		return state, false, nil
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			// A config that does not exist yet is not created here; install
			// creates it first, then self-heal runs.
			return StateAbsent, false, nil
		}
		return StateInvalid, false, err
	}
	info, err := os.Lstat(cfgPath)
	if err != nil || !info.Mode().IsRegular() {
		return StateInvalid, false, fmt.Errorf("runtime config %s is not a regular file", cfgPath)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return StateInvalid, false, fmt.Errorf("runtime config is not valid JSON: %w", err)
	}
	doc["geodata"] = ManagedConfig(base, cron)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return StateAbsent, false, err
	}
	if err := writeFileAtomic(cfgPath, append(out, '\n'), info.Mode().Perm()); err != nil {
		_ = writeFileAtomic(cfgPath, raw, info.Mode().Perm())
		return StateAbsent, false, err
	}
	return ConfigState(cfgPath, base, cron), true, nil
}

// crontabCandidates lists the crontab files the Bash manager touches.
var crontabCandidates = []string{"var/spool/cron/crontabs/root", "var/spool/cron/root"}

// LegacyCronLines returns lines pointing at the managed geo_update.sh script.
// Hand-written schedules that do not mention that script are never listed.
func LegacyCronLines(root string) []string {
	var lines []string
	for _, rel := range crontabCandidates {
		body, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(body), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.Contains(line, "geo_update.sh") {
				lines = append(lines, rel+": "+trimmed)
			}
		}
	}
	return lines
}

// RemoveLegacyCronLines removes only lines that reference the managed
// geo_update.sh script, leaving hand-written schedules intact.
func RemoveLegacyCronLines(root string) ([]string, error) {
	var removed []string
	for _, rel := range crontabCandidates {
		p := filepath.Join(root, rel)
		info, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return removed, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return removed, err
		}
		lines := strings.Split(string(body), "\n")
		kept := make([]string, 0, len(lines))
		changed := false
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") && strings.Contains(line, "geo_update.sh") {
				changed = true
				removed = append(removed, rel+": "+trimmed)
				continue
			}
			kept = append(kept, line)
		}
		if !changed {
			continue
		}
		out := strings.TrimRight(strings.Join(kept, "\n"), "\n")
		if out != "" {
			out += "\n"
		}
		if err := writeFileAtomic(p, []byte(out), info.Mode().Perm()); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

// AssetStatus describes one installed asset file.
type AssetStatus struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Bytes  int64  `json:"bytes,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// StatusReport is the read-only GeoData inventory exposed by the CLI.
type StatusReport struct {
	SchemaVersion     int               `json:"schemaVersion"`
	ConfigPath        string            `json:"configPath"`
	ConfigState       State             `json:"configState"`
	AssetDir          string            `json:"assetDir"`
	AssetState        State             `json:"assetState"`
	NativeCron        string            `json:"nativeCron"`
	LegacyCronPresent bool              `json:"legacyCronPresent"`
	LegacyCronLines   []string          `json:"legacyCronLines,omitempty"`
	LegacyDirPresent  bool              `json:"legacyDirPresent"`
	MigrationFailed   bool              `json:"migrationFailed"`
	MigrationReason   string            `json:"migrationReason,omitempty"`
	VersionTag        map[string]string `json:"geoVersions,omitempty"`
	Assets            []AssetStatus     `json:"assets"`
	ManagedManifest   Managed           `json:"managedManifest"`
}

// FailureMarkerRel is the durable marker left when self-heal fails closed.
const FailureMarkerRel = "etc/idleleo/geodata_migration.failed"

// Status builds the read-only GeoData inventory.
func Status(root, base, cron string) StatusReport {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = DefaultSourceBase
	}
	if strings.TrimSpace(cron) == "" {
		cron = DefaultCron
	}
	cfgPath := filepath.Join(root, RuntimeConfigRel)
	rep := StatusReport{
		SchemaVersion:   1,
		ConfigPath:      cfgPath,
		ConfigState:     ConfigState(cfgPath, base, cron),
		AssetDir:        filepath.Join(root, DirRel),
		NativeCron:      cron,
		LegacyCronLines: LegacyCronLines(root),
		ManagedManifest: ManagedConfig(base, cron),
	}
	rep.LegacyCronPresent = len(rep.LegacyCronLines) > 0
	if info, err := os.Lstat(filepath.Join(root, "usr/local/share/xray")); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		rep.LegacyDirPresent = true
	}
	if raw, err := os.ReadFile(filepath.Join(root, FailureMarkerRel)); err == nil {
		rep.MigrationFailed = true
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "reason=") {
				rep.MigrationReason = strings.TrimPrefix(line, "reason=")
			}
		}
	}
	present := 0
	invalid := false
	for _, name := range Assets {
		p := filepath.Join(rep.AssetDir, name)
		st := AssetStatus{Name: name, Path: p}
		info, err := os.Lstat(p)
		if err == nil {
			st.Exists = true
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() == 0 {
				invalid = true
			} else {
				st.Bytes = info.Size()
				if raw, readErr := os.ReadFile(p); readErr == nil {
					sum := sha256.Sum256(raw)
					st.SHA256 = hex.EncodeToString(sum[:])
				} else {
					invalid = true
				}
				present++
			}
		}
		rep.Assets = append(rep.Assets, st)
	}
	switch {
	case present == len(Assets) && !invalid:
		rep.AssetState = StateCustom
		if manifestMatchesAssets(rep.Assets, root) {
			rep.AssetState = StateManaged
		}
	case present == 0 && !invalid:
		rep.AssetState = StateAbsent
	default:
		rep.AssetState = StateInvalid
	}
	if raw, err := os.ReadFile(filepath.Join(root, VersionRel)); err == nil {
		var doc map[string]any
		if json.Unmarshal(raw, &doc) == nil {
			if versions, ok := doc["geo_versions"].(map[string]any); ok {
				rep.VersionTag = map[string]string{}
				for _, asset := range Assets {
					if v, ok := versions[asset].(string); ok {
						rep.VersionTag[asset] = v
					}
				}
			}
		}
	}
	return rep
}

// manifestMatchesAssets is true when every asset has a recorded
// .managed-manifest.json digest that matches the current file.
func manifestMatchesAssets(assets []AssetStatus, root string) bool {
	raw, err := os.ReadFile(filepath.Join(root, DirRel, ".managed-manifest.json"))
	if err != nil {
		return false
	}
	var manifest struct {
		Assets map[string]string `json:"assets"`
	}
	if json.Unmarshal(raw, &manifest) != nil || len(manifest.Assets) != len(assets) {
		return false
	}
	for _, a := range assets {
		if manifest.Assets[a.Name] != a.SHA256 || a.SHA256 == "" {
			return false
		}
	}
	return true
}

// WriteAssetManifest records sha256 digests of the managed assets. Called
// after a successful refresh so the state can distinguish managed vs custom.
func WriteAssetManifest(root, version string) error {
	dir := filepath.Join(root, DirRel)
	manifest := struct {
		SchemaVersion int               `json:"schemaVersion"`
		Version       string            `json:"version,omitempty"`
		SourceBase    string            `json:"sourceBase"`
		Assets        map[string]string `json:"assets"`
	}{SchemaVersion: 1, Version: version, SourceBase: DefaultSourceBase, Assets: map[string]string{}}
	for _, name := range Assets {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		manifest.Assets[name] = hex.EncodeToString(sum[:])
	}
	out, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, ".managed-manifest.json"), append(out, '\n'), 0o644)
}

func writeFailureMarker(root, reason string) {
	target := filepath.Join(root, FailureMarkerRel)
	body := fmt.Sprintf("status=failed\nreason=%s\ntime=%s\n", reason, time.Now().Format("2006-01-02 15:04:05"))
	_ = os.MkdirAll(filepath.Dir(target), 0o755)
	_ = os.WriteFile(target, []byte(body), 0o644)
}

func clearFailureMarker(root string) {
	_ = os.Remove(filepath.Join(root, FailureMarkerRel))
}

// ResetFailureMarker drops the durable self-heal failure marker.
func ResetFailureMarker(root string) error {
	err := os.Remove(filepath.Join(root, FailureMarkerRel))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// SelfHeal performs the idempotent GeoData layout + native-config migration.
// It fails closed: custom config, invalid config, layout conflicts and write
// failures never remove the legacy geo_update.sh cron. Only once the config is
// verifiably managed is the legacy cron removed.
func SelfHeal(root, base, cron string) (StatusReport, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = DefaultSourceBase
	}
	if strings.TrimSpace(cron) == "" {
		cron = DefaultCron
	}
	cfgPath := filepath.Join(root, RuntimeConfigRel)
	hadLegacyDir := legacyDirEvidence(root)
	if hadLegacyDir {
		if _, _, err := MigrateLegacyDir(root); err != nil {
			writeFailureMarker(root, "layout")
			return Status(root, base, cron), err
		}
	}
	state := ConfigState(cfgPath, base, cron)
	if state != StateManaged && len(LegacyCronLines(root)) == 0 && !hadLegacyDir {
		// Deliberate opt-out (no managed block and no legacy evidence).
		clearFailureMarker(root)
		return Status(root, base, cron), nil
	}
	switch state {
	case StateCustom:
		clearFailureMarker(root)
		return Status(root, base, cron), nil
	case StateInvalid:
		writeFailureMarker(root, "invalid_config")
		return Status(root, base, cron), errors.New("runtime config cannot be parsed; legacy GeoData refresh left untouched")
	}
	// absent or managed
	var snapshot []byte
	var mode os.FileMode
	if state == StateAbsent {
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			writeFailureMarker(root, "snapshot")
			return Status(root, base, cron), err
		}
		snapshot = raw
		if info, err := os.Stat(cfgPath); err == nil {
			mode = info.Mode().Perm()
		}
	}
	newState, changed, err := ApplyConfig(cfgPath, base, cron)
	if err != nil {
		writeFailureMarker(root, "native_enable")
		return Status(root, base, cron), err
	}
	if newState != StateManaged {
		if changed && snapshot != nil {
			_ = writeFileAtomic(cfgPath, snapshot, mode)
		}
		writeFailureMarker(root, "native_state")
		return Status(root, base, cron), fmt.Errorf("GeoData config state after apply is %s, not managed", newState)
	}
	if _, err := RemoveLegacyCronLines(root); err != nil {
		writeFailureMarker(root, "legacy_cron")
		return Status(root, base, cron), err
	}
	clearFailureMarker(root)
	return Status(root, base, cron), nil
}

func legacyDirEvidence(root string) bool {
	info, err := os.Lstat(filepath.Join(root, "usr/local/share/xray"))
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}
