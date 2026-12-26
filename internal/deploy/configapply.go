package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// ConfigApplySpec is one `xray config apply` request.
type ConfigApplySpec struct {
	Root                 string
	ConfigPath           string
	Overlay              []byte
	OverlayName          string
	FromOverlay          bool
	DryRun               bool
	NoRestart            bool
	NoProbe              bool
	AllowNonLoopback     bool
	AllowContainerWrites bool
}

// ConfigValidateReport is the JSON contract of `xray config validate`.
type ConfigValidateReport struct {
	SchemaVersion int                    `json:"schemaVersion"`
	Valid         bool                   `json:"valid"`
	Errors        []xraycfg.OverlayIssue `json:"errors"`
	Warnings      []string               `json:"warnings"`
	CheckedWith   string                 `json:"checkedWith"`
	AllowedKeys   []string               `json:"allowedKeys"`
}

// OverlayCheckError classifies a validate/diff failure so the CLI can map it
// onto the contract exit codes (2 schema, 4 JSON, 6 permission, 8 xray -test).
type OverlayCheckError struct {
	Code int
	Kind string
	Msg  string
}

func (e *OverlayCheckError) Error() string { return e.Msg }

// ConfigDiffReport is the JSON contract of `xray config diff`.
type ConfigDiffReport struct {
	SchemaVersion int                 `json:"schemaVersion"`
	OldSHA256     string              `json:"oldSha256"`
	NewSHA256     string              `json:"newSha256"`
	Entries       []xraycfg.DiffEntry `json:"entries"`
	Changed       []string            `json:"changed"`
	Restart       bool                `json:"restart"`
	Disconnect    bool                `json:"disconnect"`
	Warnings      []string            `json:"warnings"`
	OverlaySHA256 string              `json:"overlaySha256,omitempty"`
	UnknownKeys   []string            `json:"unknownKeys"`
}

// ConfigApplyReport is the JSON contract of `xray config apply`.
type ConfigApplyReport struct {
	SchemaVersion  int      `json:"schemaVersion"`
	Applied        bool     `json:"applied"`
	DryRun         bool     `json:"dryRun"`
	OldSHA256      string   `json:"oldSha256"`
	NewSHA256      string   `json:"newSha256"`
	OverlaySHA256  string   `json:"overlaySha256,omitempty"`
	BackupDir      string   `json:"backupDir,omitempty"`
	Changed        []string `json:"changed"`
	ServiceRestart bool     `json:"serviceRestart"`
	Probe          string   `json:"probe"`
	Warnings       []string `json:"warnings"`
	FailurePoint   string   `json:"failurePoint,omitempty"`
	OverlayPath    string   `json:"overlayPath,omitempty"`
	ManifestPath   string   `json:"manifestPath,omitempty"`
}

// RebaselineSpec is one `xray config rebaseline --accept` request.
type RebaselineSpec struct {
	Root                 string
	ConfigPath           string
	Accept               bool
	Reason               string
	NoCheck              bool
	AllowContainerWrites bool
}

// RebaselineReport is the JSON contract of `xray config rebaseline`.
type RebaselineReport struct {
	SchemaVersion int      `json:"schemaVersion"`
	Rebaselined   bool     `json:"rebaselined"`
	OldSHA256     string   `json:"oldSha256"`
	NewSHA256     string   `json:"newSha256"`
	ManagedDiff   []string `json:"managedDiff"`
	Warnings      []string `json:"warnings"`
}

// OverlayShowReport is the JSON contract of `xray config overlay show`.
type OverlayShowReport struct {
	SchemaVersion int                      `json:"schemaVersion"`
	Path          string                   `json:"path"`
	Present       bool                     `json:"present"`
	SHA256        string                   `json:"sha256,omitempty"`
	Overlay       json.RawMessage          `json:"overlay,omitempty"`
	Pending       bool                     `json:"pending"`
	Manifest      *xraycfg.OverlayManifest `json:"manifest,omitempty"`
	Warnings      []string                 `json:"warnings"`
}

// overlayContext loads the managed edit context, the previous overlay (nil
// when none or unparsable) and whether the previous overlay was unparsable.
func overlayContext(ctx context.Context, paths host.Paths, raw []byte) (xraycfg.EditDefaults, string, *xraycfg.Overlay, bool, error) {
	base, nginxDir, err := editBase(paths, raw)
	if err != nil {
		return xraycfg.EditDefaults{}, "", nil, false, err
	}
	if nginxDir != "" {
		base.FrontNginx = editFrontNginxCapabilities(ctx, paths.Root)
	}
	if meta, _, metaErr := store.LoadMetadata(paths); metaErr == nil && meta.ShareLinkOnly != nil {
		base.LinkFingerprint = meta.ShareLinkOnly.Fingerprint
		base.LinkSpiderX = meta.ShareLinkOnly.SpiderX
	}
	if blockState, ok, blockErr := loadBlockState(paths); blockErr != nil {
		return xraycfg.EditDefaults{}, "", nil, false, blockErr
	} else if ok {
		base.RoutingBlock = &blockState
	}
	old, hadInvalid, err := readExistingOverlay(paths)
	if err != nil {
		return xraycfg.EditDefaults{}, "", nil, false, err
	}
	base.Overlay = old
	return base, nginxDir, old, hadInvalid, nil
}

func readExistingOverlay(paths host.Paths) (*xraycfg.Overlay, bool, error) {
	p, err := paths.Join(paths.RuntimeOverlay(), false)
	if err != nil {
		return nil, false, nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, store.ClassifyOS("overlay read", err)
	}
	ov, parseErr := xraycfg.ParseOverlay(raw)
	if parseErr != nil {
		return nil, true, nil
	}
	return ov, false, nil
}

// overlayModeError rejects install shapes the overlay contract does not cover:
// relay installs (no Xray runtime config, only relay-stream.conf) and
// tls-direct installs (TLS listener without a managed Nginx front). Both are a
// deterministic exit 12 rather than a generic failure or a silent no-op.
func overlayModeError(paths host.Paths, raw []byte) error {
	dir, dirErr := joinDir(paths, nginxDirRel)
	if dirErr == nil {
		if _, statErr := os.Stat(filepath.Join(dir, "relay-stream.conf")); statErr == nil {
			return store.New(store.KindUnsupported, "overlay is not supported for relay installations (relay-stream.conf); use the relay edit flags instead", nil)
		}
	}
	if len(raw) == 0 || dirErr != nil {
		return nil
	}
	if _, statErr := os.Stat(filepath.Join(dir, "00-xray.conf")); statErr == nil {
		return nil // a managed Nginx front: reality-nginx / tls / balance modes
	}
	var probe struct {
		Inbounds []struct {
			Protocol       string `json:"protocol"`
			StreamSettings struct {
				Security string `json:"security"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return nil
	}
	for _, in := range probe.Inbounds {
		if !strings.EqualFold(in.Protocol, "vless") {
			continue
		}
		if strings.EqualFold(in.StreamSettings.Security, "tls") {
			return store.New(store.KindUnsupported, "overlay is not supported for tls-direct installations (TLS listener without a managed Nginx front)", nil)
		}
		break
	}
	return nil
}

// compileForOverlay rebuilds the managed core and compiles candidate on top.
func compileForOverlay(raw []byte, base xraycfg.EditDefaults, candidate *xraycfg.Overlay, allowNonLoopback bool) ([]byte, string, xraycfg.MergeReport, error) {
	core, shareURI, err := xraycfg.BuildCore(raw, base)
	if err != nil {
		return nil, "", xraycfg.MergeReport{}, err
	}
	compiled, report, err := xraycfg.CompileOverlay(core, candidate, xraycfg.CompileOptions{
		AllowNonLoopback: allowNonLoopback,
		BlockApplied:     base.RoutingBlock != nil,
	})
	if err != nil {
		return nil, "", report, err
	}
	return compiled, shareURI, report, nil
}

func overlayCheckExit(err error) (*OverlayCheckError, bool) {
	var jerr *xraycfg.OverlayJSONError
	if errors.As(err, &jerr) {
		return &OverlayCheckError{Code: 4, Kind: "json", Msg: jerr.Msg}, true
	}
	var ierr *xraycfg.OverlayInvalidError
	if errors.As(err, &ierr) {
		return &OverlayCheckError{Code: 2, Kind: "invalid", Msg: ierr.Error()}, true
	}
	var se *store.Error
	if errors.As(err, &se) && se.Kind == store.KindPermission {
		return &OverlayCheckError{Code: 6, Kind: "permission", Msg: se.Msg}, true
	}
	return nil, false
}

// ValidateOverlayFile checks a candidate overlay without writing the root.
func ValidateOverlayFile(ctx context.Context, root, configOverride string, overlayRaw []byte, allowNonLoopback bool) (ConfigValidateReport, error) {
	report := ConfigValidateReport{
		SchemaVersion: 1, Errors: []xraycfg.OverlayIssue{}, Warnings: []string{},
		CheckedWith: "structural", AllowedKeys: append([]string{}, xraycfg.OverlayAllowedKeys...),
	}
	paths, err := host.NewPaths(root)
	if err != nil {
		return report, &OverlayCheckError{Code: 2, Kind: "invalid", Msg: err.Error()}
	}
	if modeErr := overlayModeError(paths, nil); modeErr != nil {
		return report, modeErr
	}
	configPath, err := store.ResolveRuntimePath(paths, configOverride)
	if err != nil {
		if ce, ok := overlayCheckExit(err); ok {
			return report, ce
		}
		return report, err
	}
	raw, _, err := store.ReadRegular(configPath, "runtime config")
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) && se.Kind == store.KindPermission {
			return report, &OverlayCheckError{Code: 6, Kind: "permission", Msg: se.Msg}
		}
		return report, err
	}
	if modeErr := overlayModeError(paths, raw); modeErr != nil {
		return report, modeErr
	}
	base, _, _, _, err := overlayContext(ctx, paths, raw)
	if err != nil {
		return report, err
	}
	candidate, err := xraycfg.ParseOverlay(overlayRaw)
	if err != nil {
		return report, &OverlayCheckError{Code: 4, Kind: "json", Msg: err.Error()}
	}
	compiled, _, merge, err := compileForOverlay(raw, base, candidate, allowNonLoopback)
	if err != nil {
		if ce, ok := overlayCheckExit(err); ok {
			report.Errors = issuesOf(err)
			return report, ce
		}
		return report, err
	}
	report.Warnings = append(report.Warnings, merge.Warnings...)
	if len(merge.UnknownKeys) > 0 {
		report.Warnings = append(report.Warnings, "unknown overlay keys passed through: "+strings.Join(merge.UnknownKeys, ", "))
	}
	bin, err := paths.Join(binaryRel, false)
	if err != nil {
		return report, err
	}
	if fi, statErr := os.Stat(bin); statErr != nil || !fi.Mode().IsRegular() {
		// Fail closed: without the real Xray binary `xray -test` cannot run, so a
		// structural pass must never be reported as a valid candidate.
		report.Valid = false
		report.CheckedWith = "unavailable"
		report.Errors = append(report.Errors, xraycfg.OverlayIssue{
			Path: "", Code: "xray-binary-missing",
			Message: "xray binary is missing or not a regular file; cannot run xray -test",
		})
		return report, &OverlayCheckError{Code: 8, Kind: "validation", Msg: "xray binary is missing or not a regular file; install the Xray core before validating"}
	}
	tmp, err := os.CreateTemp(filepath.Dir(configPath), ".overlay-validate-*.json")
	if err != nil {
		if os.IsPermission(err) {
			return report, &OverlayCheckError{Code: 6, Kind: "permission", Msg: err.Error()}
		}
		return report, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(compiled); err != nil {
		tmp.Close()
		return report, err
	}
	if err := tmp.Close(); err != nil {
		return report, err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return report, err
	}
	if err := runXrayTest(ctx, bin, tmpName, geodataEnv(paths.Root)); err != nil {
		report.CheckedWith = "xray -test"
		report.Errors = append(report.Errors, xraycfg.OverlayIssue{Path: "", Code: "xray-test-failed", Message: err.Error()})
		return report, &OverlayCheckError{Code: 8, Kind: "validation", Msg: err.Error()}
	}
	report.Valid = true
	report.CheckedWith = "xray -test"
	return report, nil
}

func issuesOf(err error) []xraycfg.OverlayIssue {
	var ierr *xraycfg.OverlayInvalidError
	if errors.As(err, &ierr) {
		return ierr.Issues
	}
	return []xraycfg.OverlayIssue{{Path: "", Code: "invalid", Message: err.Error()}}
}

// DiffOverlayFile compares the live config with the compiled candidate.
func DiffOverlayFile(ctx context.Context, root, configOverride string, overlayRaw []byte, allowNonLoopback bool) (ConfigDiffReport, error) {
	report := ConfigDiffReport{SchemaVersion: 1, Entries: []xraycfg.DiffEntry{}, Changed: []string{}, Warnings: []string{}, UnknownKeys: []string{}}
	paths, err := host.NewPaths(root)
	if err != nil {
		return report, &OverlayCheckError{Code: 2, Kind: "invalid", Msg: err.Error()}
	}
	if modeErr := overlayModeError(paths, nil); modeErr != nil {
		return report, modeErr
	}
	configPath, err := store.ResolveRuntimePath(paths, configOverride)
	if err != nil {
		return report, err
	}
	raw, _, err := store.ReadRegular(configPath, "runtime config")
	if err != nil {
		return report, err
	}
	if modeErr := overlayModeError(paths, raw); modeErr != nil {
		return report, modeErr
	}
	base, _, _, _, err := overlayContext(ctx, paths, raw)
	if err != nil {
		return report, err
	}
	candidate, err := xraycfg.ParseOverlay(overlayRaw)
	if err != nil {
		return report, &OverlayCheckError{Code: 4, Kind: "json", Msg: err.Error()}
	}
	compiled, _, merge, err := compileForOverlay(raw, base, candidate, allowNonLoopback)
	if err != nil {
		if ce, ok := overlayCheckExit(err); ok {
			return report, ce
		}
		return report, err
	}
	entries, changed, err := xraycfg.DiffConfigs(raw, compiled)
	if err != nil {
		return report, err
	}
	report.OldSHA256 = store.HashBytes(raw)
	report.NewSHA256 = store.HashBytes(compiled)
	report.Entries = entries
	report.Changed = changed
	report.OverlaySHA256 = candidate.SHA256
	report.UnknownKeys = merge.UnknownKeys
	report.Warnings = append(report.Warnings, merge.Warnings...)
	report.Restart = len(entries) > 0
	report.Disconnect = managedEntryDisconnect(entries)
	return report, nil
}

// managedEntryDisconnect reports whether a diff touches a managed inbound
// port/listen/stream, which drops live client sessions.
func managedEntryDisconnect(entries []xraycfg.DiffEntry) bool {
	for _, e := range entries {
		if strings.HasPrefix(e.Path, "inbounds[") && !strings.HasSuffix(e.Path, ".tag") {
			if strings.Contains(e.Path, ".port") || strings.Contains(e.Path, ".listen") || strings.Contains(e.Path, "streamSettings") {
				return true
			}
		}
	}
	return false
}

func writeOverlayBackup(paths host.Paths, configPath string, configRaw []byte, overlayRaw, manifestRaw, metaRaw []byte, rep ConfigApplyReport) (string, error) {
	base, err := joinDir(paths, editBackupRel)
	if err != nil {
		return "", err
	}
	stamp := "edit-" + time.Now().UTC().Format("20060102T150405")
	dir := filepath.Join(base, stamp)
	for i := 2; ; i++ {
		if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
			break
		}
		dir = filepath.Join(base, fmt.Sprintf("%s-%d", stamp, i))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := writeFileAtomic(filepath.Join(dir, "config.json"), configRaw, 0o600); err != nil {
		return "", err
	}
	if len(overlayRaw) > 0 {
		if err := writeFileAtomic(filepath.Join(dir, "overlay.json"), overlayRaw, 0o600); err != nil {
			return "", err
		}
	}
	if len(manifestRaw) > 0 {
		if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifestRaw, 0o600); err != nil {
			return "", err
		}
	}
	if len(metaRaw) > 0 {
		if err := writeFileAtomic(filepath.Join(dir, "metadata.json"), metaRaw, 0o600); err != nil {
			return "", err
		}
	}
	// The descriptive record lives in apply.json so the four live files stay
	// byte-for-byte as they were (manifest.json is the previous compile
	// manifest, never a generated summary).
	info, _ := json.MarshalIndent(map[string]any{
		"configPath":  configPath,
		"changed":     rep.Changed,
		"createdAt":   time.Now().UTC().Format(time.RFC3339),
		"overlaySha":  rep.OverlaySHA256,
		"oldSha256":   rep.OldSHA256,
		"newSha256":   rep.NewSHA256,
		"operation":   "config-apply",
		"rollbackTip": "restore config.json, overlay.json, manifest.json and metadata.json from this directory to recover manually, then restart xray; do not run backup recover for a failed config edit/apply",
	}, "", "  ")
	info = append(info, '\n')
	if err := writeFileAtomic(filepath.Join(dir, "apply.json"), info, 0o600); err != nil {
		return "", err
	}
	return dir, nil
}

func manifestBytes(report xraycfg.MergeReport) []byte {
	doc := xraycfg.OverlayManifest{
		SchemaVersion:       xraycfg.OverlaySchemaVersion,
		CompiledSHA256:      report.CompiledSHA256,
		OverlaySHA256:       report.OverlaySHA256,
		ManagedInboundTags:  report.ManagedInboundTags,
		UserInboundTags:     report.UserInboundTags,
		ManagedOutboundTags: report.ManagedOutboundTags,
		ReservedPorts:       report.ReservedPorts,
		CompiledAt:          time.Now().UTC().Format(time.RFC3339),
	}
	body, _ := json.MarshalIndent(doc, "", "  ")
	return append(body, '\n')
}

func overlayProbeAddress(base xraycfg.EditDefaults, compiled []byte) string {
	if base.Mode == xraycfg.ModeReality {
		var probe struct {
			Inbounds []struct {
				Protocol string `json:"protocol"`
				Listen   string `json:"listen"`
				Port     int    `json:"port"`
			} `json:"inbounds"`
		}
		if json.Unmarshal(compiled, &probe) == nil {
			for _, in := range probe.Inbounds {
				if strings.EqualFold(in.Protocol, "vless") && in.Port > 0 {
					listen := in.Listen
					if listen == "" || listen == "0.0.0.0" || listen == "::" {
						listen = "127.0.0.1"
					}
					return net.JoinHostPort(listen, strconv.Itoa(in.Port))
				}
			}
		}
	}
	return probeAddress(base.PublicPort)
}

// ApplyOverlay validates, compiles and commits an overlay transaction. Nothing
// on disk changes until the candidate passes the real `xray -test`; any failure
// after that restores config, overlay, manifest, metadata and the old service.
func ApplyOverlay(ctx context.Context, spec ConfigApplySpec) (ConfigApplyReport, error) {
	paths, err := host.NewPaths(spec.Root)
	if err != nil {
		return ConfigApplyReport{}, err
	}
	// Mode rejection and ownership are preflight checks: they must fail before
	// the update lock file or any backup/journal is touched.
	if modeErr := overlayModeError(paths, nil); modeErr != nil {
		return ConfigApplyReport{}, modeErr
	}
	configPath, err := store.ResolveRuntimePath(paths, spec.ConfigPath)
	if err != nil {
		return ConfigApplyReport{}, err
	}
	if err := requireNativeInstall(paths); err != nil {
		return ConfigApplyReport{}, err
	}
	preRaw, _, err := store.ReadRegular(configPath, "runtime config")
	if err != nil {
		return ConfigApplyReport{}, err
	}
	if modeErr := overlayModeError(paths, preRaw); modeErr != nil {
		return ConfigApplyReport{}, modeErr
	}
	recoveredPending := false
	if !spec.DryRun {
		if err := requireWriteAccess(paths, spec.AllowContainerWrites); err != nil {
			return ConfigApplyReport{}, err
		}
		if err := requireManagedOwnership(paths); err != nil {
			return ConfigApplyReport{}, err
		}
		lock, err := host.AcquireUpdate(paths.LockFile())
		if err != nil {
			return ConfigApplyReport{}, err
		}
		defer lock.Release()
		// A hard kill can leave a PREPARED change journal behind. Converge it
		// while holding the same lock (never via change.Recover, which would
		// re-acquire it in this process) before reading the config baseline.
		pending, pendErr := pendingJournal(paths)
		if pendErr != nil {
			return ConfigApplyReport{}, &change.RecoveryError{Msg: "pending journal cannot be inspected: " + pendErr.Error()}
		}
		if pending {
			if _, recErr := change.RecoverLocked(ctx, change.Journal{Path: paths.JournalFile()}); recErr != nil {
				return ConfigApplyReport{}, recErr
			}
			recoveredPending = true
		}
	}
	raw, _, err := store.ReadRegular(configPath, "runtime config")
	if err != nil {
		return ConfigApplyReport{}, err
	}
	if modeErr := overlayModeError(paths, raw); modeErr != nil {
		return ConfigApplyReport{}, modeErr
	}
	base, _, _, hadInvalidOverlay, err := overlayContext(ctx, paths, raw)
	if err != nil {
		return ConfigApplyReport{}, err
	}
	overlayPath, err := paths.Join(paths.RuntimeOverlay(), true)
	if err != nil {
		return ConfigApplyReport{}, err
	}
	manifestPath, err := paths.Join(paths.RuntimeManifest(), true)
	if err != nil {
		return ConfigApplyReport{}, err
	}
	var newOverlayRaw []byte
	if spec.FromOverlay {
		newOverlayRaw, err = os.ReadFile(overlayPath)
		if err != nil {
			if os.IsNotExist(err) {
				return ConfigApplyReport{}, fmt.Errorf("overlay file %s does not exist", paths.RuntimeOverlay())
			}
			return ConfigApplyReport{}, store.ClassifyOS("overlay read", err)
		}
	} else {
		newOverlayRaw = spec.Overlay
	}
	candidate, err := xraycfg.ParseOverlay(newOverlayRaw)
	if err != nil {
		return ConfigApplyReport{}, &OverlayCheckError{Code: 4, Kind: "json", Msg: err.Error()}
	}
	compiled, shareURI, merge, err := compileForOverlay(raw, base, candidate, spec.AllowNonLoopback)
	if err != nil {
		if ce, ok := overlayCheckExit(err); ok {
			return ConfigApplyReport{}, ce
		}
		return ConfigApplyReport{}, err
	}
	_, changed, err := xraycfg.DiffConfigs(raw, compiled)
	if err != nil {
		return ConfigApplyReport{}, err
	}
	rep := ConfigApplyReport{
		SchemaVersion: 1, OldSHA256: store.HashBytes(raw), NewSHA256: store.HashBytes(compiled),
		OverlaySHA256: candidate.SHA256, Changed: changed, Warnings: append([]string{}, merge.Warnings...),
		OverlayPath: overlayPath, ManifestPath: manifestPath, Probe: "skipped",
	}
	if recoveredPending {
		rep.Warnings = append(rep.Warnings, "recovered pending journal")
	}
	if hadInvalidOverlay && !spec.FromOverlay {
		rep.Warnings = append(rep.Warnings, "existing overlay.json is invalid and was replaced")
	}
	if len(merge.UnknownKeys) > 0 {
		rep.Warnings = append(rep.Warnings, "unknown overlay keys passed through: "+strings.Join(merge.UnknownKeys, ", "))
	}
	if spec.DryRun {
		rep.DryRun = true
		rep.Probe = "skipped: --dry-run"
		return rep, nil
	}
	bin, err := paths.Join(binaryRel, false)
	if err != nil {
		return rep, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(configPath), ".overlay-candidate-*.json")
	if err != nil {
		return rep, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(compiled); err != nil {
		tmp.Close()
		return rep, err
	}
	if err := tmp.Close(); err != nil {
		return rep, err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return rep, err
	}
	if err := runXrayTest(ctx, bin, tmpName, geodataEnv(paths.Root)); err != nil {
		return rep, &OverlayCheckError{Code: 8, Kind: "validation", Msg: err.Error()}
	}

	configState, err := captureFile(configPath)
	if err != nil {
		return rep, err
	}
	overlayState, err := captureFile(overlayPath)
	if err != nil {
		return rep, err
	}
	manifestState, err := captureFile(manifestPath)
	if err != nil {
		return rep, err
	}
	metaPath, err := paths.Join(paths.ManagerMetadata(), true)
	if err != nil {
		return rep, err
	}
	metaState, err := captureFile(metaPath)
	if err != nil {
		return rep, err
	}
	oldMetaRaw, _ := json.Marshal(map[string]any{})
	if metaState.exists {
		oldMetaRaw = metaState.data
	}
	var oldManifestRaw []byte
	if manifestState.exists {
		oldManifestRaw = manifestState.data
	}
	backupDir, err := writeOverlayBackup(paths, configPath, raw, overlayState.data, oldManifestRaw, oldMetaRaw, rep)
	if err != nil {
		return rep, err
	}
	rep.BackupDir = backupDir

	changedConfig := !bytes.Equal(raw, compiled)
	changedOverlay := !overlayState.exists || !bytes.Equal(overlayState.data, newOverlayRaw)
	restartNeeded := changedConfig && !spec.NoRestart
	rollback := func(point string, cause error) (ConfigApplyReport, error) {
		rep.FailurePoint = point
		restoreErr := overlayState.restore()
		if err := configState.restore(); err != nil {
			restoreErr = joinRollbackErr(restoreErr, "runtime config restore", err)
		}
		if err := manifestState.restore(); err != nil {
			restoreErr = joinRollbackErr(restoreErr, "manifest restore", err)
		}
		if err := metaState.restore(); err != nil {
			restoreErr = joinRollbackErr(restoreErr, "metadata restore", err)
		}
		if restartNeeded {
			_ = service(ctx, "reset-failed", "xray")
			if err := service(ctx, "restart", "xray"); err != nil {
				restoreErr = joinRollbackErr(restoreErr, "xray restart", err)
			} else if state := waitActive(ctx); state != "active" {
				restoreErr = joinRollbackErr(restoreErr, "xray rollback", fmt.Errorf("xray did not become active after rollback (state %s)", state))
			}
		}
		return rep, &editRollbackError{cause: cause, restoreErr: restoreErr}
	}

	if changedOverlay {
		if err := writeFileAtomic(overlayPath, newOverlayRaw, 0o600); err != nil {
			return rollback("write-overlay", err)
		}
		if err := os.Chmod(overlayPath, 0o600); err != nil {
			return rollback("write-overlay", err)
		}
	}
	if changedConfig {
		if err := writeFileAtomic(configPath, compiled, configState.mode); err != nil {
			return rollback("write-config", err)
		}
		if configState.uid >= 0 && configState.gid >= 0 {
			if err := chownFile(configPath, configState.uid, configState.gid); err != nil {
				return rollback("write-config", err)
			}
		}
	}
	if err := writeFileAtomic(manifestPath, manifestBytes(merge), 0o600); err != nil {
		return rollback("write-manifest", err)
	}
	if restartNeeded {
		if err := service(ctx, "restart", "xray"); err != nil {
			return rollback("xray-restart", err)
		}
		if state := waitActive(ctx); state != "active" {
			return rollback("xray-restart", fmt.Errorf("xray did not become active after applying the overlay (state %s)", state))
		}
		time.Sleep(750 * time.Millisecond)
		if state := waitActive(ctx); state != "active" {
			return rollback("xray-restart", fmt.Errorf("xray exited after applying the overlay (state %s)", state))
		}
	}
	rep.ServiceRestart = restartNeeded
	realityMode := base.Mode == xraycfg.ModeReality || base.Mode == xraycfg.ModeRealityNginx || base.Mode == xraycfg.ModeRealityBalance
	switch {
	case spec.NoProbe:
		rep.Probe = "skipped: --no-probe"
	case spec.NoRestart:
		rep.Probe = "skipped: --no-restart"
	case !realityMode:
		rep.Probe = "skipped: not reality mode"
	case shareURI == "":
		rep.Probe = "skipped: no reality link"
	default:
		addr := overlayProbeAddress(base, compiled)
		if err := verifyRealityHandshake(ctx, spec.Root, shareURI, addr); err != nil {
			rep.Probe = "failed: " + err.Error()
			return rollback("reality-handshake", err)
		}
		rep.Probe = "ok: vless+reality handshake+request through " + addr
	}
	if err := updateOverlayMetadata(paths, compiled, candidate.SHA256); err != nil {
		return rollback("update-metadata", err)
	}
	pruneEditBackups(paths)
	rep.Applied = true
	return rep, nil
}

func updateOverlayMetadata(paths host.Paths, compiled []byte, overlaySHA string) error {
	meta, _, err := store.LoadMetadata(paths)
	if err != nil {
		return nil
	}
	meta.RuntimeSHA256 = store.HashBytes(compiled)
	meta.OverlaySHA256 = overlaySHA
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	body, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	p, err := paths.Join(paths.ManagerMetadata(), true)
	if err != nil {
		return err
	}
	return writeFileAtomic(p, body, store.MetadataFileMode)
}

func pendingJournal(paths host.Paths) (bool, error) {
	journalPath := paths.JournalFile()
	raw, readErr := os.ReadFile(journalPath)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			return false, nil
		}
		return false, readErr
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return false, nil
	}
	entries, err := change.Journal{Path: journalPath}.Read()
	if err != nil {
		return false, err
	}
	if len(entries) == 0 {
		// The file is non-empty but neither a JSON array nor line-delimited
		// entries: Apply must refuse to stack a transaction on top of a journal
		// it cannot reason about.
		return false, fmt.Errorf("transaction journal is corrupt or unreadable")
	}
	return entries[len(entries)-1].State == change.StatePrepared, nil
}

// Rebaseline accepts the current config.json fingerprint as the new baseline
// without rewriting config bytes. It refuses when a transaction is pending.
func Rebaseline(ctx context.Context, spec RebaselineSpec) (RebaselineReport, error) {
	rep := RebaselineReport{SchemaVersion: 1, ManagedDiff: []string{}, Warnings: []string{}}
	if !spec.Accept {
		return rep, &change.UsageError{Msg: "--accept is required to rebaseline: it explicitly accepts the current config.json fingerprint"}
	}
	paths, err := host.NewPaths(spec.Root)
	if err != nil {
		return rep, err
	}
	if modeErr := overlayModeError(paths, nil); modeErr != nil {
		return rep, modeErr
	}
	configPath, err := store.ResolveRuntimePath(paths, spec.ConfigPath)
	if err != nil {
		return rep, err
	}
	if err := requireNativeInstall(paths); err != nil {
		return rep, err
	}
	preRaw, _, err := store.ReadRegular(configPath, "runtime config")
	if err != nil {
		return rep, err
	}
	if modeErr := overlayModeError(paths, preRaw); modeErr != nil {
		return rep, modeErr
	}
	if err := requireWriteAccess(paths, spec.AllowContainerWrites); err != nil {
		return rep, err
	}
	lock, err := host.AcquireUpdate(paths.LockFile())
	if err != nil {
		return rep, err
	}
	defer lock.Release()
	if pending, err := pendingJournal(paths); err != nil {
		return rep, &change.IOError{Msg: "journal: " + err.Error()}
	} else if pending {
		return rep, &change.ConflictError{Msg: "a pending transaction journal must be recovered before rebaselining"}
	}
	raw, _, err := store.ReadRegular(configPath, "runtime config")
	if err != nil {
		return rep, err
	}
	meta, _, err := store.LoadMetadata(paths)
	if err != nil {
		return rep, err
	}
	if !spec.NoCheck {
		bin, err := paths.Join(binaryRel, false)
		if err != nil {
			return rep, err
		}
		if err := runXrayTest(ctx, bin, configPath, geodataEnv(paths.Root)); err != nil {
			return rep, &OverlayCheckError{Code: 8, Kind: "validation", Msg: err.Error()}
		}
		if state := waitActive(ctx); state != "active" {
			return rep, &runtime.ServiceError{ExitCode: 1, Output: "xray service is not active (state " + state + ")"}
		}
	}
	base, _, _, _, err := overlayContext(ctx, paths, raw)
	if err != nil {
		return rep, err
	}
	currentOverlay, _, err := readExistingOverlay(paths)
	if err != nil {
		return rep, err
	}
	compiled, _, merge, err := compileForOverlay(raw, base, currentOverlay, true)
	if err != nil {
		if ce, ok := overlayCheckExit(err); ok {
			return rep, ce
		}
		return rep, err
	}
	entries, _, err := xraycfg.DiffConfigs(compiled, raw)
	if err != nil {
		return rep, err
	}
	for _, e := range entries {
		rep.ManagedDiff = append(rep.ManagedDiff, e.Path)
	}
	sort.Strings(rep.ManagedDiff)
	liveSHA := store.HashBytes(raw)
	rep.OldSHA256 = meta.RuntimeSHA256
	rep.NewSHA256 = liveSHA
	meta.RuntimeSHA256 = liveSHA
	meta.ConfigOwnership = "managed"
	meta.LastRebaseline = &store.RebaselineRecord{
		At: time.Now().UTC().Format(time.RFC3339), OldSHA256: rep.OldSHA256, NewSHA256: liveSHA,
		Reason: strings.TrimSpace(spec.Reason), ManagedDiff: append([]string{}, rep.ManagedDiff...),
	}
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if len(rep.ManagedDiff) > 0 {
		rep.Warnings = append(rep.Warnings, "managed core diverged; managed edits may refuse until reconciled via overlay or manual ownership")
	}
	rep.Warnings = append(rep.Warnings, merge.Warnings...)
	body, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return rep, err
	}
	body = append(body, '\n')
	metaPath, err := paths.Join(paths.ManagerMetadata(), true)
	if err != nil {
		return rep, err
	}
	if err := writeFileAtomic(metaPath, body, store.MetadataFileMode); err != nil {
		return rep, err
	}
	rep.Rebaselined = true
	return rep, nil
}

// OverlayShow returns the raw current overlay and manifest, read-only.
func OverlayShow(root, configOverride string) (OverlayShowReport, error) {
	rep := OverlayShowReport{SchemaVersion: 1, Warnings: []string{}}
	paths, err := host.NewPaths(root)
	if err != nil {
		return rep, err
	}
	rep.Path = paths.RuntimeOverlay()
	overlayPath, err := paths.Join(paths.RuntimeOverlay(), false)
	if err != nil {
		return rep, err
	}
	rep.Path = overlayPath
	raw, err := os.ReadFile(overlayPath)
	if err == nil {
		rep.Present = true
		ov, parseErr := xraycfg.ParseOverlay(raw)
		if parseErr != nil {
			// Never embed unparsable bytes: the report itself must stay valid
			// JSON for every caller. Pending=true means "present but not safely
			// compiled"; fix or replace the file, then apply it.
			rep.Pending = true
			rep.Warnings = append(rep.Warnings, "overlay-invalid: "+parseErr.Error())
		} else {
			rep.SHA256 = ov.SHA256
			rep.Overlay = json.RawMessage(raw)
		}
	} else if !os.IsNotExist(err) {
		return rep, store.ClassifyOS("overlay read", err)
	}
	meta, _, metaErr := store.LoadMetadata(paths)
	if metaErr == nil && rep.SHA256 != "" {
		rep.Pending = meta.OverlaySHA256 == "" || meta.OverlaySHA256 != rep.SHA256
	}
	if manifestPath, joinErr := paths.Join(paths.RuntimeManifest(), false); joinErr == nil {
		if b, readErr := os.ReadFile(manifestPath); readErr == nil {
			var m xraycfg.OverlayManifest
			if json.Unmarshal(b, &m) == nil {
				rep.Manifest = &m
			} else {
				rep.Warnings = append(rep.Warnings, "manifest-invalid")
			}
		}
	}
	return rep, nil
}

// captureBlockMetadata snapshots metadata.json before block apply/off rewrites
// config.json, so a later failure can restore the previous fingerprint.
func captureBlockMetadata(paths host.Paths) (fileState, error) {
	p, err := paths.Join(paths.ManagerMetadata(), true)
	if err != nil {
		return fileState{}, err
	}
	return captureFile(p)
}

// refreshBlockMetadata records the new runtime fingerprint after block
// apply/off committed config.json; without it the next status would report
// self-inflicted drift and later commands would exit 7.
func refreshBlockMetadata(paths host.Paths, config []byte) error {
	meta, _, err := store.LoadMetadata(paths)
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) && se.Kind == store.KindNotFound {
			return nil
		}
		return err
	}
	meta.RuntimeSHA256 = store.HashBytes(config)
	if p, joinErr := paths.Join(paths.RuntimeOverlay(), false); joinErr == nil {
		if raw, readErr := os.ReadFile(p); readErr == nil {
			if ov, parseErr := xraycfg.ParseOverlay(raw); parseErr == nil {
				meta.OverlaySHA256 = ov.SHA256
			}
		}
	}
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	body, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	p, err := paths.Join(paths.ManagerMetadata(), true)
	if err != nil {
		return err
	}
	return writeFileAtomic(p, body, store.MetadataFileMode)
}

// requireManagedOwnership blocks commands that rewrite config.json when the
// operator owns the file directly (ownership=manual). Switching back is the
// explicit `xray config rebaseline --accept`.
func requireManagedOwnership(paths host.Paths) error {
	meta, _, err := store.LoadMetadata(paths)
	if err != nil {
		return nil
	}
	if meta.ConfigOwnership == "manual" {
		return &change.UsageError{Msg: "config ownership is manual: managed commands that rewrite config.json are disabled; edit config.json directly, or run xray config rebaseline --accept --yes to return to managed ownership"}
	}
	return nil
}
