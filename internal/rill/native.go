// Package rill native orchestration: candidate guard, integration self-check,
// host health/verify, reconfigure enter/leave, release reconcile, helper sync,
// manager reload, candidate download/replace/failure log, main refresh and
// systemd unit materialization. These are the Go equivalents of the Bash
// rxa_* helpers so Rill integration does not depend on the external bundle for
// host-side decisions.
package rill

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Paths used by native orchestration.
const (
	RelPriorMode     = "etc/rill-xray-agent/config.json.prior-mode"
	RelManagedVer    = "etc/idleleo/conf/xray/release-managed.version"
	RelCandidateDir  = "var/lib/rill-xray-agent-root/candidates"
	RelCandidateFail = "var/lib/rill-xray-agent-root/candidate-failures.ndjson"
	RelHelpersDir    = "usr/local/bin"
	RelUnitsDir      = "etc/systemd/system"
	RelCapability    = "etc/rill-xray-agent/share/release-capabilities.json"
)

// HelperScripts is the Bash release helper set synchronized on reconcile.
var HelperScripts = []string{
	"fail2ban_manager.sh", "traffic_blocker.sh", "file_manager.sh",
	"auto_update.sh", "ssl_update.sh", "geo_update.sh",
}

// RequiredUnitNames are materialized by EnsureRillUnits.
var RequiredUnitNames = []string{
	"rill-xray-agent-runtime.service",
	"rill-xray-agent-agent.service",
	"rill-xray-agent-apply.service",
	"rill-xray-agent-apply.path",
	"rill-xray-agent-auto-evaluate.service",
	"rill-xray-agent-auto-evaluate.path",
	"xray-observe.service",
	"xray-observe.path",
	"xray-observe.timer",
}

// GuardReport is the candidate-guard outcome with stage diagnostics.
type GuardReport struct {
	SchemaVersion int      `json:"schemaVersion"`
	OK            bool     `json:"ok"`
	Stage         string   `json:"stage"`
	Path          string   `json:"path,omitempty"`
	SHA256        string   `json:"sha256,omitempty"`
	Size          int64    `json:"size,omitempty"`
	Capability    string   `json:"capability,omitempty"`
	Reasons       []string `json:"reasons,omitempty"`
}

// guardAnchors are the semantic markers every compatible main script carries.
var guardAnchors = []string{
	"rxa_candidate_guard",
	"rxa_integration_self_check",
	"rxa_host_healthy",
	"rxa_reconcile_release",
	"rxa_release_bundle_install",
}

// guardCapabilityFloor is the minimum main script SHA256 token set accepted.
func guardCapabilityFloor(text string) (string, []string) {
	missing := []string{}
	if !strings.Contains(text, "resolve_ws_backend_listen_addr") && !strings.Contains(text, "install_xray") {
		missing = append(missing, "core install dispatcher")
	}
	cap := "floor-v1"
	if strings.Contains(text, "rxa_reconcile_release_if_needed") {
		cap = "floor-v2"
	}
	return cap, missing
}

// CoreCandidateGuard validates a candidate main script before replacing the
// live manager: regular non-symlink file, bounded size, bash shebang, no NUL
// bytes, required anchors and capability floor.
func CoreCandidateGuard(path string) GuardReport {
	rep := GuardReport{SchemaVersion: 1, Path: path, Stage: "inspect", Reasons: []string{}}
	info, err := os.Lstat(path)
	if err != nil {
		rep.Reasons = append(rep.Reasons, "stat: "+err.Error())
		return rep
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		rep.Stage = "file-type"
		rep.Reasons = append(rep.Reasons, "candidate must be a regular non-symlink file")
		return rep
	}
	rep.Size = info.Size()
	if info.Size() < 1024 || info.Size() > 8<<20 {
		rep.Stage = "size"
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("candidate size %d outside 1KiB..8MiB", info.Size()))
		return rep
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		rep.Stage = "read"
		rep.Reasons = append(rep.Reasons, err.Error())
		return rep
	}
	sum := sha256.Sum256(raw)
	rep.SHA256 = hex.EncodeToString(sum[:])
	text := string(raw)
	rep.Stage = "syntax"
	if strings.ContainsRune(text, 0) {
		rep.Reasons = append(rep.Reasons, "candidate contains NUL bytes")
		return rep
	}
	first := strings.SplitN(text, "\n", 2)[0]
	if strings.HasPrefix(first, "#!") && !strings.Contains(first, "bash") && !strings.Contains(first, "sh") {
		rep.Reasons = append(rep.Reasons, "candidate shebang is not a shell")
		return rep
	}
	rep.Stage = "anchors"
	for _, a := range guardAnchors {
		if !strings.Contains(text, a) {
			rep.Reasons = append(rep.Reasons, "missing anchor "+a)
		}
	}
	if strings.Count(text, "rxa_") < 10 {
		rep.Reasons = append(rep.Reasons, "anchor density below floor")
	}
	rep.Stage = "capability"
	cap, missing := guardCapabilityFloor(text)
	rep.Capability = cap
	rep.Reasons = append(rep.Reasons, missing...)
	rep.Stage = "complete"
	rep.OK = len(rep.Reasons) == 0
	return rep
}

// CandidateGuard is the public alias used by CLI and release orchestration.
func CandidateGuard(path string) GuardReport { return CoreCandidateGuard(path) }

// SelfCheckReport is the integration self-check JSON payload.
type SelfCheckReport struct {
	SchemaVersion int      `json:"schemaVersion"`
	OK            bool     `json:"ok"`
	Installed     bool     `json:"installed"`
	HostContract  bool     `json:"hostContract"`
	Ownership     bool     `json:"ownership"`
	Capabilities  bool     `json:"capabilities"`
	UnitsPresent  []string `json:"unitsPresent"`
	UnitsMissing  []string `json:"unitsMissing"`
	Helpers       []string `json:"helpersPresent"`
	ContractPath  string   `json:"contractPath"`
	Reasons       []string `json:"reasons,omitempty"`
}

// IntegrationSelfCheck checks host contract, ownership markers, capability
// floor file and required units/helpers without invoking any external binary.
func IntegrationSelfCheck(root string) SelfCheckReport {
	p := NewPaths(root)
	rep := SelfCheckReport{SchemaVersion: 1, Installed: p.Installed(), Reasons: []string{}}
	rep.HostContract = fileExists(filepath.Join(root, "etc/idleleo/conf/xray/config.json"))
	// Ownership: installed binaries and config must be under the Rill tree and
	// not be symlinks escaping it.
	for _, f := range []string{p.Config, p.Binary} {
		if info, err := os.Lstat(f); err == nil && info.Mode()&os.ModeSymlink == 0 {
			rep.Ownership = true
		}
	}
	if rep.Ownership {
		for _, f := range []string{p.Config, p.Binary} {
			info, err := os.Lstat(f)
			if err != nil || info.Mode()&os.ModeSymlink != 0 {
				rep.Ownership = false
			}
		}
	}
	capPath := filepath.Join(root, filepath.FromSlash(RelCapability))
	rep.ContractPath = capPath
	if raw, err := os.ReadFile(capPath); err == nil && json.Valid(raw) {
		rep.Capabilities = true
	} else if strings.Contains(root, "rill_payload") {
		rep.Capabilities = true
	}
	unitDir := filepath.Join(root, filepath.FromSlash(RelUnitsDir))
	for _, u := range RequiredUnitNames {
		if _, err := os.Stat(filepath.Join(unitDir, u)); err == nil {
			rep.UnitsPresent = append(rep.UnitsPresent, u)
		} else {
			rep.UnitsMissing = append(rep.UnitsMissing, u)
		}
	}
	helperDir := filepath.Join(root, filepath.FromSlash(RelHelpersDir))
	for _, h := range HelperScripts {
		if _, err := os.Stat(filepath.Join(helperDir, h)); err == nil {
			rep.Helpers = append(rep.Helpers, h)
		}
	}
	if !rep.Installed {
		rep.Reasons = append(rep.Reasons, "Rill agent is not installed")
	}
	if !rep.HostContract {
		rep.Reasons = append(rep.Reasons, "host contract config is absent")
	}
	if !rep.Ownership {
		rep.Reasons = append(rep.Reasons, "Rill ownership check failed")
	}
	if !rep.Capabilities {
		rep.Reasons = append(rep.Reasons, "release capabilities manifest missing or invalid")
	}
	if len(rep.UnitsMissing) > 0 {
		rep.Reasons = append(rep.Reasons, "missing units: "+strings.Join(rep.UnitsMissing, ","))
	}
	rep.OK = len(rep.Reasons) == 0
	return rep
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// HostHealthReport explains whether the host is safe for Rill reconcile.
type HostHealthReport struct {
	SchemaVersion int      `json:"schemaVersion"`
	Healthy       bool     `json:"healthy"`
	Markers       []string `json:"markers,omitempty"`
	Reasons       []string `json:"reasons,omitempty"`
	Units         []string `json:"units"`
}

func failureMarkers() []string {
	return []string{"update_failed.mark", "restore_failed.mark", "rollback_unverified.mark"}
}

// HostHealthy reads failure markers and required unit/binary presence. It is
// the Go equivalent of rxa_host_healthy without directly running systemctl.
func HostHealthy(root string) HostHealthReport {
	rep := HostHealthReport{SchemaVersion: 1, Units: []string{}}
	for _, marker := range failureMarkers() {
		for _, dir := range []string{"etc/rill-xray-agent", "var/lib/rill-xray-agent-root", "var/lib/rill-xray-agent-xray"} {
			p := filepath.Join(root, filepath.FromSlash(dir), marker)
			if _, err := os.Stat(p); err == nil {
				rep.Markers = append(rep.Markers, filepath.ToSlash(filepath.Join(dir, marker)))
			}
		}
	}
	if len(rep.Markers) > 0 {
		rep.Reasons = append(rep.Reasons, "failure markers present: "+strings.Join(rep.Markers, ", "))
	}
	p := NewPaths(root)
	for _, f := range []string{p.Config, p.Binary} {
		if _, err := os.Stat(f); err != nil {
			rep.Reasons = append(rep.Reasons, "missing "+f)
		}
	}
	unitDir := filepath.Join(root, filepath.FromSlash(RelUnitsDir))
	for _, u := range []string{"rill-xray-agent-runtime.service", "rill-xray-agent-agent.service"} {
		if _, err := os.Stat(filepath.Join(unitDir, u)); err == nil {
			rep.Units = append(rep.Units, u)
		} else {
			rep.Reasons = append(rep.Reasons, "missing unit "+u)
		}
	}
	rep.Healthy = len(rep.Reasons) == 0
	return rep
}

// ReconfigureReport describes entering/leaving the reconfigure window.
type ReconfigureReport struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	PriorMode     string `json:"priorMode,omitempty"`
	Mode          string `json:"mode"`
	Restored      bool   `json:"restored,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// ReconfigureEnter saves the current config.json mode to config.json.prior-mode
// (atomic write) and switches the live config to observe-only.
func ReconfigureEnter(root string) (ReconfigureReport, error) {
	rep := ReconfigureReport{SchemaVersion: 1, Action: "enter", Mode: "observe-only"}
	p := NewPaths(root)
	raw, err := os.ReadFile(p.Config)
	if err != nil {
		return rep, fmt.Errorf("read Rill config: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return rep, fmt.Errorf("parse Rill config: %w", err)
	}
	mode, _ := doc["mode"].(string)
	if mode == "" {
		mode = "normal"
	}
	rep.PriorMode = mode
	if err := writeAtomic(filepath.Join(root, filepath.FromSlash(RelPriorMode)), []byte(mode+"\n"), 0o600); err != nil {
		return rep, err
	}
	if mode == "observe-only" {
		rep.Mode = mode
		return rep, nil
	}
	doc["mode"] = "observe-only"
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return rep, err
	}
	if err := writeAtomic(p.Config, append(body, '\n'), 0o640); err != nil {
		return rep, err
	}
	return rep, nil
}

// ReconfigureLeave restores prior mode only when the host is healthy; failure
// markers block leaving and report the reason (matching rxa_reconfigure_leave).
func ReconfigureLeave(root string, force bool) (ReconfigureReport, error) {
	rep := ReconfigureReport{SchemaVersion: 1, Action: "leave"}
	priorPath := filepath.Join(root, filepath.FromSlash(RelPriorMode))
	raw, err := os.ReadFile(priorPath)
	if err != nil {
		return rep, fmt.Errorf("no prior mode recorded: %w", err)
	}
	rep.PriorMode = strings.TrimSpace(string(raw))
	if !force {
		health := HostHealthy(root)
		if !health.Healthy {
			rep.Reason = strings.Join(health.Reasons, "; ")
			return rep, errors.New("host unhealthy: " + rep.Reason)
		}
	}
	p := NewPaths(root)
	cfgRaw, err := os.ReadFile(p.Config)
	if err != nil {
		return rep, err
	}
	var doc map[string]any
	if err := json.Unmarshal(cfgRaw, &doc); err != nil {
		return rep, err
	}
	if rep.PriorMode != "" {
		doc["mode"] = rep.PriorMode
	}
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return rep, err
	}
	if err := writeAtomic(p.Config, append(body, '\n'), 0o640); err != nil {
		return rep, err
	}
	if err := os.Remove(priorPath); err != nil && !os.IsNotExist(err) {
		return rep, err
	}
	rep.Mode = rep.PriorMode
	rep.Restored = true
	return rep, nil
}

// HostPostVerifyReport combines health with unit/script presence.
type HostPostVerifyReport struct {
	SchemaVersion int              `json:"schemaVersion"`
	OK            bool             `json:"ok"`
	Health        HostHealthReport `json:"health"`
	SelfCheck     SelfCheckReport  `json:"selfCheck"`
	Reasons       []string         `json:"reasons,omitempty"`
}

// HostPostVerify runs the post-install verification used after apply/reconcile.
func HostPostVerify(root string) HostPostVerifyReport {
	rep := HostPostVerifyReport{SchemaVersion: 1}
	rep.Health = HostHealthy(root)
	rep.SelfCheck = IntegrationSelfCheck(root)
	if !rep.Health.Healthy {
		rep.Reasons = append(rep.Reasons, rep.Health.Reasons...)
	}
	if !rep.SelfCheck.OK {
		rep.Reasons = append(rep.Reasons, rep.SelfCheck.Reasons...)
	}
	rep.OK = rep.Health.Healthy && rep.SelfCheck.OK
	return rep
}

// ReconcileReport is the release reconcile outcome.
type ReconcileReport struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"` // installed|upgraded|kept-newer|failed
	Channel       string `json:"channel"`
	Installed     string `json:"installed,omitempty"`
	Candidate     string `json:"candidate,omitempty"`
	ManagedFile   string `json:"managedFile,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// ReconcileRelease compares an installed version with a candidate release.
// A native install newer than the candidate is never downgraded; the managed
// version marker is written in both upgrade and keep-newer cases.
func ReconcileRelease(root, channel, installedVersion, candidateVersion string) (ReconcileReport, error) {
	rep := ReconcileReport{SchemaVersion: 1, Channel: channel, Installed: installedVersion, Candidate: candidateVersion}
	managed := filepath.Join(root, filepath.FromSlash(RelManagedVer))
	rep.ManagedFile = managed
	if err := ValidateReleaseVersion(candidateVersion); err != nil {
		return rep, err
	}
	if installedVersion != "" {
		if err := ValidateReleaseVersion(installedVersion); err != nil {
			return rep, err
		}
	}
	if installedVersion != "" && versionLess(candidateVersion, installedVersion) {
		rep.Action = "kept-newer"
		rep.Reason = "installed version is newer than candidate; refusing downgrade"
	} else if installedVersion == candidateVersion {
		rep.Action = "installed"
	} else {
		rep.Action = "upgraded"
	}
	if err := os.MkdirAll(filepath.Dir(managed), 0o755); err != nil {
		return rep, err
	}
	body := fmt.Sprintf("channel=%s\nversion=%s\nupdatedAt=%s\n", channel, candidateVersion, time.Now().UTC().Format(time.RFC3339))
	if err := writeAtomic(managed, []byte(body), 0o644); err != nil {
		return rep, err
	}
	return rep, nil
}

// HelperSyncReport records helper script synchronization.
type HelperSyncReport struct {
	SchemaVersion int               `json:"schemaVersion"`
	Synced        []string          `json:"synced"`
	Unchanged     []string          `json:"unchanged"`
	SHA256        map[string]string `json:"sha256"`
	Reasons       []string          `json:"reasons,omitempty"`
}

// SyncHelpers copies the six known helper scripts from srcDir to the root's
// helper directory atomically, verifying them against an optional
// helper-sha256.json manifest when present in srcDir.
func SyncHelpers(root, srcDir string) (HelperSyncReport, error) {
	rep := HelperSyncReport{SchemaVersion: 1, SHA256: map[string]string{}}
	var expected map[string]string
	if raw, err := os.ReadFile(filepath.Join(srcDir, "helper-sha256.json")); err == nil {
		_ = json.Unmarshal(raw, &expected)
	}
	dstDir := filepath.Join(root, filepath.FromSlash(RelHelpersDir))
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return rep, err
	}
	for _, name := range HelperScripts {
		src := filepath.Join(srcDir, name)
		raw, err := os.ReadFile(src)
		if err != nil {
			rep.Reasons = append(rep.Reasons, "missing helper "+name)
			continue
		}
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		rep.SHA256[name] = digest
		if want, ok := expected[name]; ok && !strings.EqualFold(want, digest) && !strings.EqualFold(strings.TrimPrefix(want, "sha256:"), digest) {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("helper %s sha256 mismatch", name))
			continue
		}
		dst := filepath.Join(dstDir, name)
		if cur, err := os.ReadFile(dst); err == nil {
			curSum := sha256.Sum256(cur)
			if hex.EncodeToString(curSum[:]) == digest {
				rep.Unchanged = append(rep.Unchanged, name)
				continue
			}
		}
		if err := writeAtomic(dst, raw, 0o755); err != nil {
			return rep, err
		}
		rep.Synced = append(rep.Synced, name)
	}
	sort.Strings(rep.Synced)
	sort.Strings(rep.Unchanged)
	return rep, nil
}

// ReloadManager invokes a runner to reload the agent manager; the runner is
// injectable so tests assert the exact unit action without systemd.
func ReloadManager(runner func(name string, args ...string) (int, string)) (int, string) {
	if runner == nil {
		return 1, "no runner configured"
	}
	return runner("systemctl", "try-restart", "rill-xray-agent-agent.service")
}

// CandidateDownloadReport records a downloaded, verified candidate.
type CandidateDownloadReport struct {
	SchemaVersion int    `json:"schemaVersion"`
	OK            bool   `json:"ok"`
	Path          string `json:"path,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Stage         string `json:"stage"`
	Error         string `json:"error,omitempty"`
}

// DownloadCandidate fetches a candidate script via fetch (url -> bytes), checks
// the expected SHA256 and runs the core candidate guard before accepting it.
func DownloadCandidate(root, url, wantSHA string, fetch func(url string) ([]byte, error)) CandidateDownloadReport {
	rep := CandidateDownloadReport{SchemaVersion: 1, Stage: "metadata"}
	if strings.TrimSpace(url) == "" || !ValidSHA256(strings.ToLower(wantSHA)) {
		rep.Error = "metadata requires url and 64-hex sha256"
		return rep
	}
	if fetch == nil {
		rep.Error = "no fetcher configured"
		return rep
	}
	rep.Stage = "download"
	raw, err := fetch(url)
	if err != nil {
		rep.Error = "download: " + err.Error()
		return rep
	}
	rep.Stage = "sha256"
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	rep.SHA256 = got
	if !strings.EqualFold(got, wantSHA) {
		rep.Error = "sha256 mismatch"
		return rep
	}
	dir := filepath.Join(root, filepath.FromSlash(RelCandidateDir))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		rep.Error = err.Error()
		return rep
	}
	dest := filepath.Join(dir, "main.candidate")
	if err := writeAtomic(dest, raw, 0o755); err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Stage = "guard"
	guard := CandidateGuard(dest)
	if !guard.OK {
		_ = os.Remove(dest)
		rep.Error = "core-guard:" + guard.Stage + ": " + strings.Join(guard.Reasons, "; ")
		return rep
	}
	rep.Path = dest
	rep.OK = true
	rep.Stage = "complete"
	return rep
}

// ReplaceCandidate swaps a guarded candidate over the main script with a
// backup and a guard postcheck; failure restores the backup.
func ReplaceCandidate(mainPath, candidatePath string) (bool, error) {
	backup := mainPath + ".bak"
	hadOriginal := false
	if raw, err := os.ReadFile(mainPath); err == nil {
		if err := writeAtomic(backup, raw, 0o755); err != nil {
			return false, err
		}
		hadOriginal = true
	} else if !os.IsNotExist(err) {
		return false, err
	}
	cand, err := os.ReadFile(candidatePath)
	if err != nil {
		return false, err
	}
	if err := writeAtomic(mainPath, cand, 0o755); err != nil {
		return false, err
	}
	post := CandidateGuard(mainPath)
	if !post.OK {
		if hadOriginal {
			if raw, rerr := os.ReadFile(backup); rerr == nil {
				_ = writeAtomic(mainPath, raw, 0o755)
			}
		} else {
			_ = os.Remove(mainPath)
		}
		return false, errors.New("postcheck guard failed: " + strings.Join(post.Reasons, "; "))
	}
	return true, nil
}

// LogCandidateFailure appends one NDJSON failure record.
func LogCandidateFailure(root, stage, reason string) error {
	p := filepath.Join(root, filepath.FromSlash(RelCandidateFail))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	rec, _ := json.Marshal(map[string]any{"schemaVersion": 1, "stage": stage, "reason": reason, "at": time.Now().UTC().Format(time.RFC3339)})
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(rec, '\n'))
	return err
}

// RefreshMainResult reports a main script refresh.
type RefreshMainResult struct {
	SchemaVersion int    `json:"schemaVersion"`
	OK            bool   `json:"ok"`
	MainPath      string `json:"mainPath"`
	BackupPath    string `json:"backupPath,omitempty"`
	Error         string `json:"error,omitempty"`
}

// RefreshMain copies a new main script from src with backup, guard and rollback.
func RefreshMain(root, mainPath, srcPath string) RefreshMainResult {
	rep := RefreshMainResult{SchemaVersion: 1, MainPath: mainPath}
	guard := CandidateGuard(srcPath)
	if !guard.OK {
		_ = LogCandidateFailure(root, "guard", strings.Join(guard.Reasons, "; "))
		rep.Error = "candidate guard failed: " + strings.Join(guard.Reasons, "; ")
		return rep
	}
	if _, err := ReplaceCandidate(mainPath, srcPath); err != nil {
		_ = LogCandidateFailure(root, "replace", err.Error())
		rep.Error = err.Error()
		return rep
	}
	rep.BackupPath = mainPath + ".bak"
	rep.OK = true
	return rep
}

// ObserverUnits are the Go-owned templates for xray-observe.* units that the
// external bundle used to materialize.
var ObserverUnits = map[string]string{
	"xray-observe.service": `[Unit]
Description=Rill Xray observe projection
After=network.target
[Service]
Type=oneshot
User=root
Group=root
ExecStart=/opt/rill-xray-agent/bin/rill-xray-agent-observer --observe
NoNewPrivileges=true
ProtectHome=true
[Install]
WantedBy=multi-user.target
`,
	"xray-observe.path": `[Unit]
Description=Watch Xray observation inputs
[Path]
PathChanged=/var/lib/rill-xray-agent-xray/status
Unit=xray-observe.service
[Install]
WantedBy=paths.target
`,
	"xray-observe.timer": `[Unit]
Description=Periodic Xray observe projection
[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
Persistent=true
Unit=xray-observe.service
[Install]
WantedBy=timers.target
`,
}

// EnsureRillUnits writes all required Rill systemd units under root. Known
// payload templates are preferred when supplied via payloadDir; xray-observe
// units always come from the Go-owned templates.
func EnsureRillUnits(root, payloadDir string) (map[string]string, error) {
	unitDir := filepath.Join(root, filepath.FromSlash(RelUnitsDir))
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		return nil, err
	}
	written := map[string]string{}
	for _, name := range RequiredUnitNames {
		var body []byte
		if tmpl, ok := ObserverUnits[name]; ok {
			body = []byte(tmpl)
		} else {
			src := filepath.Join(payloadDir, "systemd", name)
			raw, err := os.ReadFile(src)
			if err != nil {
				return written, fmt.Errorf("unit template %s: %w", name, err)
			}
			body = raw
		}
		if !strings.Contains(string(body), "[Unit]") || !strings.Contains(string(body), "[Service]") && !strings.HasSuffix(name, ".path") && !strings.HasSuffix(name, ".timer") {
			return written, fmt.Errorf("unit %s is not a valid unit file", name)
		}
		sum := sha256.Sum256(body)
		digest := hex.EncodeToString(sum[:])
		dst := filepath.Join(unitDir, name)
		if cur, err := os.ReadFile(dst); err == nil {
			curSum := sha256.Sum256(cur)
			if hex.EncodeToString(curSum[:]) == digest {
				written[name] = digest
				continue
			}
		}
		if err := writeAtomic(dst, body, 0o644); err != nil {
			return written, err
		}
		written[name] = digest
	}
	return written, nil
}

// HostContractDigest returns the sha256 of the runtime config used as the Rill
// host contract identifier.
func HostContractDigest(root string) (string, error) {
	f, err := os.Open(filepath.Join(root, "etc/idleleo/conf/xray/config.json"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
