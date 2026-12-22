package componentupdate

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
)

// Spec is one component upgrade request.
type Spec struct {
	Root                 string
	Component            string
	ManifestSource       string
	AllowContainerWrites bool
	NoRestart            bool
	// TestedVersion is the known-good Nginx build (API nginx_build_tested_version)
	// used for layer-2 rollback when local backup (layer 1) cannot be restored
	// or fails its health check. Empty disables layer 2.
	TestedVersion string
	// TestedManifestSource optionally overrides the signed external Nginx
	// release-manifest.json URL for TestedVersion. Empty derives the standard
	// release URL under nginx.ReleaseBaseURL.
	TestedManifestSource string
}

// Report is the JSON contract for `update xray|nginx`.
type Report struct {
	SchemaVersion   int      `json:"schemaVersion"`
	Component       string   `json:"component"`
	PreviousVersion string   `json:"previousVersion"`
	NewVersion      string   `json:"newVersion"`
	Action          string   `json:"action"`
	SHA256          string   `json:"sha256"`
	SizeBytes       int64    `json:"sizeBytes"`
	BackupPath      string   `json:"backupPath,omitempty"`
	Verified        bool     `json:"verified"`
	Health          bool     `json:"health"`
	Restarted       bool     `json:"restarted"`
	RolledBack      bool     `json:"rolledBack"`
	RollbackLayer   int      `json:"rollbackLayer,omitempty"`
	RestoredVersion string   `json:"restoredVersion,omitempty"`
	Diagnostics     []string `json:"diagnostics,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

var versionToken = regexp.MustCompile(`[vV]?[0-9]+(?:\.[0-9]+)+`)
var nginxVersion = regexp.MustCompile(`nginx version:\s*nginx/([0-9]+(?:\.[0-9]+)*)`)

// Service seams keep production root/systemd behavior unchanged while allowing
// rollback tests to drive restart and fail-closed stop decisions.
var (
	serviceRestartEnabled = func(root string) bool { return root == "/" && systemdAvailable() }
	restartService        = restart
	stopService           = restartStop
)

// Apply runs manifest validation, download, backup, activation, health and
// rollback as one transaction. A downgrade or digest failure touches nothing.
func Apply(ctx context.Context, spec Spec) (Report, error) {
	return apply(ctx, spec, nil, false)
}

// ApplyWithLock runs the same transaction while reusing a scheduler or
// transaction lock already held by the caller. The lock must belong to this
// install root and remains owned by the caller after this function returns.
// The caller must keep it live until this method returns; concurrent Release
// while an update is in progress is unsupported.
// It intentionally is not exposed as a CLI flag: ordinary callers use Apply,
// which acquires and releases its own lock.
func ApplyWithLock(ctx context.Context, spec Spec, held *host.UpdateLock) (Report, error) {
	return apply(ctx, spec, held, true)
}

func apply(ctx context.Context, spec Spec, held *host.UpdateLock, requireHeld bool) (Report, error) {
	paths, err := host.NewPaths(spec.Root)
	if err != nil {
		return Report{}, &change.UsageError{Msg: err.Error()}
	}
	if err := host.RequireSystemWrite(paths.Root, spec.AllowContainerWrites); err != nil {
		return Report{}, &change.UsageError{Msg: err.Error()}
	}
	if spec.Component != KindXray && spec.Component != KindNginx {
		return Report{}, &change.UsageError{Msg: "component must be xray or nginx"}
	}
	if requireHeld && !held.Holds(paths.LockFile()) {
		return Report{}, errors.New("component update requires the live update lock for this install root")
	}
	m, err := LoadManifest(ctx, spec.ManifestSource)
	if err != nil {
		return Report{}, err
	}
	if m.Component != spec.Component {
		return Report{}, fmt.Errorf("%w: manifest is for %s, command is %s",
			ErrComponentMismatch, m.Component, spec.Component)
	}
	report := Report{
		SchemaVersion: 1,
		Component:     spec.Component,
		NewVersion:    m.Version,
		SHA256:        m.SHA256,
		SizeBytes:     m.SizeBytes,
	}
	// Preflight enough state to reject a downgrade before creating the lock
	// file. The version is read again under the lock below so a concurrent
	// component writer cannot make this decision stale.
	previous, err := installedVersion(ctx, paths.Root, spec.Component)
	if err != nil {
		return report, err
	}
	report.PreviousVersion = previous
	report.Action, err = componentAction(m.Version, previous)
	if err != nil {
		return report, err
	}

	data, err := FetchAsset(ctx, m)
	if err != nil {
		return report, err
	}
	// Component replacement shares the manager's update lock with scheduler,
	// restore, repair, and configuration transactions. Acquire it only after
	// read-only rejection paths have completed, then re-read the installed
	// version while holding it before creating backups or replacing files.
	if held == nil {
		lock, err := host.AcquireUpdate(paths.LockFile())
		if err != nil {
			return report, fmt.Errorf("acquire component update lock: %w", err)
		}
		defer lock.Release()
	} else if !held.Holds(paths.LockFile()) {
		return report, errors.New("component update lock no longer matches this install root")
	}
	previous, err = installedVersion(ctx, paths.Root, spec.Component)
	if err != nil {
		return report, err
	}
	report.PreviousVersion = previous
	report.Action, err = componentAction(m.Version, previous)
	if err != nil {
		return report, err
	}
	report.Verified = true
	// The Nginx distribution archive contains a stock nginx.conf. Keep the
	// installed main config across upgrades: it is the entry point for the
	// managed site fragments under /etc/idleleo/conf/nginx. Without this,
	// replacing the installation tree silently disables the public front while
	// the stock config still passes `nginx -t`.
	var nginxConfig []byte
	var nginxConfigMode os.FileMode
	if spec.Component == KindNginx && previous != "" {
		configPath := filepath.Join(nginxDir(paths.Root), "conf/nginx.conf")
		if info, statErr := os.Stat(configPath); statErr == nil && info.Mode().IsRegular() {
			nginxConfig, err = os.ReadFile(configPath)
			if err != nil {
				return report, fmt.Errorf("read installed nginx config: %w", err)
			}
			nginxConfigMode = info.Mode().Perm()
		} else if statErr != nil && !os.IsNotExist(statErr) {
			return report, fmt.Errorf("inspect installed nginx config: %w", statErr)
		}
	}

	backup, err := backup(ctx, paths.Root, spec.Component, previous)
	if err != nil {
		return report, err
	}
	report.BackupPath = backup

	var healthErr error
	switch spec.Component {
	case KindXray:
		healthErr = installXray(paths.Root, data)
	case KindNginx:
		healthErr = installNginx(paths.Root, data, nginxConfig, nginxConfigMode)
	}
	if healthErr == nil {
		healthErr = verifyVersion(ctx, paths.Root, spec.Component, m.Version)
	}
	if healthErr == nil {
		healthErr = healthCheck(ctx, paths.Root, spec.Component)
	}
	if healthErr != nil {
		return rollbackFailedUpdate(ctx, paths, spec, report, backup, previous, m.Version, nginxConfig, nginxConfigMode, healthErr)
	}
	report.Health = true

	if spec.NoRestart {
		report.Warnings = append(report.Warnings, "restart disabled by --no-restart")
	} else if serviceRestartEnabled(paths.Root) {
		if err := restartService(ctx, spec.Component); err != nil {
			// A failed service restart must not leave the new binary on disk
			// while the old process keeps running: run the same layered recovery
			// used for a failed health check before reporting failure.
			return rollbackFailedUpdate(ctx, paths, spec, report, backup, previous, m.Version, nginxConfig, nginxConfigMode, fmt.Errorf("service restart failed: %w", err))
		}
		report.Restarted = true
	} else {
		report.Warnings = append(report.Warnings,
			"service reload skipped for a sandbox root; restart xray/nginx on the target host")
	}
	return report, nil
}

func componentAction(candidate, installed string) (string, error) {
	if installed == "" {
		return "install", nil
	}
	cmp, err := CompareVersions(candidate, installed)
	if err != nil {
		return "", err
	}
	switch {
	case cmp < 0:
		return "", fmt.Errorf("%w: installed %s, manifest %s", ErrDowngrade, installed, candidate)
	case cmp == 0:
		return "reinstall", nil
	default:
		return "update", nil
	}
}

func systemdAvailable() bool {
	fi, err := os.Stat("/run/systemd/system")
	if err != nil || !fi.IsDir() {
		return false
	}
	_, err = host.ResolveBinary("systemctl")
	return err == nil
}

func restart(ctx context.Context, component string) error {
	res, err := host.Run(ctx, host.ExecSpec{Path: "systemctl", Args: []string{"restart", component}})
	if err != nil {
		return fmt.Errorf("systemctl restart %s: %w", component, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl restart %s failed: %s", component,
			strings.TrimSpace(res.Stderr+res.Stdout))
	}
	return nil
}

func xrayBinary(root string) string { return filepath.Join(root, "usr/local/bin/xray") }
func nginxDir(root string) string   { return filepath.Join(root, "usr/local/nginx") }

func installedVersion(ctx context.Context, root, component string) (string, error) {
	switch component {
	case KindXray:
		bin := xrayBinary(root)
		if !regular(bin) {
			return "", nil
		}
		res, err := host.Run(ctx, host.ExecSpec{Path: bin, Args: []string{"version"}})
		if err != nil {
			return "", fmt.Errorf("read installed xray version: %w", err)
		}
		if res.ExitCode != 0 {
			return "", fmt.Errorf("read installed xray version: exit %d: %s", res.ExitCode, res.Stderr)
		}
		line := firstLine(res.Stdout + res.Stderr)
		if v := versionToken.FindString(line); v != "" {
			return normalizeVersion(v), nil
		}
		return "", fmt.Errorf("%w: cannot parse installed xray version from %q", ErrManifest, line)
	case KindNginx:
		bin := filepath.Join(nginxDir(root), "sbin/nginx")
		if !regular(bin) {
			return "", nil
		}
		res, err := host.Run(ctx, host.ExecSpec{Path: bin, Args: []string{"-v"}})
		if err != nil {
			return "", fmt.Errorf("read installed nginx version: %w", err)
		}
		match := nginxVersion.FindStringSubmatch(res.Stdout + res.Stderr)
		if len(match) != 2 {
			return "", fmt.Errorf("%w: cannot parse installed nginx version", ErrManifest)
		}
		return match[1], nil
	}
	return "", &change.UsageError{Msg: "unknown component"}
}

// healthCheck exercises the activated artifact without starting a service.
func healthCheck(ctx context.Context, root, component string) error {
	switch component {
	case KindXray:
		bin := xrayBinary(root)
		conf := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
		if !regular(conf) {
			return nil
		}
		res, err := host.Run(ctx, host.ExecSpec{
			Path: bin, Args: []string{"run", "-test", "-config", conf}, Timeout: 30 * time.Second,
		})
		if err != nil {
			return fmt.Errorf("xray health check: %w", err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("xray health check failed: %s", strings.TrimSpace(res.Stderr+res.Stdout))
		}
	case KindNginx:
		conf := filepath.Join(nginxDir(root), "conf/nginx.conf")
		if !regular(conf) {
			return nil
		}
		res, err := host.Run(ctx, host.ExecSpec{
			Path: filepath.Join(nginxDir(root), "sbin/nginx"),
			Args: []string{"-t", "-p", nginxDir(root) + "/", "-c", conf},
		})
		if err != nil {
			return fmt.Errorf("nginx health check: %w", err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("nginx health check failed: %s", strings.TrimSpace(res.Stderr+res.Stdout))
		}
	}
	return nil
}

func verifyVersion(ctx context.Context, root, component, want string) error {
	got, err := installedVersion(ctx, root, component)
	if err != nil {
		return err
	}
	if got != normalizeVersion(want) {
		return fmt.Errorf("installed version reads %q, want %q", got, want)
	}
	return nil
}

func backup(ctx context.Context, root, component, previous string) (string, error) {
	dir := filepath.Join(root, "etc/idleleo/backup")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", &change.IOError{Msg: "create backup directory: " + err.Error()}
	}
	label := previous
	if label == "" {
		label = "none"
	}
	target := filepath.Join(dir, fmt.Sprintf("%s-%s-%d", component, label, time.Now().UnixNano()))
	switch component {
	case KindXray:
		bin := xrayBinary(root)
		if !regular(bin) {
			return "", nil
		}
		if err := copyFile(bin, target, 0o755); err != nil {
			return "", &change.IOError{Msg: "back up xray: " + err.Error()}
		}
	case KindNginx:
		src := nginxDir(root)
		if _, err := os.Stat(src); os.IsNotExist(err) {
			return "", nil
		}
		if err := os.Rename(src, target); err != nil {
			return "", &change.IOError{Msg: "back up nginx directory: " + err.Error()}
		}
	}
	return target, nil
}

func installXray(root string, data []byte) error {
	bin := xrayBinary(root)
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		return err
	}
	tmp := bin + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, bin)
}

func installNginx(root string, data, preservedConfig []byte, configMode os.FileMode) error {
	stageParent := filepath.Join(root, "usr/local/.nginx-stage")
	_ = os.RemoveAll(stageParent)
	if err := os.MkdirAll(stageParent, 0o755); err != nil {
		return err
	}
	if err := nginx.Extract(data, stageParent); err != nil {
		_ = os.RemoveAll(stageParent)
		return err
	}
	staged := filepath.Join(stageParent, "nginx")
	bin := filepath.Join(staged, "sbin/nginx")
	if !executable(bin) {
		_ = os.RemoveAll(stageParent)
		return errors.New("artifact does not contain an executable nginx/sbin/nginx")
	}
	if preservedConfig != nil {
		conf := filepath.Join(staged, "conf/nginx.conf")
		if err := os.WriteFile(conf, preservedConfig, configMode.Perm()); err != nil {
			_ = os.RemoveAll(stageParent)
			return fmt.Errorf("preserve installed nginx config: %w", err)
		}
		if err := os.Chmod(conf, configMode.Perm()); err != nil {
			_ = os.RemoveAll(stageParent)
			return fmt.Errorf("preserve installed nginx config permissions: %w", err)
		}
	}
	target := nginxDir(root)
	// Layer-2 tested_version recovery may replace a tree that was already
	// restored by layer 1, so clear the managed directory before renaming.
	if _, statErr := os.Lstat(target); statErr == nil {
		if err := os.RemoveAll(target); err != nil {
			_ = os.RemoveAll(stageParent)
			return err
		}
	}
	if err := os.Rename(staged, target); err != nil {
		_ = os.RemoveAll(stageParent)
		return err
	}
	_ = os.RemoveAll(stageParent)
	return nil
}

func restore(root, component, backup string) error {
	switch component {
	case KindXray:
		bin := xrayBinary(root)
		if backup == "" {
			return os.Remove(bin)
		}
		return copyFile(backup, bin, 0o755)
	case KindNginx:
		target := nginxDir(root)
		if backup == "" {
			return os.RemoveAll(target)
		}
		// Restore from a copy so the pre-update backup survives layer-1
		// activation/restart failures and remains available to layer 2/3.
		stage := target + ".restore"
		_ = os.RemoveAll(stage)
		if err := copyDir(backup, stage); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
		if err := os.RemoveAll(target); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
		if err := os.Rename(stage, target); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
		return nil
	}
	return errors.New("unknown component")
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.Mode()&os.ModeSymlink != 0 {
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		if info.IsDir() {
			if err := os.MkdirAll(target, info.Mode().Perm()); err != nil {
				return err
			}
			return os.Chmod(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported nginx backup entry %s (%s)", p, info.Mode())
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, data, info.Mode().Perm()); err != nil {
			return err
		}
		return os.Chmod(target, info.Mode().Perm())
	})
}

func copyFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func regular(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func executable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// rollbackFailedUpdate implements the Bash-compatible three-layer recovery:
//
//	layer 1: restore the exact pre-update backup and health-check it
//	layer 2: install the signed known-good tested_version (Nginx only)
//	layer 3: fail closed, stop the failed service and keep diagnostics/backup
//
// Layer 2 is attempted at most once and never runs recursively. The attempted
// update still returns an error even when a lower layer restored service, so a
// scheduler cannot mistake recovery for a successful upgrade.
func rollbackFailedUpdate(ctx context.Context, paths host.Paths, spec Spec, report Report, backup, previous, candidate string, nginxConfig []byte, nginxConfigMode os.FileMode, cause error) (Report, error) {
	report.RolledBack = true
	// Recovery starts from an unverified active service. Only a layer that
	// restores a version, passes its health check and finishes its required
	// restart may report health=true.
	report.Health = false
	report.Restarted = false

	// Layer 1: local backup. Restore, verify, health-check and (on a real
	// systemd host) restart all belong to layer 1; a restart failure must fall
	// through instead of reporting a successful layer-1 recovery.
	layer1Err := restore(paths.Root, spec.Component, backup)
	if layer1Err == nil {
		layer1Err = verifyVersion(ctx, paths.Root, spec.Component, previous)
	}
	if layer1Err == nil {
		layer1Err = healthCheck(ctx, paths.Root, spec.Component)
	}
	layer1Restarted := false
	if layer1Err == nil && !spec.NoRestart && serviceRestartEnabled(paths.Root) {
		if err := restartService(ctx, spec.Component); err != nil {
			layer1Err = fmt.Errorf("service restart failed: %w", err)
		} else {
			layer1Restarted = true
		}
	}
	if layer1Err == nil {
		report.RollbackLayer = 1
		report.RestoredVersion = previous
		report.Health = true
		report.Restarted = layer1Restarted
		return report, fmt.Errorf("%w: %v (layer 1 restored %s)", ErrHealth, cause, previous)
	}
	report.Diagnostics = append(report.Diagnostics, fmt.Sprintf("layer1 backup restore failed: %v", layer1Err))

	// Layer 2: known-good tested_version (Nginx only).
	var layer2Err error
	tested := strings.TrimSpace(spec.TestedVersion)
	if spec.Component == KindNginx && tested != "" {
		if normalizeVersion(tested) == normalizeVersion(candidate) {
			layer2Err = fmt.Errorf("tested_version %s equals the failed candidate", tested)
		} else if testedManifest, manifestErr := loadTestedNginxManifest(ctx, spec, tested); manifestErr != nil {
			layer2Err = manifestErr
		} else if data, fetchErr := FetchAsset(ctx, testedManifest); fetchErr != nil {
			layer2Err = fetchErr
		} else if installErr := installNginx(paths.Root, data, nginxConfig, nginxConfigMode); installErr != nil {
			layer2Err = installErr
		} else if err := verifyVersion(ctx, paths.Root, KindNginx, tested); err != nil {
			layer2Err = err
		} else if err := healthCheck(ctx, paths.Root, KindNginx); err != nil {
			layer2Err = err
		}
		layer2Restarted := false
		if layer2Err == nil && !spec.NoRestart && serviceRestartEnabled(paths.Root) {
			if err := restartService(ctx, KindNginx); err != nil {
				layer2Err = err
			} else {
				layer2Restarted = true
			}
		}
		if layer2Err == nil {
			report.RollbackLayer = 2
			report.RestoredVersion = normalizeVersion(tested)
			report.Health = true
			report.Restarted = layer2Restarted
			return report, fmt.Errorf("%w: %v (layer 2 restored tested_version %s after layer 1 failed: %v)", ErrHealth, cause, tested, layer1Err)
		}
		report.Diagnostics = append(report.Diagnostics, fmt.Sprintf("layer2 tested_version %s failed: %v", tested, layer2Err))
	} else {
		layer2Err = errors.New("tested_version unavailable")
		report.Diagnostics = append(report.Diagnostics, "layer2 skipped: "+layer2Err.Error())
	}

	// Layer 3: fail closed. Stop the broken service and report diagnostics;
	// never delete the remaining backup.
	if serviceRestartEnabled(paths.Root) {
		if err := stopService(ctx, spec.Component); err != nil {
			report.Diagnostics = append(report.Diagnostics, "layer3 stop failed: "+err.Error())
		} else {
			report.Diagnostics = append(report.Diagnostics, "layer3 stopped "+spec.Component)
		}
	} else {
		report.Diagnostics = append(report.Diagnostics, "layer3 sandbox root: service stop skipped")
	}
	if backup != "" {
		if _, err := os.Stat(backup); err == nil {
			report.Diagnostics = append(report.Diagnostics, "backup retained at "+backup)
		} else {
			report.Diagnostics = append(report.Diagnostics, "backup no longer present at "+backup)
		}
	}
	report.RollbackLayer = 3
	return report, fmt.Errorf("%w: %v (layer 1: %v; layer 2: %v; layer 3: %s)", ErrRollback, cause, layer1Err, layer2Err, strings.Join(report.Diagnostics, "; "))
}

func restartStop(ctx context.Context, component string) error {
	res, err := host.Run(ctx, host.ExecSpec{Path: "systemctl", Args: []string{"stop", component}})
	if err != nil {
		return fmt.Errorf("systemctl stop %s: %w", component, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl stop %s failed: %s", component, strings.TrimSpace(res.Stderr+res.Stdout))
	}
	return nil
}

// loadTestedNginxManifest resolves the signed external Nginx release manifest
// for a known-good tested_version and maps its arch asset to the generic
// componentupdate manifest shape.
func loadTestedNginxManifest(ctx context.Context, spec Spec, version string) (Manifest, error) {
	source := strings.TrimSpace(spec.TestedManifestSource)
	if source == "" {
		source = strings.TrimRight(nginx.ReleaseBaseURL, "/") + "/v" + normalizeVersion(version) + "/release-manifest.json"
	}
	u, err := url.Parse(source)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return Manifest{}, fmt.Errorf("tested_version manifest source %q is not an http(s) URL", source)
	}
	m, err := nginx.FetchManifest(ctx, host.NewDownloadClient(60*time.Second), source)
	if err != nil {
		return Manifest{}, err
	}
	if normalizeVersion(m.Versions.NginxBuild) != normalizeVersion(version) {
		return Manifest{}, fmt.Errorf("tested_version manifest build %s does not match %s", m.Versions.NginxBuild, version)
	}
	arch, err := nginx.Arch()
	if err != nil {
		return Manifest{}, err
	}
	asset, err := m.AssetForArch(arch)
	if err != nil {
		return Manifest{}, err
	}
	base := *u
	base.RawQuery = ""
	base.Fragment = ""
	dir := path.Dir(strings.TrimSuffix(base.Path, "/"))
	if dir == "." {
		dir = ""
	}
	base.Path = strings.TrimRight(dir, "/") + "/"
	assetURL := base.ResolveReference(&url.URL{Path: asset.Filename}).String()
	return Manifest{
		SchemaVersion: 1,
		Component:     KindNginx,
		Version:       normalizeVersion(m.Versions.NginxBuild),
		SHA256:        strings.ToLower(asset.SHA256),
		SizeBytes:     asset.SizeBytes,
		URL:           assetURL,
	}, nil
}
