// Package app assembles read-only views and the single Phase 01 change.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/compat"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/hotuser"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// App binds one root, language and output mode.
type App struct {
	Paths host.Paths
	Lang  string
}

// StatusReport is the JSON contract for `status`.
type StatusReport struct {
	SchemaVersion               int                         `json:"schemaVersion"`
	Installed                   bool                        `json:"installed"`
	MetadataUnreadable          bool                        `json:"metadataUnreadable,omitempty"`
	MetadataError               string                      `json:"metadataError,omitempty"`
	Engine                      string                      `json:"engine,omitempty"`
	Role                        string                      `json:"role,omitempty"`
	TLS                         string                      `json:"tls,omitempty"`
	Transport                   string                      `json:"transport,omitempty"`
	Config                      ConfigStatus                `json:"config"`
	Service                     runtime.ServiceState        `json:"service"`
	Drift                       []string                    `json:"drift"`
	Warnings                    []string                    `json:"warnings"`
	Alerts                      []schedule.Alert            `json:"alerts,omitempty"`
	ComponentFailures           []schedule.ComponentFailure `json:"componentFailures,omitempty"`
	ComponentFailuresUnreadable bool                        `json:"componentFailuresUnreadable,omitempty"`
	ComponentFailuresError      string                      `json:"componentFailuresError,omitempty"`
	// AlertsUnreadable marks a read failure rather than an empty alert list, so
	// a script can tell "nothing wrong" apart from "the alert store is broken".
	AlertsUnreadable bool   `json:"alertsUnreadable,omitempty"`
	AlertsError      string `json:"alertsError,omitempty"`
	// Overlay describes the user overlay and whether it is compiled into config.json.
	Overlay OverlayStatus `json:"overlay"`
	// Ownership is "managed" (default) or "manual".
	Ownership string `json:"ownership,omitempty"`
}

// OverlayStatus is the read-only overlay projection of `status`.
type OverlayStatus struct {
	Path          string `json:"path"`
	Present       bool   `json:"present"`
	SHA256        string `json:"sha256,omitempty"`
	AppliedSHA256 string `json:"appliedSha256,omitempty"`
	Pending       bool   `json:"pending"`
	Error         string `json:"error,omitempty"`
}

// ConfigStatus is the runtime config fingerprint comparison.
type ConfigStatus struct {
	Path            string `json:"path"`
	SHA256          string `json:"sha256"`
	MatchesMetadata bool   `json:"matchesMetadata"`
}

// loadMetadataForStatus is a seam for permission/error classification tests.
var loadMetadataForStatus = store.LoadMetadata

// Status never writes and never contacts an update server.
func (a *App) Status(ctx context.Context) (StatusReport, error) {
	// Alerts are loaded first and attached to every return path so a failed
	// renewal stays visible even when metadata or config cannot be read.
	alerts, alertsErr := schedule.Alerts(a.Paths.Root)
	componentFailures, componentFailuresErr := schedule.ComponentFailures(a.Paths.Root)
	withAlerts := func(r StatusReport) StatusReport {
		r.Alerts = alerts
		r.ComponentFailures = componentFailures
		if alertsErr != nil {
			r.AlertsUnreadable = true
			r.AlertsError = alertsErr.Error()
		}
		if componentFailuresErr != nil {
			r.ComponentFailuresUnreadable = true
			r.ComponentFailuresError = componentFailuresErr.Error()
		}
		return r
	}
	meta, _, err := loadMetadataForStatus(a.Paths)
	if err != nil {
		r := StatusReport{SchemaVersion: 1, Installed: false}
		var se *store.Error
		if errors.As(err, &se) && se.Kind == store.KindPermission {
			r.MetadataUnreadable = true
			r.MetadataError = se.Msg
		}
		return withAlerts(r), err
	}
	report := StatusReport{
		SchemaVersion: 1, Installed: true, Engine: meta.ActiveEngine,
		Role: meta.Role, TLS: meta.TLS, Transport: meta.Transport,
		Service: runtime.InspectServices(ctx, a.Paths.Root),
		Drift:   []string{}, Warnings: []string{}, Alerts: alerts,
		ComponentFailures: componentFailures,
	}
	if alertsErr != nil {
		report.AlertsUnreadable = true
		report.AlertsError = alertsErr.Error()
	}
	if componentFailuresErr != nil {
		report.ComponentFailuresUnreadable = true
		report.ComponentFailuresError = componentFailuresErr.Error()
	}
	// Relay installations have no Xray runtime config; status must still work
	// so the bridge can pre-validate a converted relay metadata. The check has
	// to run before the config path is resolved, because a relay never creates
	// etc/idleleo/conf/xray and resolving it would fail with ENOENT.
	if meta.RuntimeSHA256 == "" {
		report.Warnings = append(report.Warnings, "metadata-has-no-runtime-sha")
		return report, nil
	}
	path, err := a.runtimePath(meta)
	if err != nil {
		return withAlerts(StatusReport{SchemaVersion: 1, Installed: true}), err
	}
	report.Config.Path = path
	view, err := store.LoadConfig(path)
	if err != nil {
		return withAlerts(StatusReport{SchemaVersion: 1, Installed: true}), err
	}
	report.Config.SHA256 = view.SHA256
	ownership := meta.ConfigOwnership
	if ownership == "" {
		ownership = "managed"
	}
	report.Ownership = ownership
	if meta.RuntimeSHA256 != view.SHA256 {
		// A manual owner edits config.json directly; a fingerprint mismatch is
		// the expected state and must not block every command with drift.
		if ownership != "manual" {
			report.Drift = append(report.Drift, "runtime-config-sha-mismatch")
		}
	} else {
		report.Config.MatchesMetadata = true
	}
	overlay := a.overlayStatus(meta)
	report.Overlay = overlay
	if overlay.Present {
		if overlay.Error != "" {
			report.Warnings = append(report.Warnings, "overlay-invalid")
		} else if overlay.Pending {
			report.Warnings = append(report.Warnings, "overlay-pending-compile")
		}
	}
	if view.Custom.DNS {
		report.Warnings = append(report.Warnings, "custom-dns-present")
	}
	if view.Custom.Routing {
		report.Warnings = append(report.Warnings, "custom-routing-present")
	}
	return report, nil
}

// overlayStatus reads overlay.json read-only and compares its digest with the
// fingerprint recorded at the last successful compile.
func (a *App) overlayStatus(meta store.Metadata) OverlayStatus {
	path, err := a.Paths.Join(a.Paths.RuntimeOverlay(), false)
	status := OverlayStatus{Path: a.Paths.RuntimeOverlay(), AppliedSHA256: meta.OverlaySHA256}
	if err != nil {
		status.Error = err.Error()
		return status
	}
	status.Path = path
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return status
		}
		status.Error = err.Error()
		return status
	}
	status.Present = true
	ov, parseErr := xraycfg.ParseOverlay(raw)
	if parseErr != nil {
		status.Error = parseErr.Error()
		status.Pending = true
		return status
	}
	status.SHA256 = ov.SHA256
	status.Pending = meta.OverlaySHA256 == "" || meta.OverlaySHA256 != ov.SHA256
	return status
}

// ShowReport is the JSON contract for `show`.
type ShowReport struct {
	Path      string              `json:"path,omitempty"`
	SHA256    string              `json:"sha256,omitempty"`
	Authority string              `json:"authority,omitempty"`
	Inbounds  []store.InboundView `json:"inbounds,omitempty"`
	Info      map[string]string   `json:"info,omitempty"`
	Warnings  []string            `json:"warnings"`
}

// Show prefers the legacy info file but never rewrites it.
func (a *App) Show(override string) (ShowReport, error) {
	report := ShowReport{Warnings: []string{}}
	if infoPath, err := a.Paths.Join(a.Paths.InfoFile(), false); err == nil {
		if b, _, err := store.ReadRegular(infoPath, "info file"); err == nil {
			report.Info = parseInfo(string(b))
		}
	}
	path, err := store.ResolveRuntimePath(a.Paths, override)
	if err != nil {
		if report.Info != nil {
			report.Warnings = append(report.Warnings, "runtime-config-missing")
			return report, nil
		}
		return report, err
	}
	view, err := store.LoadConfig(path)
	if err != nil {
		if report.Info != nil {
			report.Warnings = append(report.Warnings, "runtime-config-unreadable")
			return report, nil
		}
		return report, err
	}
	report.Path, report.SHA256, report.Inbounds = view.Path, view.SHA256, view.Inbounds
	if len(view.Inbounds) > 0 {
		listen := view.Inbounds[0].Listen
		if listen == "" {
			listen = "0.0.0.0"
		}
		report.Authority = strings.TrimSpace(compat.FormatURIAuthorityHost(listen))
	}
	return report, nil
}

func parseInfo(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			out[line] = ""
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

// Inspect returns the structured read-only config view.
func (a *App) Inspect(override string) (store.ConfigView, error) {
	return store.LoadRuntimeView(a.Paths, override)
}

// ChangePort changes one inbound port.
//
// Both a disposable sandbox and the real root are allowed, but the gate is
// different: a sandbox still needs its marker, while the real root needs a Go
// metadata record whose runtime fingerprint matches the current config. The
// sandbox path is byte-for-byte the old behaviour.
func (a *App) ChangePort(ctx context.Context, override string, inbound, port int, validatorPath, servicePath, fault string, containerAck bool) (change.Entry, error) {
	if err := a.beginSystemChange(fault, containerAck); err != nil {
		return change.Entry{}, err
	}
	if a.Paths.Root == "/" {
		if err := a.requireManagerMetadata(); err != nil {
			return change.Entry{}, err
		}
	}
	path, err := store.ResolveRuntimePath(a.Paths, override)
	if err != nil {
		return change.Entry{}, err
	}
	if err := a.requireChangeBaseline(path); err != nil {
		return change.Entry{}, err
	}
	req := change.Request{
		Target:    path,
		Mutate:    func(raw []byte) ([]byte, error) { return change.SetInboundPort(raw, inbound, port) },
		Validator: runtime.XrayValidator{Path: validatorPath, AssetDir: a.Paths.GeodataDir()},
		Service:   runtime.CommandService{Path: servicePath},
		Journal:   change.Journal{Path: a.Paths.JournalFile()},
		LockPath:  a.Paths.LockFile(),
		Fault:     fault,
		Finalize:  a.refreshRuntimeSHA,
	}
	entry, err := change.Apply(ctx, req)
	return entry, err
}

// ChangeUser adds or removes one VLESS client through the same atomic
// transaction as ChangePort. The gate and the metadata drift check are
// identical.
func (a *App) ChangeUser(ctx context.Context, override string, inbound int, add bool, ident string, spec xraycfg.AddUserSpec, validatorPath, servicePath, fault string, containerAck bool) (change.Entry, xraycfg.UserView, error) {
	return a.changeUser(ctx, override, inbound, add, ident, spec, validatorPath,
		runtime.CommandService{Path: servicePath}, fault, containerAck)
}

// ChangeUserWithService exposes the same guarded user transaction to trusted
// in-process service adapters such as the fixed Xray systemd menu adapter.
func (a *App) ChangeUserWithService(ctx context.Context, override string, inbound int, add bool, ident string, spec xraycfg.AddUserSpec, validatorPath string, service runtime.ServiceApplier, fault string, containerAck bool) (change.Entry, xraycfg.UserView, error) {
	return a.changeUser(ctx, override, inbound, add, ident, spec, validatorPath, service, fault, containerAck)
}

func (a *App) changeUser(ctx context.Context, override string, inbound int, add bool, ident string, spec xraycfg.AddUserSpec, validatorPath string, service runtime.ServiceApplier, fault string, containerAck bool) (change.Entry, xraycfg.UserView, error) {
	if err := a.beginSystemChange(fault, containerAck); err != nil {
		return change.Entry{}, xraycfg.UserView{}, err
	}
	if a.Paths.Root == "/" {
		if err := a.requireManagerMetadata(); err != nil {
			return change.Entry{}, xraycfg.UserView{}, err
		}
	}
	path, err := store.ResolveRuntimePath(a.Paths, override)
	if err != nil {
		return change.Entry{}, xraycfg.UserView{}, err
	}
	if err := a.requireChangeBaseline(path); err != nil {
		return change.Entry{}, xraycfg.UserView{}, err
	}
	var view xraycfg.UserView
	mutate := func(raw []byte) ([]byte, error) {
		if add {
			out, v, err := xraycfg.AddUser(raw, inbound, spec)
			if err != nil {
				return nil, err
			}
			view = v
			return out, nil
		}
		out, v, err := xraycfg.RemoveUser(raw, inbound, ident, spec.ShortID)
		if err != nil {
			return nil, err
		}
		view = v
		return out, nil
	}
	req := change.Request{
		Target:    path,
		Mutate:    mutate,
		Validator: runtime.XrayValidator{Path: validatorPath, AssetDir: a.Paths.GeodataDir()},
		Service:   service,
		Journal:   change.Journal{Path: a.Paths.JournalFile()},
		LockPath:  a.Paths.LockFile(),
		Fault:     fault,
		// The committed config is now ours, so the ownership fingerprint must
		// move with it. Otherwise the next transaction would see self-inflicted
		// drift - and a fingerprint that cannot move must roll the config back.
		Finalize: a.refreshRuntimeSHA,
	}
	entry, err := change.Apply(ctx, req)
	if err != nil {
		return entry, xraycfg.UserView{}, err
	}
	return entry, view, nil
}

// EnableXrayAPI adds the loopback API inbound through the same transaction as
// every other config change. An already-enabled config is a no-op.
func (a *App) EnableXrayAPI(ctx context.Context, override string, port int, validatorPath, servicePath, fault string, containerAck bool) (change.Entry, bool, error) {
	if err := a.beginSystemChange(fault, containerAck); err != nil {
		return change.Entry{}, false, err
	}
	if a.Paths.Root == "/" {
		if err := a.requireManagerMetadata(); err != nil {
			return change.Entry{}, false, err
		}
	}
	path, err := store.ResolveRuntimePath(a.Paths, override)
	if err != nil {
		return change.Entry{}, false, err
	}
	if err := a.requireChangeBaseline(path); err != nil {
		return change.Entry{}, false, err
	}
	changed := false
	entry, err := change.Apply(ctx, change.Request{
		Target: path,
		Mutate: func(raw []byte) ([]byte, error) {
			out, c, err := hotuser.EnableAPI(raw, port)
			if err != nil {
				return nil, err
			}
			changed = c
			return out, nil
		},
		Validator: runtime.XrayValidator{Path: validatorPath, AssetDir: a.Paths.GeodataDir()},
		Service:   runtime.CommandService{Path: servicePath},
		Journal:   change.Journal{Path: a.Paths.JournalFile()},
		LockPath:  a.Paths.LockFile(),
		Fault:     fault,
		Finalize:  a.refreshRuntimeSHA,
	})
	return entry, changed, err
}

// SetStats enables, disables or repairs traffic accounting through the same
// transactional change pipeline as every other runtime config edit.
func (a *App) SetStats(ctx context.Context, override, action, listen, validatorPath, servicePath, fault string, containerAck bool) (change.Entry, bool, error) {
	if err := a.beginSystemChange(fault, containerAck); err != nil {
		return change.Entry{}, false, err
	}
	if a.Paths.Root == "/" {
		if err := a.requireManagerMetadata(); err != nil {
			return change.Entry{}, false, err
		}
	}
	path, err := store.ResolveRuntimePath(a.Paths, override)
	if err != nil {
		return change.Entry{}, false, err
	}
	if err := a.requireChangeBaseline(path); err != nil {
		return change.Entry{}, false, err
	}
	changed := false
	var svc runtime.ServiceApplier = runtime.CommandService{Path: servicePath}
	if servicePath == "systemd:xray" {
		svc = runtime.NewSystemdXrayService()
	}
	entry, err := change.Apply(ctx, change.Request{
		Target: path,
		Mutate: func(raw []byte) ([]byte, error) {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				return nil, err
			}
			var (
				out  map[string]any
				c    bool
				mErr error
			)
			switch action {
			case "enable":
				out, c, mErr = xraycfg.EnableStats(doc, listen)
			case "repair-listen":
				out, c, mErr = xraycfg.EnsureStatsListen(doc, listen)
			case "disable":
				out, c, mErr = xraycfg.DisableStats(doc)
			default:
				return nil, fmt.Errorf("unsupported stats action %q", action)
			}
			if mErr != nil {
				return nil, mErr
			}
			changed = c
			if !c {
				return raw, nil
			}
			return xraycfg.EncodeConfigJSON(out)
		},
		Validator: runtime.XrayValidator{Path: validatorPath, AssetDir: a.Paths.GeodataDir()},
		Service:   svc,
		Journal:   change.Journal{Path: a.Paths.JournalFile()},
		LockPath:  a.Paths.LockFile(),
		Fault:     fault,
		Finalize:  a.refreshRuntimeSHA,
	})
	return entry, changed, err
}

// ChangeUserUUID rotates one user's credential through the same atomic
// transaction as ChangeUser. All matched inbounds are rewritten inside one
// mutation, so a failure leaves every user on the old UUID.
func (a *App) ChangeUserUUID(ctx context.Context, override, ident, newUUID string, onlyInbound int, restrictInbound bool, validatorPath, servicePath, fault string, containerAck bool) (change.Entry, xraycfg.UserUUIDChange, error) {
	return a.changeUserUUID(ctx, override, ident, newUUID, onlyInbound, restrictInbound, validatorPath,
		runtime.CommandService{Path: servicePath}, fault, containerAck)
}

// ChangeUserUUIDWithService is the managed-adapter variant used by interactive
// menus: it applies the same transaction but reloads through the trusted
// systemd adapter instead of a caller-supplied command path.
func (a *App) ChangeUserUUIDWithService(ctx context.Context, override, ident, newUUID string, onlyInbound int, restrictInbound bool, validatorPath string, service runtime.ServiceApplier, fault string, containerAck bool) (change.Entry, xraycfg.UserUUIDChange, error) {
	return a.changeUserUUID(ctx, override, ident, newUUID, onlyInbound, restrictInbound, validatorPath, service, fault, containerAck)
}

func (a *App) changeUserUUID(ctx context.Context, override, ident, newUUID string, onlyInbound int, restrictInbound bool, validatorPath string, service runtime.ServiceApplier, fault string, containerAck bool) (change.Entry, xraycfg.UserUUIDChange, error) {
	if err := a.beginSystemChange(fault, containerAck); err != nil {
		return change.Entry{}, xraycfg.UserUUIDChange{}, err
	}
	if a.Paths.Root == "/" {
		if err := a.requireManagerMetadata(); err != nil {
			return change.Entry{}, xraycfg.UserUUIDChange{}, err
		}
	}
	path, err := store.ResolveRuntimePath(a.Paths, override)
	if err != nil {
		return change.Entry{}, xraycfg.UserUUIDChange{}, err
	}
	if err := a.requireChangeBaseline(path); err != nil {
		return change.Entry{}, xraycfg.UserUUIDChange{}, err
	}
	var view xraycfg.UserUUIDChange
	req := change.Request{
		Target: path,
		Mutate: func(raw []byte) ([]byte, error) {
			out, v, err := xraycfg.SetUserUUID(raw, ident, newUUID, onlyInbound, restrictInbound)
			if err != nil {
				return nil, err
			}
			view = v
			return out, nil
		},
		Validator: runtime.XrayValidator{Path: validatorPath, AssetDir: a.Paths.GeodataDir()},
		Service:   service,
		Journal:   change.Journal{Path: a.Paths.JournalFile()},
		LockPath:  a.Paths.LockFile(),
		Fault:     fault,
		Finalize:  a.refreshRuntimeSHA,
	}
	entry, err := change.Apply(ctx, req)
	if err != nil {
		return entry, xraycfg.UserUUIDChange{}, err
	}
	return entry, view, nil
}

// beginSystemChange applies the write gate to every root. For a disposable
// sandbox this is exactly the old marker check; for the real root it requires
// the container acknowledgement on a container host and writes the audit line
// before the transaction starts. Failure injection stays sandbox-only.
func (a *App) beginSystemChange(fault string, containerAck bool) error {
	if err := host.RequireSystemWrite(a.Paths.Root, containerAck); err != nil {
		return &change.UsageError{Msg: err.Error()}
	}
	if fault != "" && a.Paths.Root == "/" {
		return &change.UsageError{Msg: "failure injection (--fault) is only available in a marked sandbox"}
	}
	return nil
}

// requireManagerMetadata proves, before any path resolution, that the Go
// manager owns this real root. It runs first so an uninstalled host gets an
// ownership error instead of a confusing missing-directory error.
func (a *App) requireManagerMetadata() error {
	meta, _, err := store.LoadMetadata(a.Paths)
	if err != nil {
		var se *store.Error
		if errors.As(err, &se) && se.Kind == store.KindNotFound {
			return &store.Error{Kind: store.KindNotFound, Msg: "real-root changes require manager metadata"}
		}
		return err
	}
	if meta.RuntimeSHA256 == "" {
		return &store.Error{Kind: store.KindUnsupported, Msg: "real-root changes require metadata with runtimeSha256"}
	}
	return nil
}

// requireChangeBaseline refuses a stale or unowned baseline. A disposable
// sandbox may run without metadata (isolated samples); the real root may not:
// only a metadata record with a matching runtime fingerprint proves that the
// Go manager owns this config.
func (a *App) requireChangeBaseline(path string) error {
	realRoot := a.Paths.Root == "/"
	meta, _, metaErr := store.LoadMetadata(a.Paths)
	if metaErr != nil {
		var se *store.Error
		if !errors.As(metaErr, &se) || se.Kind != store.KindNotFound {
			return metaErr
		}
		if realRoot {
			return &store.Error{Kind: store.KindNotFound, Msg: "real-root changes require manager metadata"}
		}
		return nil
	}
	if meta.RuntimeSHA256 == "" {
		if realRoot {
			return &store.Error{Kind: store.KindUnsupported, Msg: "real-root changes require metadata with runtimeSha256"}
		}
		return nil
	}
	// ownership=manual means the operator owns config.json directly: every
	// manager command that would rewrite config.json is refused with exit 2.
	// The only way back is the explicit `xray config rebaseline --accept --yes`.
	if meta.ConfigOwnership == "manual" {
		return &change.UsageError{Msg: "config ownership is manual: managed commands that rewrite config.json are disabled; edit config.json directly, or run xray config rebaseline --accept --yes to return to managed ownership"}
	}
	snap, err := store.ReadRuntimeSnapshot(path)
	if err != nil {
		return err
	}
	if snap.SHA != meta.RuntimeSHA256 {
		return &store.Error{Kind: store.KindDrift, Msg: "runtime config differs from metadata sha256"}
	}
	return nil
}

// refreshRuntimeSHA updates only the metadata fingerprint after a successful
// commit. It never creates metadata for isolated samples, but any failure on a
// root that does own metadata is returned so the transaction rolls back.
func (a *App) refreshRuntimeSHA(sha string) error {
	if sha == "" {
		return nil
	}
	p, err := a.Paths.Join(a.Paths.ManagerMetadata(), false)
	if err != nil {
		return err
	}
	fi, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	meta, _, err := store.LoadMetadata(a.Paths)
	if err != nil {
		return err
	}
	overlaySHA := ""
	if p, joinErr := a.Paths.Join(a.Paths.RuntimeOverlay(), false); joinErr == nil {
		if raw, readErr := os.ReadFile(p); readErr == nil {
			if ov, parseErr := xraycfg.ParseOverlay(raw); parseErr == nil {
				overlaySHA = ov.SHA256
			}
		}
	}
	if meta.RuntimeSHA256 == sha && meta.OverlaySHA256 == overlaySHA {
		return nil
	}
	meta.RuntimeSHA256 = sha
	meta.OverlaySHA256 = overlaySHA
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, fi.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (a *App) runtimePath(meta store.Metadata) (string, error) {
	if meta.RuntimeConfigPath != "" {
		if err := store.ValidateManagerPath(meta.RuntimeConfigPath); err != nil {
			return "", &store.Error{Kind: store.KindCorrupt, Msg: err.Error()}
		}
		return a.Paths.Join(meta.RuntimeConfigPath, false)
	}
	return a.Paths.Join(a.Paths.RuntimeConfig(), false)
}

// EnsureRootReadable is a small helper for CLI root checks.
func EnsureRootReadable() error {
	if os.Geteuid() == 0 {
		return nil
	}
	return &store.Error{Kind: store.KindPermission, Msg: "root required"}
}

// ChangeUserEmail applies an email (remark name) rename through the same
// transactional pipeline as user UUID changes.
func (a *App) ChangeUserEmail(ctx context.Context, override, ident, newEmail string, onlyInbound int, restrictInbound bool, validatorPath, servicePath, fault string, containerAck bool) (change.Entry, xraycfg.UserEmailChange, error) {
	if err := a.beginSystemChange(fault, containerAck); err != nil {
		return change.Entry{}, xraycfg.UserEmailChange{}, err
	}
	if a.Paths.Root == "/" {
		if err := a.requireManagerMetadata(); err != nil {
			return change.Entry{}, xraycfg.UserEmailChange{}, err
		}
	}
	path, err := store.ResolveRuntimePath(a.Paths, override)
	if err != nil {
		return change.Entry{}, xraycfg.UserEmailChange{}, err
	}
	if err := a.requireChangeBaseline(path); err != nil {
		return change.Entry{}, xraycfg.UserEmailChange{}, err
	}
	var view xraycfg.UserEmailChange
	req := change.Request{
		Target: path,
		Mutate: func(raw []byte) ([]byte, error) {
			out, v, err := xraycfg.SetUserEmail(raw, ident, newEmail, onlyInbound, restrictInbound)
			if err != nil {
				return nil, err
			}
			view = v
			return out, nil
		},
		Validator: runtime.XrayValidator{Path: validatorPath, AssetDir: a.Paths.GeodataDir()},
		Service:   runtime.CommandService{Path: servicePath},
		Journal:   change.Journal{Path: a.Paths.JournalFile()},
		LockPath:  a.Paths.LockFile(),
		Fault:     fault,
		Finalize:  a.refreshRuntimeSHA,
	}
	entry, err := change.Apply(ctx, req)
	if err != nil {
		return entry, xraycfg.UserEmailChange{}, err
	}
	return entry, view, nil
}
