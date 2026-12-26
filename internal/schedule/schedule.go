// Package schedule is the native Go replacement for the cron jobs that the
// legacy Bash manager installed (auto_update.sh, ssl_update.sh, geo_update.sh
// and xray_stats.sh). Migration removes those cron lines, so these jobs must be
// taken over explicitly instead of being parked in a deferred list.
//
// auto-update keeps one explicit degradation: it uses the Go release channel
// when one is configured and records a degraded result when it is not (the
// legacy Bash updater has been removed, so guessing a URL is not acceptable).
//
// cert-renew drives the native ACME renewal path itself once a certificate is
// inside the 30-day window: it renews with the same internal/acme executor as
// `idleleo xray cert renew`, records the new fingerprint and reloads Xray/Nginx.
// Failures are recorded as "failed" and leave a durable alert file that
// `idleleo status` prints first.
//
// geodata-refresh and stats-collect are fully implemented with the real asset
// origin and the real Xray API.
package schedule

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/acme"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/componentupdate"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/geodata"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
)

const (
	// ConfigRel is the schedule definition. It is owned by the Go manager.
	ConfigRel = "etc/idleleo/schedule/jobs.json"
	// StateRel records the last result of every job.
	StateRel = "var/lib/idleleo/schedule/state.json"
	// LogRel is an append-only, human-readable run log.
	LogRel = "var/log/idleleo/schedule/schedule.log"
	// StatsRel stores the raw statsquery output of the last successful run.
	StatsRel = "var/lib/idleleo/schedule/stats.json"

	GeodataDirRel = "etc/idleleo/share/xray"
	RuntimeRel    = "etc/idleleo/conf/xray/config.json"
	CertDirRel    = "etc/idleleo/cert"

	UnitRel  = "etc/systemd/system/idleleo-schedule.service"
	TimerRel = "etc/systemd/system/idleleo-schedule.timer"

	// AlertServiceUnitRel is the OnFailure target of the schedule service.
	AlertServiceUnitRel = "etc/systemd/system/idleleo-alert.service"
	// AlertsDirRel stores durable job alerts. `idleleo status` reads it first.
	AlertsDirRel = "etc/idleleo/alerts"

	// ACMEStagingDirectory is the safe default for direct CLI use. Production
	// paths (install.sh, ssl_update.sh, schedule install) pass --production.
	ACMEStagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ACMEProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"

	// CertRenewWindow is the renewal window for cert-renew.
	CertRenewWindow = 30 * 24 * time.Hour

	DefaultIntervalSeconds = 3600
	DefaultGeodataURL      = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"

	// RillFreshSeconds bounds how old a Rill observation may be and still
	// count as an active handover signal.
	RillFreshSeconds = 600

	SchemaVersion = 1
)

// Jobs are the four legacy cron responsibilities, in stable order.
var Jobs = []string{"auto-update", "cert-renew", "geodata-refresh", "stats-collect"}

// DegradedJobs documents the remaining product degradation in machine-readable
// form. cert-renew is no longer degraded: it runs the same ACME executor as the
// CLI inside the renewal window.
var DegradedJobs = []string{
	"auto-update: Xray/Nginx/manager update only from configured signed release channels; components without a configured channel have their installed version retained and report degraded",
}

// Config is the persisted schedule definition.
type Config struct {
	SchemaVersion   int      `json:"schemaVersion"`
	IntervalSeconds int      `json:"intervalSeconds"`
	Jobs            []string `json:"jobs"`
	GeodataURL      string   `json:"geodataUrl,omitempty"`
	GeodataDir      string   `json:"geodataDir,omitempty"`

	// Certificate renewal. CertDomain is required before cert-renew can renew;
	// the rest have production-safe defaults so an existing install keeps
	// working after an upgrade.
	CertDomain    string `json:"certDomain,omitempty"`
	CertWebroot   string `json:"certWebroot,omitempty"`
	CertFile      string `json:"certFile,omitempty"`
	CertKeyFile   string `json:"certKeyFile,omitempty"`
	ACMEDirectory string `json:"acmeDirectory,omitempty"`
	ACMEEmail     string `json:"acmeEmail,omitempty"`
	AlertWebhook  string `json:"alertWebhook,omitempty"`
}

// applyDefaults fills every optional field. It is shared by loadConfig and
// Install so a freshly written config and a config read back behave the same.
func (c *Config) applyDefaults() {
	if c.SchemaVersion == 0 {
		c.SchemaVersion = SchemaVersion
	}
	if c.IntervalSeconds <= 0 {
		c.IntervalSeconds = DefaultIntervalSeconds
	}
	if len(c.Jobs) == 0 {
		c.Jobs = Jobs
	}
	if c.GeodataURL == "" {
		c.GeodataURL = DefaultGeodataURL
	}
	if c.GeodataDir == "" {
		c.GeodataDir = GeodataDirRel
	}
	if c.CertFile == "" {
		c.CertFile = CertDirRel + "/xray.crt"
	}
	if c.CertKeyFile == "" {
		c.CertKeyFile = CertDirRel + "/xray.key"
	}
	if c.CertWebroot == "" {
		c.CertWebroot = "etc/idleleo/conf"
	}
	if c.ACMEDirectory == "" {
		c.ACMEDirectory = ACMEStagingDirectory
	}
}

// validatePaths rejects configuration paths that would escape the selected
// root. Skipping this check used to surface as a confusing empty path such as
// "mkdir : no such file or directory".
func (c Config) validatePaths() error {
	for _, f := range []struct{ name, value string }{
		{"geodataDir", c.GeodataDir},
		{"certFile", c.CertFile},
		{"certKeyFile", c.CertKeyFile},
		{"certWebroot", c.CertWebroot},
	} {
		if _, err := resolve("/", f.value); err != nil {
			return fmt.Errorf("unsafe schedule config path: %s %q", f.name, f.value)
		}
	}
	return nil
}

// JobState is the last recorded result of one job.
type JobState struct {
	LastRun string `json:"lastRun"`
	Result  string `json:"result"`
	Detail  string `json:"detail,omitempty"`
}

// State is the aggregate scheduler state.
type State struct {
	SchemaVersion int                 `json:"schemaVersion"`
	LastRun       string              `json:"lastRun,omitempty"`
	Runs          int                 `json:"runs"`
	Jobs          map[string]JobState `json:"jobs"`
}

// JobResult is one job outcome from a real run.
type JobResult struct {
	Job    string `json:"job"`
	Result string `json:"result"`
	Detail string `json:"detail,omitempty"`
	At     string `json:"at"`
}

// Report is the machine-readable result of `schedule run`.
type Report struct {
	SchemaVersion int         `json:"schemaVersion"`
	Root          string      `json:"root"`
	StartedAt     string      `json:"startedAt"`
	Results       []JobResult `json:"results"`
	// LogWarning records a failure to append the run log. It never changes the
	// exit code: a lost log line is visible but is not a job failure.
	LogWarning string `json:"logWarning,omitempty"`
}

// RunOptions selects the root and an optional job subset.
type RunOptions struct {
	Root string
	Jobs []string
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func resolve(root, rel string) (string, error) {
	clean := filepath.Clean(rel)
	if filepath.IsAbs(rel) || clean == "." || clean == ".." ||
		strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", errors.New("unsafe schedule path")
	}
	return filepath.Join(root, clean), nil
}

func path(root, rel string) string {
	p, _ := resolve(root, rel)
	return p
}

// RequireWriteAccess gates schedule installation exactly like the bridge gate:
// a non-root target must be a marked disposable sandbox; a container real root
// requires the explicit acknowledgement, while a real host root is allowed and
// recorded in the system-write audit log.
func RequireWriteAccess(root string, ack bool) error {
	return host.RequireSystemWrite(root, ack)
}

// requireRunRoot is deliberately weaker than the install gate: the timer
// service runs as root on the real system and must keep working without a
// container acknowledgement. Sandbox roots still require the sandbox marker.
func requireRunRoot(root string) error {
	if root == "/" {
		if os.Geteuid() != 0 {
			return errors.New("root required to run scheduled jobs on the real root")
		}
		return nil
	}
	p, err := host.NewPaths(root)
	if err != nil {
		return err
	}
	return p.RequireSandbox()
}

// LoadConfig exposes the read-only scheduler configuration so a caller that
// must look at the same directory the job writes (the terminal menu's GeoData
// result page) never guesses a path.
func LoadConfig(root string) (Config, error) { return loadConfig(root) }

func loadConfig(root string) (Config, error) {
	var cfg Config
	b, err := os.ReadFile(path(root, ConfigRel))
	if err != nil {
		if os.IsNotExist(err) {
			cfg.applyDefaults()
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return Config{}, fmt.Errorf("schedule config is not valid JSON: %w", err)
	}
	if cfg.SchemaVersion != SchemaVersion {
		return Config{}, fmt.Errorf("schedule config schema %d is not supported", cfg.SchemaVersion)
	}
	cfg.applyDefaults()
	if err := cfg.validatePaths(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// InstallOptions configures `schedule install`.
type InstallOptions struct {
	Root            string
	IntervalSeconds int
	GeodataURL      string

	CertDomain    string
	CertWebroot   string
	CertFile      string
	CertKeyFile   string
	ACMEDirectory string
	ACMEEmail     string
	AlertWebhook  string
	// SkipLegacyCronTakeover leaves retained legacy auto_update/ssl_update
	// lines in place (activation keeps them until the operator opts in).
	SkipLegacyCronTakeover bool
}

// InstallReport confirms what was written and enabled.
type InstallReport struct {
	SchemaVersion     int      `json:"schemaVersion"`
	ConfigPath        string   `json:"configPath"`
	ServicePath       string   `json:"servicePath"`
	TimerPath         string   `json:"timerPath"`
	AlertServicePath  string   `json:"alertServicePath"`
	IntervalSeconds   int      `json:"intervalSeconds"`
	Jobs              []string `json:"jobs"`
	DegradedJobs      []string `json:"degradedJobs"`
	Systemd           string   `json:"systemd"`
	LegacyCronRemoved []string `json:"legacyCronRemoved,omitempty"`
}

// Install writes the schedule config plus the systemd service/timer and starts
// the timer on the real root. It never runs jobs synchronously.
func Install(ctx context.Context, opts InstallOptions) (InstallReport, error) {
	report := InstallReport{SchemaVersion: SchemaVersion, Jobs: Jobs, DegradedJobs: DegradedJobs}
	interval := opts.IntervalSeconds
	if interval <= 0 {
		interval = DefaultIntervalSeconds
	}
	geoURL := opts.GeodataURL
	if geoURL == "" {
		geoURL = DefaultGeodataURL
	}
	alertWebhook := opts.AlertWebhook
	if alertWebhook == "" {
		alertWebhook = AlertWebhookEnvOverride()
	}
	cfg := Config{
		SchemaVersion: SchemaVersion, IntervalSeconds: interval, Jobs: Jobs,
		GeodataURL: geoURL, GeodataDir: GeodataDirRel,
		CertDomain: opts.CertDomain, CertWebroot: opts.CertWebroot,
		CertFile: opts.CertFile, CertKeyFile: opts.CertKeyFile,
		ACMEDirectory: opts.ACMEDirectory, ACMEEmail: opts.ACMEEmail,
		AlertWebhook: alertWebhook,
	}
	cfg.applyDefaults()
	if err := cfg.validatePaths(); err != nil {
		return report, err
	}
	cfgPath := path(opts.Root, ConfigRel)
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return report, err
	}
	if err := writeAtomic(cfgPath, append(b, '\n'), 0o640); err != nil {
		return report, err
	}
	report.ConfigPath = cfgPath
	report.IntervalSeconds = interval

	exec := "/usr/bin/idleleo"
	if opts.Root != "/" {
		exec = filepath.Join(opts.Root, "usr/bin/idleleo")
	}
	service := fmt.Sprintf(`[Unit]
Description=idleleo Go scheduled maintenance (Bridge migration takeover)
After=network-online.target
Wants=network-online.target
OnFailure=idleleo-alert.service

[Service]
Type=oneshot
ExecStart=%s schedule run
`, exec)
	alertUnit := fmt.Sprintf(`[Unit]
Description=idleleo scheduled-job failure alert

[Service]
Type=oneshot
ExecStart=%s schedule alert --job service-failure --detail idleleo-schedule.service_failed
`, exec)
	timer := fmt.Sprintf(`[Unit]
Description=idleleo scheduled maintenance timer

[Timer]
OnActiveSec=%ds
OnUnitActiveSec=%ds
AccuracySec=1s
Persistent=true

[Install]
WantedBy=timers.target
`, interval, interval)
	servicePath := path(opts.Root, UnitRel)
	timerPath := path(opts.Root, TimerRel)
	alertServicePath := path(opts.Root, AlertServiceUnitRel)
	if err := writeAtomic(servicePath, []byte(service), 0o644); err != nil {
		return report, err
	}
	if err := writeAtomic(timerPath, []byte(timer), 0o644); err != nil {
		return report, err
	}
	if err := writeAtomic(alertServicePath, []byte(alertUnit), 0o644); err != nil {
		return report, err
	}
	report.ServicePath, report.TimerPath = servicePath, timerPath
	report.AlertServicePath = alertServicePath
	// Go owns auto-update/cert/geodata now; remove legacy Bash cron lines so
	// they cannot race the managed timer (W03/C10).
	if !opts.SkipLegacyCronTakeover {
		removed, err := takeOverLegacyCron(opts.Root)
		if err != nil {
			return report, err
		}
		report.LegacyCronRemoved = removed
	}

	if opts.Root == "/" {
		if err := systemctl(ctx, "daemon-reload"); err != nil {
			return report, fmt.Errorf("daemon-reload failed: %w", err)
		}
		if err := systemctl(ctx, "enable", "--now", "idleleo-schedule.timer"); err != nil {
			return report, fmt.Errorf("enable timer failed: %w", err)
		}
		report.Systemd = "enabled"
	} else {
		report.Systemd = "sandbox-not-queried"
	}
	return report, nil
}

// Remove stops and removes the units. It is safe to call when nothing was
// installed and returns the list of actions that actually happened.
func Remove(ctx context.Context, root string) ([]string, error) {
	actions := []string{}
	servicePath := path(root, UnitRel)
	timerPath := path(root, TimerRel)
	installed := false
	if _, err := os.Stat(timerPath); err == nil {
		installed = true
	}
	if _, err := os.Stat(servicePath); err == nil {
		installed = true
	}
	if _, err := os.Stat(path(root, AlertServiceUnitRel)); err == nil {
		installed = true
	}
	if root == "/" && installed {
		_ = systemctl(ctx, "disable", "--now", "idleleo-schedule.timer")
		actions = append(actions, "stopped idleleo-schedule.timer")
	}
	for _, p := range []string{servicePath, timerPath, path(root, AlertServiceUnitRel)} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return actions, err
		}
	}
	if root == "/" && installed {
		if err := systemctl(ctx, "daemon-reload"); err != nil {
			return actions, err
		}
		actions = append(actions, "removed schedule units")
	}
	return actions, nil
}

func systemctl(ctx context.Context, args ...string) error {
	res, err := host.Run(ctx, host.ExecSpec{Path: "systemctl", Args: args, Timeout: 20 * time.Second})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl %s failed (exit %d): %s", strings.Join(args, " "), res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// Run executes the selected jobs once and records a timestamped line per job.
func Run(ctx context.Context, opts RunOptions) (Report, error) {
	if err := requireRunRoot(opts.Root); err != nil {
		return Report{SchemaVersion: SchemaVersion}, err
	}
	report := Report{SchemaVersion: SchemaVersion, Root: opts.Root, StartedAt: now(), Results: []JobResult{}}
	recordLog := func(res JobResult) {
		if err := appendLog(opts.Root, res); err != nil && report.LogWarning == "" {
			report.LogWarning = err.Error()
		}
	}
	cfg, err := loadConfig(opts.Root)
	if err != nil {
		return report, err
	}
	selected := opts.Jobs
	if len(selected) == 0 {
		selected = cfg.Jobs
	}
	for _, job := range selected {
		if !isKnownJob(job) {
			return report, fmt.Errorf("unknown scheduled job %q", job)
		}
	}

	lock, err := host.AcquireUpdate(pathsFor(opts.Root).LockFile())
	if err != nil {
		if errors.Is(err, host.ErrLocked) {
			for _, job := range selected {
				res := JobResult{Job: job, Result: "skipped", Detail: "another idleleo update holds the update lock", At: now()}
				report.Results = append(report.Results, res)
				recordLog(res)
			}
			return report, nil
		}
		return report, err
	}
	defer lock.Release()

	for _, job := range selected {
		at := now()
		var res JobResult
		switch job {
		case "auto-update":
			res = autoUpdateJob(ctx, opts.Root, at, lock)
		case "cert-renew":
			res = certRenewJob(ctx, opts.Root, cfg, at)
		case "geodata-refresh":
			res = geodataJob(ctx, opts.Root, cfg, at)
		case "stats-collect":
			res = statsJob(ctx, opts.Root, at)
		}
		report.Results = append(report.Results, res)
		recordLog(res)
	}
	if err := writeState(opts.Root, report.Results); err != nil {
		return report, err
	}
	return report, nil
}

var legacyCronMarkers = []string{"auto_update.sh", "ssl_update.sh", "geo_update.sh", "xray_stats.sh", "traffic_blocker.sh"}

func takeOverLegacyCron(root string) ([]string, error) {
	var removed []string
	for _, rel := range []string{"var/spool/cron/crontabs/root", "var/spool/cron/root"} {
		p := path(root, rel)
		st, err := os.Stat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return removed, err
		}
		if !st.Mode().IsRegular() {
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
			drop := false
			for _, marker := range legacyCronMarkers {
				if strings.Contains(line, marker) {
					drop = true
					break
				}
			}
			if drop {
				changed = true
				removed = append(removed, rel+": "+strings.TrimSpace(line))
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
		if err := writeAtomic(p, []byte(out), 0o600); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func isKnownJob(job string) bool {
	for _, j := range Jobs {
		if j == job {
			return true
		}
	}
	return false
}

func pathsFor(root string) host.Paths {
	p, _ := host.NewPaths(root)
	return p
}

func autoUpdateJob(ctx context.Context, root, at string, lock *host.UpdateLock) JobResult {
	rep := release.AutoUpdate(ctx, root, lock)
	parts := []string{"manager=" + rep.Action + ": " + rep.Detail}
	result := rep.Action
	anyConfigured := rep.Configured
	upgradeFailed := func(detail string) {
		if result == "ok" || result == "degraded" || result == "skipped" {
			result = "failed"
		}
		if detail != "" {
			parts = append(parts, detail)
		}
	}
	ch, chErr := componentupdate.LoadChannel(root)
	if chErr == nil {
		for _, component := range []string{componentupdate.KindXray, componentupdate.KindNginx} {
			url := ch.ManifestURLFor(component)
			if url == "" {
				parts = append(parts, component+"=unconfigured")
				continue
			}
			anyConfigured = true
			manifest, loadErr := componentupdate.LoadManifest(ctx, url)
			if loadErr != nil {
				parts = append(parts, component+"=failed: "+loadErr.Error())
				if !errors.Is(loadErr, componentupdate.ErrComponentMismatch) {
					upgradeFailed("")
					manual := fmt.Sprintf("idleleo update %s --manifest %s", component, url)
					if rec, recErr := RecordComponentFailureWithIdentity(root, component, "", url, "", loadErr.Error(), at, manual); recErr == nil {
						parts = append(parts, component+"-retry="+rec.RetryHint)
					} else {
						parts = append(parts, component+"-failure-record=failed: "+recErr.Error())
					}
				}
				continue
			}
			if manifest.Component != component {
				// Legacy single-URL channel: only the component named by the
				// signed manifest is updated automatically; the other stays on
				// its manual entry (never silently a downgrade/mismatch).
				parts = append(parts, component+"=skipped (manifest is "+manifest.Component+")")
				continue
			}
			if rec, skip := ShouldSkipComponentFailure(root, component, manifest.Version, url, manifest.SHA256); skip {
				parts = append(parts, fmt.Sprintf("%s=skipped: target %s already failed (attempts=%d, manual: %s; %s)",
					component, manifest.Version, rec.Attempts, rec.ManualRetry, rec.RetryHint))
				upgradeFailed("")
				continue
			}
			spec := componentupdate.Spec{Root: root, Component: component, ManifestSource: url}
			if component == componentupdate.KindNginx {
				// Layer-2 rollback target: the channel's advertised known-good
				// build. The versions metadata source follows the channel identity
				// (B-R2); an unset channel source keeps the production default
				// endpoints. When metadata cannot be read the degradation is made
				// explicit in the report instead of silently skipping layer 2.
				versionsOpts := nginxVersionsOptions(ch)
				versions, verr := fetchNginxVersions(ctx, versionsOpts)
				if verr == nil {
					spec.TestedVersion = versions.NginxBuildTestedVersion
				} else {
					parts = append(parts, "nginx-layer2=skipped: versions metadata unavailable ("+verr.Error()+")")
				}
			}
			crep, applyErr := componentupdate.ApplyWithLock(ctx, spec, lock)
			if applyErr != nil {
				if errors.Is(applyErr, componentupdate.ErrDowngrade) {
					parts = append(parts, component+"=skipped: "+applyErr.Error())
				} else {
					parts = append(parts, component+"=failed: "+applyErr.Error())
					upgradeFailed("")
					manual := fmt.Sprintf("idleleo update %s --manifest %s", component, url)
					if rec, recErr := RecordComponentFailureWithIdentity(root, component, manifest.Version, url, manifest.SHA256, applyErr.Error(), at, manual); recErr == nil {
						parts = append(parts, fmt.Sprintf("%s-retry=%s (attempts=%d, manual: %s)", component, rec.RetryHint, rec.Attempts, manual))
					} else {
						parts = append(parts, component+"-failure-record=failed: "+recErr.Error())
					}
				}
				continue
			}
			if clearErr := ClearComponentFailure(root, component); clearErr == nil {
				parts = append(parts, component+"="+crep.Action+" "+crep.PreviousVersion+"->"+crep.NewVersion)
			} else {
				parts = append(parts, component+"="+crep.Action+" "+crep.PreviousVersion+"->"+crep.NewVersion+" (failure-record clear failed: "+clearErr.Error()+")")
			}
		}
	} else if !errors.Is(chErr, componentupdate.ErrChannelNotConfigured) {
		parts = append(parts, "components=failed: "+chErr.Error())
		upgradeFailed("")
	}
	if !anyConfigured && result != "failed" {
		result = "degraded"
		parts = append(parts, "no Go or component release channel configured; automatic Go/Xray/Nginx updates are disabled (explicit product degradation)")
	} else if anyConfigured && result == "degraded" {
		result = "ok"
	}
	return JobResult{Job: "auto-update", Result: result, At: at, Detail: strings.Join(parts, "; ")}
}

// certObservation is the external-renewal contract: the certificate file that
// currently expires soonest, its DER fingerprint, and any private-key file
// whose mode is world-accessible.
type certObservation struct {
	NotAfter    time.Time
	Name        string
	Path        string
	Fingerprint string
	InsecureKey []string
}

func scanCert(dir string) (certObservation, error) {
	var obs certObservation
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi == nil || fi.IsDir() {
			return nil
		}
		base := strings.ToLower(filepath.Base(p))
		if strings.Contains(base, "privkey") || strings.HasSuffix(base, ".key") {
			if fi.Mode().Perm()&0o004 != 0 {
				obs.InsecureKey = append(obs.InsecureKey, fmt.Sprintf("%s mode %04o is world-readable", p, fi.Mode().Perm()))
			}
			return nil
		}
		if !strings.HasSuffix(base, ".pem") && !strings.HasSuffix(base, ".crt") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for {
			var block *pem.Block
			block, b = pem.Decode(b)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			if obs.NotAfter.IsZero() || cert.NotAfter.Before(obs.NotAfter) {
				obs.NotAfter = cert.NotAfter
				obs.Name = filepath.Base(p)
				obs.Path = p
				obs.Fingerprint = hashRaw(cert.Raw)
			}
		}
		return nil
	})
	return obs, err
}

func hashRaw(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// observeCert prefers the configured pair, so a certificate stored outside
// etc/idleleo/cert is still observed after an in-place edit. The directory
// scan stays as the fallback for installs that never set a path.
func observeCert(root string, cfg Config) (certObservation, error) {
	if cfg.CertFile != "" {
		if obs, ok := scanCertFile(root, cfg.CertFile, cfg.CertKeyFile); ok {
			return obs, nil
		}
	}
	return scanCert(path(root, CertDirRel))
}

// scanCertFile observes exactly the configured certificate and key. It
// reports ok=false when the pair is missing so the caller can fall back.
func scanCertFile(root, certRel, keyRel string) (certObservation, bool) {
	var obs certObservation
	p, err := resolve(root, certRel)
	if err != nil {
		return obs, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return obs, false
	}
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if obs.NotAfter.IsZero() || cert.NotAfter.Before(obs.NotAfter) {
			obs.NotAfter = cert.NotAfter
			obs.Name = filepath.Base(p)
			obs.Path = p
			obs.Fingerprint = hashRaw(cert.Raw)
		}
	}
	if obs.NotAfter.IsZero() {
		return obs, false
	}
	if keyRel != "" {
		if kp, err := resolve(root, keyRel); err == nil {
			if fi, err := os.Stat(kp); err == nil && fi.Mode().Perm()&0o004 != 0 {
				obs.InsecureKey = append(obs.InsecureKey, fmt.Sprintf("%s mode %04o is world-readable", kp, fi.Mode().Perm()))
			}
		}
	}
	return obs, true
}

// SetCertTarget points the cert-renew job at a new domain/pair after an
// in-place edit. It never issues or renews anything. It returns false when no
// schedule config exists (nothing to keep in sync). Paths outside the install
// root cannot be expressed in jobs.json and are reported instead of written.
func SetCertTarget(root, domain, certFile, keyFile string) (bool, []string, error) {
	cfgPath := path(root, ConfigRel)
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil, nil
		}
		return false, nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return false, nil, fmt.Errorf("schedule config is not valid JSON: %w", err)
	}
	warnings := []string{}
	set := func(field, src string) {
		if src == "" {
			return
		}
		rel, err := relToRoot(root, src)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("schedule %s not updated: %v", field, err))
			return
		}
		raw[field] = rel
	}
	if domain != "" {
		raw["certDomain"] = domain
	}
	set("certFile", certFile)
	set("certKeyFile", keyFile)
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return false, warnings, err
	}
	out = append(out, '\n')
	info, err := os.Stat(cfgPath)
	if err != nil {
		return false, warnings, err
	}
	if err := writeAtomic(cfgPath, out, info.Mode().Perm()); err != nil {
		return false, warnings, err
	}
	return true, warnings, nil
}

// relToRoot converts a host path used by Nginx into the root-relative form
// every schedule path uses. A path outside root has no valid representation
// and is refused rather than stored as "../..".
func relToRoot(root, p string) (string, error) {
	if !filepath.IsAbs(p) {
		if _, err := resolve(root, p); err != nil {
			return "", err
		}
		return filepath.ToSlash(filepath.Clean(p)), nil
	}
	rel := ""
	if filepath.Clean(root) == string(filepath.Separator) {
		rel = strings.TrimPrefix(filepath.Clean(p), string(filepath.Separator))
	} else {
		r, err := filepath.Rel(root, p)
		if err != nil {
			return "", err
		}
		rel = r
	}
	if _, err := resolve(root, rel); err != nil {
		return "", fmt.Errorf("%s is outside the install root %s", p, root)
	}
	return filepath.ToSlash(filepath.Clean(rel)), nil
}

// certState records the last fingerprint that was actually reloaded. Without
// it a renewal job cannot tell "nothing changed" from "someone renewed the
// certificate", and would either never reload or restart on every tick.
type certState struct {
	SchemaVersion int    `json:"schemaVersion"`
	Fingerprint   string `json:"fingerprint"`
	File          string `json:"file"`
	NotAfter      string `json:"notAfter"`
	ReloadedAt    string `json:"reloadedAt,omitempty"`
}

const CertStateRel = "var/lib/idleleo/schedule/cert.json"

func loadCertState(root string) certState {
	var st certState
	if b, err := os.ReadFile(path(root, CertStateRel)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func saveCertState(root string, obs certObservation, at string) error {
	st := certState{
		SchemaVersion: SchemaVersion, Fingerprint: obs.Fingerprint, File: obs.Name,
		NotAfter: obs.NotAfter.UTC().Format(time.RFC3339), ReloadedAt: at,
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path(root, CertStateRel), append(b, '\n'), 0o640)
}

// renewCertificate and reloadServices are package variables so tests can prove
// that the in-window branch really drives ACME and reload instead of merely
// reporting "ok".
var (
	renewCertificate = acme.Renew
	reloadServices   = reloadForCert
	// fetchNginxVersions resolves the layer-2 known-good build metadata. It is
	// a seam so tests can prove the automatic-update path forwards the channel
	// versions source without touching the network.
	fetchNginxVersions = nginx.FetchVersions
)

// nginxVersionsOptions forwards the channel's versions metadata source to the
// Nginx build resolver (B-R2). An empty channel source leaves the production
// default endpoints in place.
func nginxVersionsOptions(ch componentupdate.Channel) nginx.Options {
	opts := nginx.Options{}
	if versionsURL := ch.VersionsURLFor(componentupdate.KindNginx); versionsURL != "" {
		opts.VersionsURLs = []string{versionsURL}
	}
	return opts
}

// certFailure records a durable alert and returns the failed job result. A
// persistence failure never downgrades the result, but it is appended to the
// detail so `schedule run` output carries the loss instead of hiding it.
func certFailure(ctx context.Context, root string, cfg Config, at, detail string) JobResult {
	if _, err := WriteAlert(ctx, root, cfg, "cert-renew", "failed", detail, at); err != nil {
		detail += "; alert not persisted: " + err.Error()
	}
	return JobResult{Job: "cert-renew", Result: "failed", At: at, Detail: detail}
}

func certRenewJob(ctx context.Context, root string, cfg Config, at string) JobResult {
	obs, err := observeCert(root, cfg)
	switch {
	case err != nil && !os.IsNotExist(err):
		return certFailure(ctx, root, cfg, at, err.Error())
	case obs.NotAfter.IsZero():
		return JobResult{Job: "cert-renew", Result: "skipped", At: at, Detail: "no certificate files to monitor"}
	}
	last := loadCertState(root)
	changed := last.Fingerprint != "" && last.Fingerprint != obs.Fingerprint
	baseline := last.Fingerprint == ""
	days := int(time.Until(obs.NotAfter).Hours() / 24)

	if (changed || baseline) && len(obs.InsecureKey) > 0 && root == "/" {
		return certFailure(ctx, root, cfg, at,
			"refusing to reload a certificate whose private key is world-readable: "+strings.Join(obs.InsecureKey, "; "))
	}

	// A user-supplied certificate is renewed by whatever issued it. Keep
	// watching for manual replacement so services still reload, but never
	// overwrite it with a native ACME order.
	if acme.IsUserManaged(path(root, cfg.CertFile)) {
		reload := ""
		if root == "/" && changed {
			var rerr error
			reload, rerr = reloadServices(ctx, root)
			if rerr != nil {
				return certFailure(ctx, root, cfg, at, "user-managed certificate changed; "+rerr.Error())
			}
		}
		detail := fmt.Sprintf("%s is user-managed (sha256=%s); renewal is external", obs.Name, short(obs.Fingerprint))
		if reload != "" {
			detail += "; " + reload
		}
		detail += fmt.Sprintf("; expires in %d days", days)
		if err := saveCertState(root, obs, at); err != nil {
			detail += "; state: " + err.Error()
		}
		if err := ClearAlert(root, "cert-renew"); err != nil {
			detail += "; alert not cleared: " + err.Error()
		}
		return JobResult{Job: "cert-renew", Result: "ok", At: at, Detail: detail}
	}

	// Inside the renewal window the scheduler must renew, not just report.
	if time.Until(obs.NotAfter) < CertRenewWindow {
		if cfg.CertDomain == "" {
			return certFailure(ctx, root, cfg, at, fmt.Sprintf(
				"%s expires in %d days; certDomain is not configured; run 'idleleo schedule install --cert-domain <domain>'",
				obs.Name, days))
		}
		// Account state lives beside the certificate tree, never inside it:
		// <base>/etc/idleleo/acme for <base>/etc/idleleo/cert/xray.crt.
		acmeDir := filepath.Dir(filepath.Dir(cfg.CertFile))
		spec := acme.Config{
			DirectoryURL:   cfg.ACMEDirectory,
			Email:          cfg.ACMEEmail,
			Domain:         cfg.CertDomain,
			Webroot:        path(root, cfg.CertWebroot),
			CertFile:       path(root, cfg.CertFile),
			KeyFile:        path(root, cfg.CertKeyFile),
			AccountKeyFile: path(root, filepath.ToSlash(filepath.Join(acmeDir, "acme", "account.key"))),
			StateFile:      path(root, filepath.ToSlash(filepath.Join(acmeDir, "acme", "account.json"))),
			RenewBefore:    CertRenewWindow,
			CertGroup:      managedCertGroup(path(root, cfg.CertFile)),
		}
		reloadDetail := ""
		spec.ReloadFunc = func(reloadCtx context.Context) error {
			var reloadErr error
			reloadDetail, reloadErr = reloadServices(reloadCtx, root)
			return reloadErr
		}
		res, rerr := renewCertificate(ctx, spec)
		if rerr != nil {
			return certFailure(ctx, root, cfg, at, fmt.Sprintf(
				"%s expires in %d days; renewal failed: %v", obs.Name, days, rerr))
		}
		if res.Skipped {
			return certFailure(ctx, root, cfg, at, fmt.Sprintf(
				"%s expires in %d days; renewal was skipped: %s", obs.Name, days, res.Reason))
		}
		renewed, serr := observeCert(root, cfg)
		if serr != nil || renewed.NotAfter.IsZero() {
			return certFailure(ctx, root, cfg, at,
				"renewal completed but no readable certificate was produced")
		}
		if err := saveCertState(root, renewed, at); err != nil {
			return certFailure(ctx, root, cfg, at, "renewal succeeded but state could not be saved: "+err.Error())
		}
		detail := fmt.Sprintf(
			"%s renewed (sha256=%s); %s; expires in %d days",
			renewed.Name, short(renewed.Fingerprint), reloadDetail, int(time.Until(renewed.NotAfter).Hours()/24))
		if err := ClearAlert(root, "cert-renew"); err != nil {
			detail += "; alert not cleared: " + err.Error()
		}
		return JobResult{Job: "cert-renew", Result: "ok", At: at, Detail: detail}
	}

	detail := obs.Name
	reload := ""
	// A missing state is a baseline, not a renewal: the first observation must
	// never restart services that were healthy before the cron takeover.
	if root == "/" && changed {
		reload, err = reloadServices(ctx, root)
		if err != nil {
			return certFailure(ctx, root, cfg, at, detail+"; "+err.Error())
		}
	}
	switch {
	case changed:
		detail += fmt.Sprintf(" changed (sha256=%s); %s; expires in %d days", short(obs.Fingerprint), reload, days)
	case baseline:
		detail += fmt.Sprintf(" baseline recorded (sha256=%s); no restart; expires in %d days", short(obs.Fingerprint), days)
	default:
		detail += fmt.Sprintf(" unchanged; expires in %d days; no restart", days)
	}
	if err := saveCertState(root, obs, at); err != nil {
		return certFailure(ctx, root, cfg, at, detail+"; state: "+err.Error())
	}
	if err := ClearAlert(root, "cert-renew"); err != nil {
		detail += "; alert not cleared: " + err.Error()
	}
	return JobResult{Job: "cert-renew", Result: "ok", At: at, Detail: detail}
}

// reloadForCert restarts Xray and reloads Nginx only when the certificate
// fingerprint changed. A stopped service is left stopped.
func reloadForCert(ctx context.Context, root string) (string, error) {
	if root != "/" {
		return "sandbox root, no service reload", nil
	}
	actions := []string{}
	for _, svc := range []struct{ unit, verb string }{{"xray", "restart"}, {"nginx", "reload"}} {
		res, err := host.Run(ctx, host.ExecSpec{Path: "systemctl", Args: []string{"is-active", svc.unit}, Timeout: 10 * time.Second})
		if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "active" {
			actions = append(actions, svc.unit+" inactive, no "+svc.verb)
			continue
		}
		res, err = host.Run(ctx, host.ExecSpec{Path: "systemctl", Args: []string{svc.verb, svc.unit}, Timeout: 60 * time.Second})
		if err != nil {
			return strings.Join(actions, ", "), err
		}
		if res.ExitCode != 0 {
			return strings.Join(actions, ", "), fmt.Errorf("systemctl %s %s exit %d: %s", svc.verb, svc.unit, res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		actions = append(actions, svc.unit+" "+svc.verb+"ed")
	}
	return strings.Join(actions, ", "), nil
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// managedCertGroup returns the nginx worker group when this host uses the
// layered certificate permission model, and empty for a pure Xray install or a
// certificate stored outside the managed directory.
func managedCertGroup(certFile string) string {
	if filepath.Clean(filepath.Dir(certFile)) != acme.ManagedCertDir {
		return ""
	}
	const group = "idleleo-nginx"
	if _, err := user.LookupGroup(group); err != nil {
		return ""
	}
	return group
}

type previousFile struct {
	data   []byte
	mode   os.FileMode
	exists bool
}

func snapshotFile(path string) previousFile {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return previousFile{}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return previousFile{}
	}
	return previousFile{data: raw, mode: info.Mode().Perm(), exists: true}
}

// geodataServiceManaged/geodataServiceRun are seams so the real-root
// restart/rollback branch can be exercised against a disposable root without
// touching a live systemd.
var (
	geodataServiceManaged = func(root string) bool { return root == "/" }
	geodataServiceRun     = host.Run
)

// geodataMatchesCurrent mirrors Bash geo_update.sh's version+checksum compare:
// when the recorded tag and both installed payloads already match the pinned
// release bytes, refresh is a no-op and must not rewrite assets or restart Xray.
func geodataMatchesCurrent(root, geodataDir, version string, payloads map[string][]byte) bool {
	raw, err := os.ReadFile(path(root, geodata.VersionRel))
	if err != nil {
		return false
	}
	var doc struct {
		Versions map[string]string `json:"geo_versions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	for _, asset := range geodata.Assets {
		if doc.Versions[asset] != version {
			return false
		}
		existing, err := os.ReadFile(filepath.Join(path(root, geodataDir), asset))
		if err != nil || !bytes.Equal(existing, payloads[asset]) {
			return false
		}
	}
	return true
}

func geodataJob(ctx context.Context, root string, cfg Config, at string) JobResult {
	detailPrefix := ""
	if migrated, changed, err := geodata.MigrateLegacyDir(root); err != nil {
		return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: "legacy GeoData migration failed: " + err.Error()}
	} else if changed {
		detailPrefix = migrated + "; "
	}
	version, err := geodata.ResolveVersion(ctx, cfg.GeodataURL)
	if err != nil {
		return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: err.Error()}
	}
	// The downloader verifies the release .sha256sum before anything is
	// written, so a truncated or tampered asset keeps the previous file.
	payloads, err := geodata.Fetch(ctx, cfg.GeodataURL)
	if err != nil {
		return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: err.Error()}
	}
	if geodataMatchesCurrent(root, cfg.GeodataDir, version, payloads) {
		return JobResult{
			Job: "geodata-refresh", Result: "ok", At: at,
			Detail: fmt.Sprintf("%sgeoip.dat=%d bytes geosite.dat=%d bytes version=%s; all GeoData files are current and match release checksums",
				detailPrefix, len(payloads["geoip.dat"]), len(payloads["geosite.dat"]), version),
		}
	}
	dir := path(root, cfg.GeodataDir)
	stage, err := os.MkdirTemp("", "idleo-geodata-stage-")
	if err != nil {
		return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: err.Error()}
	}
	defer os.RemoveAll(stage)
	for _, asset := range geodata.Assets {
		if err := os.WriteFile(filepath.Join(stage, asset), payloads[asset], 0o644); err != nil {
			return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: err.Error()}
		}
	}
	_, validationDetail, err := geodata.ValidateStaged(ctx, root, stage, path(root, RuntimeRel))
	if err != nil {
		return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: err.Error()}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: err.Error()}
	}
	// Keep the previous payloads so a failed commit, metadata write or service
	// reload restores byte-identical assets instead of leaving half-updated state.
	previous := map[string]previousFile{}
	versionPath := path(root, geodata.VersionRel)
	manifestPath := path(root, geodata.AssetManifestRel)
	previous[versionPath] = snapshotFile(versionPath)
	previous[manifestPath] = snapshotFile(manifestPath)
	for _, asset := range geodata.Assets {
		previous[filepath.Join(dir, asset)] = snapshotFile(filepath.Join(dir, asset))
	}
	restore := func() error {
		var firstErr error
		for name, snap := range previous {
			var restoreErr error
			if snap.exists {
				restoreErr = writeAtomic(name, snap.data, snap.mode)
			} else if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
				restoreErr = err
			}
			if restoreErr != nil && firstErr == nil {
				firstErr = fmt.Errorf("restore %s: %w", filepath.Base(name), restoreErr)
			}
		}
		return firstErr
	}
	for _, asset := range geodata.Assets {
		if err := writeAtomic(filepath.Join(dir, asset), payloads[asset], 0o644); err != nil {
			detail := err.Error()
			if rollbackErr := restore(); rollbackErr != nil {
				detail += "; rollback failed: " + rollbackErr.Error()
			}
			return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: detail}
		}
	}
	if _, err := geodata.WriteVersionMetadata(root, version); err != nil {
		detail := err.Error()
		if rollbackErr := restore(); rollbackErr != nil {
			detail += "; rollback failed: " + rollbackErr.Error()
		}
		return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: detail}
	}
	if err := geodata.WriteAssetManifest(root, version); err != nil {
		detail := err.Error()
		if rollbackErr := restore(); rollbackErr != nil {
			detail += "; rollback failed: " + rollbackErr.Error()
		}
		return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: detail}
	}
	_, _ = geodata.RemoveLegacyCronLines(root)
	_ = geodata.ResetFailureMarker(root)
	detail := fmt.Sprintf("%sgeoip.dat=%d bytes geosite.dat=%d bytes version=%s", detailPrefix, len(payloads["geoip.dat"]), len(payloads["geosite.dat"]), version)
	if validationDetail != "" {
		detail += "; " + validationDetail
	}
	if geodataServiceManaged(root) {
		state := "unknown"
		if res, err := geodataServiceRun(ctx, host.ExecSpec{Path: "systemctl", Args: []string{"is-active", "xray"}, Timeout: 10 * time.Second}); err == nil && res.ExitCode == 0 {
			state = strings.TrimSpace(res.Stdout)
		}
		if state == "active" {
			restartErr := func() error {
				res, err := geodataServiceRun(ctx, host.ExecSpec{Path: "systemctl", Args: []string{"restart", "xray"}, Timeout: 30 * time.Second})
				if err != nil {
					return err
				}
				if res.ExitCode != 0 {
					return fmt.Errorf("systemctl restart xray failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
				}
				return nil
			}()
			if restartErr == nil {
				res, err := geodataServiceRun(ctx, host.ExecSpec{Path: "systemctl", Args: []string{"is-active", "xray"}, Timeout: 10 * time.Second})
				if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "active" {
					restartErr = fmt.Errorf("xray did not become active after GeoData refresh")
				}
			}
			if restartErr != nil {
				msg := detail + "; " + restartErr.Error()
				if rollbackErr := restore(); rollbackErr != nil {
					msg += "; rollback failed: " + rollbackErr.Error()
				} else {
					msg += "; previous GeoData generation restored"
					// Best effort: bring the restored generation back up.
					if res, err := geodataServiceRun(ctx, host.ExecSpec{Path: "systemctl", Args: []string{"restart", "xray"}, Timeout: 30 * time.Second}); err == nil && res.ExitCode == 0 {
						msg += "; restored xray restarted"
					}
				}
				return JobResult{Job: "geodata-refresh", Result: "failed", At: at, Detail: msg}
			}
			detail += "; xray restarted"
		} else {
			detail += "; xray not active, no reload"
		}
	} else {
		detail += "; sandbox root, no service reload"
	}
	return JobResult{Job: "geodata-refresh", Result: "ok", At: at, Detail: detail}
}

func statsJob(ctx context.Context, root, at string) JobResult {
	cfgPath := path(root, RuntimeRel)
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return JobResult{Job: "stats-collect", Result: "skipped", At: at, Detail: "no runtime config (relay role has no Xray stats)"}
		}
		return JobResult{Job: "stats-collect", Result: "failed", At: at, Detail: err.Error()}
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return JobResult{Job: "stats-collect", Result: "failed", At: at, Detail: "runtime config is not valid JSON"}
	}
	server := apiListen(doc)
	if server == "" {
		return JobResult{Job: "stats-collect", Result: "skipped", At: at, Detail: "stats/api.listen is not configured"}
	}
	// geodata-refresh restarts Xray in the same run, so the API can still be
	// binding right after the restart. Retry briefly instead of recording a
	// spurious failure.
	var res host.ExecResult
	for attempt := 0; attempt < 3; attempt++ {
		res, err = host.Run(ctx, host.ExecSpec{
			Path:    "xray",
			Args:    []string{"api", "statsquery", "--server=" + server, "-pattern", "inbound>>>", "-reset=false"},
			Timeout: 30 * time.Second,
		})
		if err == nil && res.ExitCode == 0 {
			break
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
		}
	}
	if err != nil {
		return JobResult{Job: "stats-collect", Result: "failed", At: at, Detail: err.Error()}
	}
	if res.ExitCode != 0 {
		return JobResult{Job: "stats-collect", Result: "failed", At: at, Detail: "statsquery exit " + fmt.Sprint(res.ExitCode) + ": " + strings.TrimSpace(res.Stderr)}
	}
	if err := writeAtomic(path(root, StatsRel), []byte(res.Stdout), 0o640); err != nil {
		return JobResult{Job: "stats-collect", Result: "failed", At: at, Detail: err.Error()}
	}
	return JobResult{Job: "stats-collect", Result: "ok", At: at, Detail: fmt.Sprintf("server=%s bytes=%d", server, len(res.Stdout))}
}

func apiListen(doc map[string]any) string {
	api, _ := doc["api"].(map[string]any)
	switch v := api["listen"].(type) {
	case string:
		return v
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				return s
			}
		}
	}
	return ""
}

func appendLog(root string, res JobResult) error {
	line := fmt.Sprintf("%s job=%s result=%s detail=%s\n", res.At, res.Job, res.Result, oneLine(res.Detail))
	return appendLine(path(root, LogRel), line)
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" {
		return "-"
	}
	return s
}

func writeState(root string, results []JobResult) error {
	p := path(root, StateRel)
	st := State{SchemaVersion: SchemaVersion, Jobs: map[string]JobState{}}
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &st)
		if st.Jobs == nil {
			st.Jobs = map[string]JobState{}
		}
	}
	st.SchemaVersion = SchemaVersion
	st.Runs++
	st.LastRun = now()
	for _, res := range results {
		st.Jobs[res.Job] = JobState{LastRun: res.At, Result: res.Result, Detail: res.Detail}
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(p, append(b, '\n'), 0o640)
}

// StatusReport is the read-only scheduler view.
type StatusReport struct {
	SchemaVersion               int                `json:"schemaVersion"`
	Installed                   bool               `json:"installed"`
	IntervalSeconds             int                `json:"intervalSeconds"`
	Jobs                        []string           `json:"jobs"`
	DegradedJobs                []string           `json:"degradedJobs"`
	UnitPath                    string             `json:"unitPath"`
	TimerPath                   string             `json:"timerPath"`
	Timer                       string             `json:"timer"`
	ReleaseChannel              bool               `json:"releaseChannelConfigured"`
	State                       State              `json:"state"`
	Alerts                      []Alert            `json:"alerts,omitempty"`
	ComponentFailures           []ComponentFailure `json:"componentFailures,omitempty"`
	ComponentFailuresUnreadable bool               `json:"componentFailuresUnreadable,omitempty"`
	ComponentFailuresError      string             `json:"componentFailuresError,omitempty"`
	// AlertsUnreadable distinguishes "no alerts" from "alerts could not be
	// read". Both used to print nothing, so a lost alert was invisible.
	AlertsUnreadable bool   `json:"alertsUnreadable,omitempty"`
	AlertsError      string `json:"alertsError,omitempty"`
	LastLogLine      string `json:"lastLogLine,omitempty"`
	// Certificate renewal scheduler inventory (legacy acme.sh/ssl_update cron,
	// native job, timers) and the post-issuance assertion outcome.
	CertRenewalEntries   []string `json:"certRenewalEntries,omitempty"`
	CertRenewalWarnings  []string `json:"certRenewalWarnings,omitempty"`
	CertRenewalAssertErr string   `json:"certRenewalAssertError,omitempty"`
}

// alertErrText renders an alerts read failure for the report. It returns "" so
// the healthy path keeps its existing JSON and text output byte-for-byte.
func alertErrText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Status reads the units, config and state without writing.
func Status(ctx context.Context, root string) (StatusReport, error) {
	// Alerts are loaded before anything that can fail so `idleleo status` still
	// surfaces a failed renewal even when metadata or config is unreadable.
	alerts, alertsErr := Alerts(root)
	componentFailures, componentFailuresErr := ComponentFailures(root)
	cfg, err := loadConfig(root)
	if err != nil {
		return StatusReport{SchemaVersion: SchemaVersion, Alerts: alerts, AlertsUnreadable: alertsErr != nil, AlertsError: alertErrText(alertsErr), ComponentFailures: componentFailures, ComponentFailuresUnreadable: componentFailuresErr != nil, ComponentFailuresError: alertErrText(componentFailuresErr)}, err
	}
	report := StatusReport{
		SchemaVersion: SchemaVersion, IntervalSeconds: cfg.IntervalSeconds,
		Jobs: cfg.Jobs, DegradedJobs: DegradedJobs, Alerts: alerts,
		ComponentFailures: componentFailures, ComponentFailuresUnreadable: componentFailuresErr != nil, ComponentFailuresError: alertErrText(componentFailuresErr),
		AlertsUnreadable: alertsErr != nil, AlertsError: alertErrText(alertsErr),
		UnitPath: path(root, UnitRel), TimerPath: path(root, TimerRel),
		Timer: "not-installed", State: State{SchemaVersion: SchemaVersion, Jobs: map[string]JobState{}},
	}
	if ch, err := release.LoadChannel(root); err == nil && ch.ManifestURL != "" {
		report.ReleaseChannel = true
	}
	fi, err := os.Stat(report.TimerPath)
	if err == nil && fi.Mode().IsRegular() {
		report.Installed = true
		report.Timer = "installed"
	}
	if report.Installed && root == "/" {
		res, err := host.Run(ctx, host.ExecSpec{Path: "systemctl", Args: []string{"is-active", "idleleo-schedule.timer"}, Timeout: 10 * time.Second})
		if err == nil {
			report.Timer = strings.TrimSpace(res.Stdout)
			if res.ExitCode != 0 && report.Timer == "" {
				report.Timer = fmt.Sprintf("exit-%d", res.ExitCode)
			}
		}
	}
	if b, err := os.ReadFile(path(root, StateRel)); err == nil {
		_ = json.Unmarshal(b, &report.State)
		if report.State.Jobs == nil {
			report.State.Jobs = map[string]JobState{}
		}
	}
	if b, err := os.ReadFile(path(root, LogRel)); err == nil {
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		if len(lines) > 0 && lines[0] != "" {
			report.LastLogLine = lines[len(lines)-1]
		}
	}
	report.CertRenewalEntries = CertRenewalSchedulerEntries(root)
	if assertion, err := AssertCertRenewalScheduler(root); err != nil {
		report.CertRenewalAssertErr = err.Error()
		report.CertRenewalWarnings = append(report.CertRenewalWarnings, assertion.Warnings...)
	} else {
		report.CertRenewalWarnings = append(report.CertRenewalWarnings, assertion.Warnings...)
	}
	return report, nil
}

// SummaryLines renders a compact status for the CLI.
func (r StatusReport) SummaryLines() []string {
	out := []string{}
	if r.AlertsUnreadable {
		out = append(out, "alerts=unreadable "+r.AlertsError)
	}
	for _, a := range r.Alerts {
		out = append(out, fmt.Sprintf("alert=%s result=%s at=%s %s", a.Job, a.Result, a.At, a.Detail))
	}
	if r.ComponentFailuresUnreadable {
		out = append(out, "component-failures=unreadable "+r.ComponentFailuresError)
	}
	for _, f := range r.ComponentFailures {
		out = append(out, fmt.Sprintf("component-failure=%s version=%s at=%s attempts=%d error=%s hint=%s manual=%s",
			f.Component, f.Version, f.FailedAt, f.Attempts, f.Error, f.RetryHint, f.ManualRetry))
	}
	out = append(out,
		fmt.Sprintf("installed=%t interval=%ds timer=%s releaseChannel=%t", r.Installed, r.IntervalSeconds, r.Timer, r.ReleaseChannel),
		"jobs="+strings.Join(r.Jobs, ","),
	)
	for _, d := range r.DegradedJobs {
		out = append(out, "degraded="+d)
	}
	names := make([]string, 0, len(r.State.Jobs))
	for name := range r.State.Jobs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		js := r.State.Jobs[name]
		out = append(out, fmt.Sprintf("last[%s]=%s at %s %s", name, js.Result, js.LastRun, js.Detail))
	}
	if r.LastLogLine != "" {
		out = append(out, "log="+r.LastLogLine)
	}
	if len(r.CertRenewalEntries) == 0 {
		out = append(out, "certRenewalSchedulers=none")
	} else {
		for _, entry := range r.CertRenewalEntries {
			out = append(out, "certRenewalScheduler="+entry)
		}
	}
	if r.CertRenewalAssertErr != "" {
		out = append(out, "certRenewalAssert=failed "+r.CertRenewalAssertErr)
	} else {
		out = append(out, "certRenewalAssert=ok")
	}
	for _, w := range r.CertRenewalWarnings {
		out = append(out, "certRenewalWarning="+w)
	}
	return out
}

func appendLine(p, line string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeAtomic(p string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".tmp.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	// Remove the temp file on every failure path; after a successful rename
	// this is a harmless ENOENT.
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	return syncDir(filepath.Dir(p))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// CertRenewalAssertion is the result of the post-issuance renewal-scheduler
// check mirrored from Bash assert_cert_renewal_scheduler.
type CertRenewalAssertion struct {
	Entries  []string `json:"entries"`
	Warnings []string `json:"warnings,omitempty"`
}

// CertRenewalSchedulerEntries lists schedulers that can renew the certificate:
// the native idleleo schedule job, legacy ssl_update/acme.sh cron lines and
// active acme.sh/idleleo schedule timers under the managed root.
func CertRenewalSchedulerEntries(root string) []string {
	entries := []string{}
	if _, statErr := os.Stat(path(root, ConfigRel)); statErr == nil {
		if cfg, err := LoadConfig(root); err == nil {
			for _, job := range cfg.Jobs {
				if job == "cert-renew" {
					entries = append(entries, "idleleo-schedule: configured (30-day window)")
					break
				}
			}
		}
	}
	cronPaths := []string{filepath.Join(root, "var/spool/cron/crontabs/root")}
	if matches, _ := filepath.Glob(filepath.Join(root, "etc/cron.d/*")); len(matches) > 0 {
		cronPaths = append(cronPaths, matches...)
	}
	for _, cronPath := range cronPaths {
		raw, err := os.ReadFile(cronPath)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			switch {
			case strings.Contains(line, "acme.sh") && strings.Contains(line, "--cron"):
				entries = append(entries, "acme.sh: "+cronPath)
			case strings.Contains(line, "ssl_update.sh") || strings.Contains(line, "ssl_update_file"):
				entries = append(entries, "ssl_update: "+cronPath)
			case strings.Contains(line, "xray cert renew"):
				entries = append(entries, "ssl_update: "+cronPath)
			}
		}
	}
	return entries
}

// AssertCertRenewalScheduler mirrors Bash's post-issuance assertion: zero
// renewable schedulers is a hard error, more than one is a warning and a legacy
// ssl_update/acme.sh scheduler must actually renew within the 30-day window.
func AssertCertRenewalScheduler(root string) (CertRenewalAssertion, error) {
	rep := CertRenewalAssertion{Entries: CertRenewalSchedulerEntries(root)}
	if len(rep.Entries) == 0 {
		return rep, fmt.Errorf("certificate renewal assertion failed: no renewal scheduler was found. Step: post-issuance renewal check. Cause: no idleleo cert-renew schedule or legacy acme.sh/ssl_update cron exists. Impact: the issued certificate may expire without renewal. Rollback: not applicable (the certificate was issued). Next step: run 'idleleo xray cert auto-update --domain <domain>' or configure acme.sh --cron")
	}
	if len(rep.Entries) > 1 {
		rep.Warnings = append(rep.Warnings, "certificate renewal assertion: multiple renewal schedulers exist; review and remove duplicates")
		return rep, nil
	}
	entry := rep.Entries[0]
	if err := checkLegacyRenewalDays(root); err != nil {
		return rep, err
	}
	if strings.HasPrefix(entry, "ssl_update: ") {
		cronPath := strings.TrimPrefix(entry, "ssl_update: ")
		raw, err := os.ReadFile(cronPath)
		if err != nil || !(strings.Contains(string(raw), "xray cert renew") || strings.Contains(string(raw), "acme.sh") && strings.Contains(string(raw), "--cron")) {
			return rep, fmt.Errorf("certificate renewal assertion failed: legacy scheduler %s does not prove a renewal within 30 days. Step: renewal window check. Cause: the script does not call 'xray cert renew' or 'acme.sh --cron'. Impact: renewal may miss the expiry window. Rollback: not applicable. Next step: run 'idleleo xray cert auto-update --domain <domain>'", cronPath)
		}
	}
	return rep, nil
}

// checkLegacyRenewalDays validates the optional Le_RenewalDays setting from an
// acme.sh account.conf. Values above 60 days are rejected because the Bash
// manager asserts the renewal cycle stays <= 60 days.
func checkLegacyRenewalDays(root string) error {
	candidates := []string{
		filepath.Join(root, "root/.acme.sh/account.conf"),
		filepath.Join(root, "etc/acme.sh/account.conf"),
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "Le_RenewalDays=") && !strings.HasPrefix(line, "Le_RenewalDays =") {
				continue
			}
			_, val, _ := strings.Cut(line, "=")
			val = strings.Trim(strings.TrimSpace(val), `"'`)
			days, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("certificate renewal assertion failed: invalid Le_RenewalDays %q in %s", val, p)
			}
			if days <= 0 || days > 60 {
				return fmt.Errorf("certificate renewal assertion failed: Le_RenewalDays=%d in %s exceeds the 60-day window", days, p)
			}
		}
	}
	return nil
}
