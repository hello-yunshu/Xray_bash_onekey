// Package deploy performs the Phase 02 container-level fresh install of Xray:
// binary, native config, systemd unit, service account and metadata.
//
// It refuses to write the real root ("/") unless all three conditions hold:
// the caller passed --container, IDLELEO_ALLOW_SYSTEM_WRITES equals the
// documented acknowledgement, and the process really runs inside a container.
// Non-root targets must be a marked disposable sandbox.
package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/acme"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/buildinfo"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/container"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

const (
	binaryRel   = "usr/local/bin/xray"
	unitRel     = "etc/systemd/system/xray.service"
	configRel   = "etc/idleleo/conf/xray/config.json"
	nginxDirRel = "etc/idleleo/conf/nginx"
	logDirRel   = "var/log/xray"
	// ContainerWritesAck is the only accepted acknowledgement value.
	ContainerWritesAck = "I_ACCEPT_CONTAINER_ONLY"
)

// InstallSpec is one fresh install request.
type InstallSpec struct {
	Root         string
	SourceBinary string
	Mode         string
	Transport    string
	Port         int
	// WSPort/GRPCPort/XHTTPPort pin the added transport inbound ports. Zero
	// lets the generator pick a free port from the Bash pool.
	WSPort           int
	GRPCPort         int
	XHTTPPort        int
	Domain           string
	Target           string
	Path             string
	ServiceName      string
	UUID             string
	UUID5            string
	Email            string
	Flow             string
	PrivateKey       string
	ShortID          string
	CertFile         string
	KeyFile          string
	Listen           string
	PublicPort       int
	RedirectPort     int
	ServerNames      []string
	BalanceRole      string
	Backends         []string
	UnknownSNIPolicy string
	AllowNonLoopback bool
	KeepConfig       bool
	// ExternalNginxManaged opts out of the managed Nginx front. By default a
	// mode that needs Nginx installs the verified release artifact; with this
	// flag the operator owns the front and NginxBin must point at a real nginx
	// so the generated artifacts are syntax-verified.
	ExternalNginxManaged bool
	NginxBin             string
	// LocalIP is the host address that the managed front answers with 403.
	LocalIP string
	// ShareHost is the public address written to share metadata/link fallback.
	// It is resolved separately from LocalIP so a NAT/cloud host can keep the
	// local-IP Nginx guard while clients receive the public egress address.
	ShareHost string
	// RewriteConfig is the explicit opt-in for replacing an existing runtime
	// config. Without it (or KeepConfig) Install refuses to overwrite a live
	// config, so a migration cannot silently change ports, paths, UUIDs or keys.
	RewriteConfig bool
	// NoFreedomAllowRule opts out of the Xray 26.11 Freedom allow default. The
	// default keeps private and reserved targets reachable; an operator who
	// wants the strict post-26.11 behavior opts out explicitly instead of the
	// manager keeping the old bytes by accident.
	NoFreedomAllowRule   bool
	NoService            bool
	AllowContainerWrites bool
}

// Report is the machine-readable installation result.
type Report struct {
	Mode           string `json:"mode"`
	Transport      string `json:"transport"`
	TLS            string `json:"tls"`
	BinaryPath     string `json:"binaryPath"`
	ConfigPath     string `json:"configPath"`
	UnitPath       string `json:"unitPath"`
	MetadataPath   string `json:"metadataPath"`
	ConfigSHA256   string `json:"configSha256"`
	UUID           string `json:"uuid,omitempty"`
	IDC            string `json:"idc,omitempty"`
	ShortID        string `json:"shortId,omitempty"`
	SpiderX        string `json:"spiderX,omitempty"`
	ServiceActive  string `json:"serviceActive,omitempty"`
	ServiceEnabled string `json:"serviceEnabled,omitempty"`
	Preserved      bool   `json:"preservedConfig"`
	// FreedomAllowRule reports what happened to the 26.11 allow default:
	// "added", "present", "not-applicable" or "disabled" (--no-freedom-allow-rule).
	FreedomAllowRule string `json:"freedomAllowRule,omitempty"`
	// BackupDir is the operator-visible copy of the bytes a preserved-config
	// migration replaced.
	BackupDir      string   `json:"backupDir,omitempty"`
	ValidatorExit  int      `json:"validatorExit"`
	OwnedResources []string `json:"ownedResources"`
	Warnings       []string `json:"warnings"`
	NginxManaged   bool     `json:"nginxManaged"`
	NginxVerified  bool     `json:"nginxVerified"`
	NginxDir       string   `json:"nginxDir,omitempty"`
}

// UninstallSpec is one removal request.
type UninstallSpec struct {
	Root                 string
	Purge                bool
	KeepNginxConf        bool
	AllowContainerWrites bool
}

// UninstallReport lists what was removed.
type UninstallReport struct {
	Removed         []string `json:"removed"`
	ServiceStopped  bool     `json:"serviceStopped"`
	ServiceDisabled bool     `json:"serviceDisabled"`
	ConfigPreserved bool     `json:"configPreserved"`
	Warnings        []string `json:"warnings"`
}

// Install writes the complete node layout and, when allowed, starts systemd.
//
// serviceCommand/serviceQuery/serviceManaged are variables so tests can inject
// systemctl failures and drive the rollback path without a real init system.
var (
	serviceCommand = service
	serviceQuery   = queryService
	serviceManaged = func(root string) bool { return root == "/" }
)

// Managed Nginx seams. Tests replace them so a deployment test never reaches
// the network or a real init system.
var (
	resolveManagedNginx  = nginx.Resolve
	installManagedNginx  = nginx.Install
	finalizeManagedNginx = nginx.Finalize
	preflightManagedStop = nginx.PreflightStop
	// localAddress is the same non-loopback IPv4 probe used by the managed
	// Nginx 403 guard. Reality/no-TLS share metadata also needs it even when
	// no managed front is installed.
	localAddress  = nginx.LocalAddress
	publicAddress = nginx.PublicAddress
)

func Install(ctx context.Context, spec InstallSpec) (Report, error) {
	paths, err := host.NewPaths(spec.Root)
	if err != nil {
		return Report{}, err
	}
	if err := requireWriteAccess(paths, spec.AllowContainerWrites); err != nil {
		return Report{}, err
	}
	lock, err := host.AcquireUpdate(paths.LockFile())
	if err != nil {
		return Report{}, err
	}
	defer lock.Release()
	// A previous process may have died mid-transaction. Converge it before
	// starting a new one so a crash cannot stack two half-applied states.
	recovery, err := recoverPendingLocked(ctx, paths)
	if err != nil {
		return Report{}, err
	}
	bin, err := host.ResolveBinary(spec.SourceBinary)
	if err != nil {
		return Report{}, err
	}
	res, err := host.Run(ctx, host.ExecSpec{Path: bin, Args: []string{"version"}, Timeout: 5 * time.Second})
	if err != nil {
		return Report{}, err
	}
	if res.ExitCode != 0 {
		return Report{}, fmt.Errorf("xray version failed with exit %d", res.ExitCode)
	}

	configPath, err := paths.Join(configRel, true)
	if err != nil {
		return Report{}, err
	}
	// adoptDetected records the Bash-compatible default: an existing runtime is
	// adopted in place instead of being regenerated. The warning text depends on
	// whether the documented 26.11 Freedom migration also ran.
	adoptDetected := false
	if _, statErr := os.Lstat(configPath); statErr == nil && !spec.RewriteConfig && !spec.KeepConfig {
		// Bash reinstall keeps the existing runtime and edits it in place. Match
		// that default: adopt the config unchanged unless the operator
		// explicitly asks for a rewrite. The explicit --keep-config switch
		// remains valid and produces the same behavior.
		spec.KeepConfig = true
		adoptDetected = true
	}
	// A fresh Reality install binds the public port inside Xray. Refuse early
	// when something else already owns it: otherwise the generated config only
	// fails at service start with a message that does not name the port.
	if !spec.KeepConfig && spec.Mode == xraycfg.ModeReality {
		port := spec.Port
		if port == 0 {
			port = spec.PublicPort
		}
		if !xraycfg.PortAvailable(spec.Listen, port) {
			where := spec.Listen
			if where == "" {
				where = "0.0.0.0"
			}
			return Report{}, fmt.Errorf("public port %d is already in use on %s; stop the listener or choose another --port", port, where)
		}
	}
	// Modes that expose the public entry through Nginx always get a front. The
	// default is a managed install from the verified release artifact; the
	// explicit opt-out must supply a real binary so the generated artifacts are
	// still syntax-verified.
	if requiresNginx(spec.Mode, spec.BalanceRole) && spec.ExternalNginxManaged && spec.NginxBin == "" {
		return Report{}, fmt.Errorf("mode %s needs Nginx verification: pass --nginx-bin to run nginx -t on the generated artifacts", spec.Mode)
	}
	rep := Report{Mode: spec.Mode, Warnings: []string{}}
	rep.Warnings = append(rep.Warnings, InstallRiskWarnings(spec)...)
	var configBytes []byte
	// preservedRaw is the exact live config a --keep-config (or default) install
	// adopted. It is kept so a migration can store an operator-visible backup.
	var preservedRaw []byte
	var generated *xraycfg.Generated
	if spec.KeepConfig {
		if existing, readErr := os.ReadFile(configPath); readErr == nil {
			if err := xraycfg.RejectLegacyXTLS(existing); err != nil {
				return Report{}, err
			}
			configBytes = existing
			preservedRaw = existing
			rep.Preserved = true
			adoptRuntimeSettings(&spec, existing)
		}
		// The managed front owns the public port. Generate falls back to the TLS
		// default 443 when the public port is unset, so an adopted 8443 front
		// would silently move back to 443 on a --keep-config reinstall.
		adoptFrontPort(&spec, paths)
		adoptRedirectPort(&spec, paths)
	}
	if spec.RewriteConfig && !spec.KeepConfig {
		// Mode switching with --rewrite-config rebuilds the runtime for the new
		// mode, but Bash keeps the operator identity across the switch. Reuse the
		// existing primary email/UUID and transport path/serviceName unless the
		// caller supplied an explicit replacement on the command line.
		if existing, readErr := os.ReadFile(configPath); readErr == nil {
			reuseRewriteIdentity(&spec, existing)
		}
	}
	// Generate even when the runtime config is preserved: Nginx-front modes need
	// fresh fragments for verification, and a preserved config must not block
	// the reinstall (Bash rewrites its fragments on every run as well).
	// D-02/D-03: probe the front Nginx build once before rendering. An
	// explicit --nginx-bin or an already installed managed binary is probed;
	// a fresh managed install is probed again right after it lands, because
	// the binary that will serve the front did not exist yet. A probe failure
	// leaves the all-false conservative legacy profile.
	frontCaps := FrontNginxCapabilities(ctx, paths.Root, spec.NginxBin)
	// Refuse only when the probe positively reports the stream module missing;
	// an inconclusive probe falls through to the post-install `nginx -t` check.
	if needsStreamFront(spec.Mode, spec.BalanceRole) && frontCaps.Probed && !frontCaps.StreamModule {
		return Report{}, fmt.Errorf("nginx stream module is not available on this build; %s requires the stream module", spec.Mode)
	}
	{
		g, genErr := xraycfg.Generate(xraycfg.Spec{
			Mode: spec.Mode, Transport: spec.Transport, Port: spec.Port,
			RedirectPort: spec.RedirectPort,
			WSPort:       spec.WSPort, GRPCPort: spec.GRPCPort, XHTTPPort: spec.XHTTPPort,
			Domain: spec.Domain, Target: spec.Target, Path: spec.Path,
			ServiceName: spec.ServiceName, UUID: spec.UUID, UUID5: spec.UUID5, Email: spec.Email,
			Flow: spec.Flow, PrivateKey: spec.PrivateKey, ShortID: spec.ShortID,
			CertFile: spec.CertFile, KeyFile: spec.KeyFile, Listen: spec.Listen,
			PublicPort: spec.PublicPort, AllowNonLoopback: spec.AllowNonLoopback,
			ServerNames: spec.ServerNames, BalanceRole: spec.BalanceRole,
			Backends: spec.Backends, UnknownSNIPolicy: spec.UnknownSNIPolicy,
			// An adopted runtime already owns its ports; probing them would
			// report the live service as a conflict.
			SkipPortProbe: spec.KeepConfig,
			FrontNginx:    frontCaps,
		})
		if genErr != nil {
			return Report{}, genErr
		}
		if len(configBytes) == 0 {
			configBytes = g.Config
		}
		rep.Warnings = append(rep.Warnings, g.Warnings...)
		rep.UUID, rep.IDC, rep.ShortID, rep.SpiderX = g.UUID, g.IDC, g.ShortID, g.SpiderX
		generated = &g
		if rep.Preserved && len(preservedRaw) > 0 {
			// An adopted runtime keeps its existing user/key material: report the
			// live primary identity, not the freshly generated one.
			if primary, inspectErr := xraycfg.InspectPrimary(preservedRaw); inspectErr == nil {
				rep.UUID, rep.ShortID = primary.UUID, primary.ShortID
				rep.SpiderX = ""
			}
		}
		if rep.Preserved {
			// Classify the adopted runtime rather than the freshly generated one.
			rep.Mode = ""
		} else {
			rep.Mode, rep.Transport = g.Mode, g.Transport
		}
	}
	// The 26.11 allow default belongs to every runtime this manager writes, not
	// only to a fresh install. Applying it only when !Preserved left the original
	// upgrade bug in place: a --keep-config upgrade (the Bash-compatible default
	// when a config already exists) kept the pre-26.11 outbound and every
	// private/reserved target became unreachable after the engine moved.
	// The write stays transactional: configPath is captured into the install
	// journal before this point, so a later failure restores the exact bytes.
	freedomState := xraycfg.FreedomRulePresent
	if spec.NoFreedomAllowRule {
		freedomState = "disabled"
	} else if updated, state, applyErr := xraycfg.ApplyFreedomAllowRule(configBytes); applyErr != nil {
		return Report{}, applyErr
	} else if state == xraycfg.FreedomRuleAdded {
		configBytes = updated
		freedomState = state
	} else {
		freedomState = state
	}
	rep.FreedomAllowRule = freedomState
	minClientPatched := false
	if rep.Preserved {
		updated, changed, minErr := xraycfg.EnsureMinClientVer(configBytes)
		if minErr != nil {
			return Report{}, minErr
		}
		if changed {
			configBytes = updated
			minClientPatched = true
		}
	}
	if rep.Mode == "" {
		mode, transport, _ := classifyConfig(configBytes)
		rep.Mode, rep.Transport = promoteFrontMode(paths, mode, transport)
	}
	rep.TLS = tlsLabel(rep.Mode)

	var nginxDir string
	var nginxFiles []string
	var preNginxRepairStates []fileState
	managedNginx := false
	if requiresNginx(rep.Mode, spec.BalanceRole) {
		if generated == nil {
			return Report{}, fmt.Errorf("cannot adopt an existing config for mode %s: Nginx artifacts must be generated explicitly", rep.Mode)
		}
		// The fragment directory already exists after a managed Nginx install
		// (or a failed attempt that intentionally kept Nginx). Resolve it as a
		// directory; Join(..., true) only accepts a regular file and would make
		// every reinstall fail with "target is not a regular file".
		nginxDir, err = joinDir(paths, nginxDirRel)
		if err != nil {
			return Report{}, err
		}
		nginxFiles = append(nginxFiles, filepath.Join(nginxDir, nginx.MainConf))
		for name := range generated.NginxFragments {
			nginxFiles = append(nginxFiles, filepath.Join(nginxDir, name))
		}
		rep.NginxManaged = true
		rep.NginxDir = nginxDir
		managedNginx = !spec.ExternalNginxManaged
	}
	localIP := strings.TrimSpace(spec.LocalIP)
	localIPExplicit := localIP != ""
	needsShareLocalIP := strings.EqualFold(spec.Mode, xraycfg.ModeNone) ||
		strings.EqualFold(spec.Mode, xraycfg.ModeReality) ||
		strings.EqualFold(spec.Mode, xraycfg.ModeRealityNginx) ||
		strings.EqualFold(spec.Mode, xraycfg.ModeRealityBalance)
	if localIP == "" && (managedNginx || needsShareLocalIP) {
		if detected, ipErr := localAddress(ctx); ipErr != nil {
			if managedNginx {
				rep.Warnings = append(rep.Warnings, "managed nginx: local IP detection failed, local-IP 403 guard skipped: "+ipErr.Error())
			} else if needsShareLocalIP {
				rep.Warnings = append(rep.Warnings, "share host: local IP detection failed; pass --local-ip or --domain to render public links: "+ipErr.Error())
			}
		} else {
			localIP = detected
			spec.LocalIP = detected
		}
	}
	// Share links need the public egress address, not the interface address.
	// On NAT/cloud hosts LocalAddress may return RFC1918 or 169.254.x.x; Bash
	// used an HTTPS public-IP probe for this. Only probe when the operator did
	// not pin --local-ip/--domain and the detected address is not public.
	if needsShareLocalIP && !localIPExplicit && strings.TrimSpace(spec.Domain) == "" &&
		localIP != "" && !nginx.IsPublicIPv4(localIP) {
		if publicIP, pubErr := publicAddress(ctx); pubErr == nil {
			spec.ShareHost = publicIP
		}
		// A failed optional probe keeps the local address, matching the
		// Bash baseline: install still succeeds without a public-egress warning.
	}
	// Install the managed front before the Xray transaction. This ordering keeps
	// the Xray runtime files untouched until Nginx is in place, but the managed
	// Nginx tree, unit and service are real host mutations: a later failure does
	// not unwind them, it only reports that they are installed.
	if managedNginx {
		artifact, installedOK := nginx.InstalledArtifact(paths.Root)
		if !installedOK {
			var resolveErr error
			artifact, resolveErr = resolveManagedNginx(ctx, nginx.Options{
				// The E2E harness seeds this directory so a verdict never depends
				// on a flaky GitHub download; unset means the normal online path.
				CacheDir: os.Getenv("IDLELEO_NGINX_CACHE"),
			})
			if resolveErr != nil {
				return Report{}, resolveErr
			}
		}
		// The same-build repair path can rewrite the main config and unit before
		// the Xray transaction snapshots its targets. Capture those pre-repair
		// files now and add them to the same journal below, so a later Xray
		// failure cannot leave repaired main config paired with rolled-back
		// fragments. Missing files are intentionally not added: a fresh Nginx
		// component remains installed after an Xray failure by existing policy.
		for _, rel := range []string{nginx.InstallDirRel + "/conf/nginx.conf", nginx.UnitRel} {
			path, joinErr := paths.Join(rel, false)
			if joinErr != nil {
				if os.IsNotExist(joinErr) {
					continue
				}
				return Report{}, joinErr
			}
			state, captureErr := captureFile(path)
			if captureErr != nil {
				return Report{}, captureErr
			}
			preNginxRepairStates = append(preNginxRepairStates, state)
		}
		installed, installErr := installManagedNginx(ctx, nginx.InstallSpec{
			Root: paths.Root, Artifact: artifact,
			Stream: strings.Contains(generated.NginxConf, "stream {"),
			// Xray writes the real site fragments after this returns. Do not
			// start/restart the front with empty placeholders in the interim;
			// Finalize performs the authoritative config test and activation.
			DeferService: true,
			LocalIP:      localIP, NoService: spec.NoService,
		})
		if installErr != nil {
			// Do not roll Nginx back here: it is a separate managed component and
			// a later retry adopts the same build. Report it so the operator knows
			// the host is no longer pristine.
			rep.NginxManaged = true
			rep.NginxDir = filepath.Join(paths.Root, nginxDirRel)
			return rep, fmt.Errorf("%w; managed Nginx is installed at %s and can be removed with 'idleleo xray uninstall'", installErr, rep.NginxDir)
		}
		rep.NginxDir = installed.ConfDir
		rep.NginxVerified = installed.Verified
		rep.Warnings = append(rep.Warnings, installed.Warnings...)
		// D-02/D-03: the pre-install probe could not see a genuinely fresh
		// managed binary. Probe the binary that was just installed: a build
		// without the stream module is refused before any site or runtime file
		// is written, and a different TLS-front profile retargets only the
		// listen directives of the site generated a moment ago.
		probeBin := installed.BinaryPath
		if probeBin == "" {
			probeBin = managedNginxBinary(paths.Root)
		}
		if probeBin != "" {
			installedCaps := detectFrontNginx(ctx, probeBin)
			if installedCaps.Probed && needsStreamFront(spec.Mode, spec.BalanceRole) && !installedCaps.StreamModule {
				return rep, fmt.Errorf("installed managed Nginx lacks the stream module required by %s; managed Nginx is installed at %s and can be removed with 'idleleo xray uninstall'", spec.Mode, rep.NginxDir)
			}
			if installedCaps != frontCaps && generated != nil && generated.NginxConf != "" {
				generated.NginxConf = xraycfg.RetargetTLSFrontListen(generated.NginxConf, generated.PublicPort, installedCaps)
			}
		}
	}

	installedBin, err := paths.Join(binaryRel, true)
	if err != nil {
		return Report{}, err
	}
	unitPath, err := paths.Join(unitRel, true)
	if err != nil {
		return Report{}, err
	}
	metaPath, err := paths.Join(paths.ManagerMetadata(), true)
	if err != nil {
		return Report{}, err
	}

	// xray -test opens the configured logs, so the log directory must exist.
	// Record which ancestors were missing before creating any of them; recovery
	// must remove only what the install created.
	logDir, err := joinDir(paths, logDirRel)
	if err != nil {
		return Report{}, err
	}
	logDirMissing := missingDirChain(logDir)

	identityPath, err := paths.Join(store.IdentityFile, true)
	if err != nil {
		return Report{}, err
	}
	identity, err := store.LoadIdentity(paths)
	if err != nil {
		return Report{}, err
	}
	// Import Bash's per-user Reality map / UUIDv5 mapping string before deciding
	// what to write, so a migration or reinstall never drops existing users.
	identity = store.ImportLegacyIdentity(paths, identity)

	// Capture the previous files and service state before the first mutation.
	// A failed install or reinstall must be able to return to exactly this
	// state; if it cannot, the error must say so instead of pretending success.
	targets := []string{configPath, installedBin, unitPath, metaPath, identityPath}
	if legacyConfigPath, legacyPathErr := paths.Join(store.LegacyInstallConfigRel, false); legacyPathErr == nil {
		if _, statErr := os.Lstat(legacyConfigPath); statErr == nil {
			targets = append(targets, legacyConfigPath)
		}
	}
	targets = append(targets, nginxFiles...)
	backups, err := captureFiles(targets)
	if err != nil {
		return Report{}, err
	}
	// Include pre-repair Nginx state after the regular targets. Restore walks
	// backups in reverse, so main/unit state is restored before fragments.
	backups = append(backups, preNginxRepairStates...)
	snap := captureService(ctx, unitPath, paths.Root, spec.NoService)

	// The durable journal must be fsynced before the first byte of live state
	// changes. From here on a SIGKILL leaves a rollback record for the next
	// process instead of a half-applied install.
	j, err := newJournal(paths, backups, snap, logDirMissing, rep.Mode, rep.Transport)
	if err != nil {
		return Report{}, err
	}
	if recovery.Action == "rolled_back" {
		rep.Warnings = append(rep.Warnings, "recovered unfinished deploy transaction")
	}
	// migrationBackupDir is set when this transaction writes the operator-visible
	// copy of a preserved config. A rollback restores the original bytes, so the
	// copy would describe a migration that no longer exists and must be removed
	// with the rest of the transaction.
	var migrationBackupDir string
	fail := func(cause error) (Report, error) {
		if rbErr := restoreTransaction(ctx, backups, snap, logDirMissing); rbErr != nil {
			journalMarkRecoveryRequired(paths, &j, rbErr)
			return rep, fmt.Errorf("%w; rollback failed: %v; recovery journal kept, inspect and run 'idleleo xray recover'", cause, rbErr)
		}
		removeMigrationBackup(migrationBackupDir)
		_ = journalMarkRolledBack(paths, &j, cause)
		return rep, fmt.Errorf("%w; installation rolled back to the previous state", cause)
	}

	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return fail(err)
	}

	tmp, err := os.CreateTemp("", "idleleo-candidate-*.json")
	if err != nil {
		return fail(err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(configBytes); err != nil {
		tmp.Close()
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return fail(err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fail(err)
	}
	ver, err := host.Run(ctx, host.ExecSpec{Path: bin, Args: []string{"-test", "-config", tmpName}, Env: geodataEnv(paths.Root)})
	if err != nil {
		return fail(err)
	}
	rep.ValidatorExit = ver.ExitCode
	if ver.ExitCode != 0 {
		// The candidate is validated from a temp file, but the operator needs the
		// file this install was about: name the destination path explicitly.
		return fail(fmt.Errorf("xray -test rejected the candidate for %s (exit %d): %s", configPath, ver.ExitCode, strings.TrimSpace(ver.Stderr)))
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return fail(err)
	}
	// Migrating a live config is a real rewrite of operator data, so keep the
	// exact previous bytes where a manual rollback can find them even after the
	// transaction journal is removed on commit. A fresh install has nothing to
	// preserve and writes no migration backup.
	migrated := (freedomState == xraycfg.FreedomRuleAdded || minClientPatched) && rep.Preserved
	if migrated {
		dir, dirErr := newMigrationBackupDir(paths)
		if dirErr != nil {
			return fail(dirErr)
		}
		// Record the directory before creating it. A crash after MkdirAll but
		// before a later journal write would otherwise leave an orphan
		// migrate-<UTC>/ directory that recovery cannot attribute to the
		// rolled-back transaction.
		migrationBackupDir = dir
		j.MigrationBackup = dir
		if err := writeJournal(paths, j); err != nil {
			return fail(err)
		}
		rep.BackupDir = dir
		if err := writeMigrationBackup(dir, configPath, preservedRaw, configBytes); err != nil {
			return fail(err)
		}
	}
	// Name the adopted-config outcome explicitly. The migration is a documented
	// default, not a silent rewrite: the operator sees it, gets the backup path,
	// and has a switch to opt out.
	if adoptDetected || (rep.Preserved && migrated) {
		if migrated {
			msg := ""
			if freedomState == xraycfg.FreedomRuleAdded {
				msg = fmt.Sprintf("existing runtime config %s migrated: added the Freedom allow finalRules default so private/reserved targets stay reachable after the Xray 26.11 upgrade; previous bytes are kept in %s; --no-freedom-allow-rule opts out", configPath, rep.BackupDir)
				if minClientPatched {
					msg = strings.Replace(msg, "; --no-freedom-allow-rule opts out", "; added missing Reality minClientVer 1.0.0 (existing values were preserved); --no-freedom-allow-rule opts out", 1)
				}
			} else {
				msg = fmt.Sprintf("existing runtime config %s migrated: added missing Reality minClientVer 1.0.0 (existing values were preserved); previous bytes are kept in %s", configPath, rep.BackupDir)
			}
			rep.Warnings = append(rep.Warnings, msg)
		} else {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf(
				"existing runtime config %s adopted unchanged (bash-compatible); pass --rewrite-config to replace it explicitly", configPath))
		}
	}
	if err := writeFileAtomic(configPath, configBytes, 0o600); err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return fail(err)
	}

	if len(nginxFiles) > 0 {
		if err := writeNginxArtifacts(nginxDir, generated); err != nil {
			return fail(err)
		}
		if managedNginx {
			if err := finalizeManagedNginx(ctx, nginx.FinalizeSpec{Root: paths.Root, NoService: spec.NoService}); err != nil {
				// Finalize failing rolls the Xray transaction back but never
				// uninstalls the managed front, so say it is still there.
				nginxHostDir := rep.NginxDir
				if nginxHostDir == "" {
					nginxHostDir = filepath.Join(paths.Root, nginxDirRel)
				}
				return fail(fmt.Errorf("%w; managed Nginx is installed at %s and can be removed with 'idleleo xray uninstall'", err, nginxHostDir))
			}
		} else if err := verifyNginx(ctx, spec.NginxBin, generated.NginxConf, generated.NginxFragments, nginxDir); err != nil {
			return fail(err)
		}
		rep.NginxVerified = true
	}

	if err := copyExecutable(bin, installedBin); err != nil {
		return fail(err)
	}

	account := ""
	if paths.Root == "/" {
		account, err = ensureServiceAccount(ctx)
		if err != nil {
			return fail(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return fail(err)
	}
	unit := unitContent(installedBin, configPath, account)
	if err := writeFileAtomic(unitPath, []byte(unit), 0o644); err != nil {
		return fail(err)
	}
	if account != "" {
		uid, gid := uidOf(account), groupID(account)
		if err := os.Chown(configPath, 0, gid); err == nil {
			_ = os.Chmod(configPath, 0o640)
		}
		// A Bash install leaves /etc/idleleo/conf/xray at 0750 root:root. The
		// chown above only unlocks the file; without an executable bit for the
		// service group the unit's User=xray cannot traverse to it and the next
		// restart fails. Align the directory with the same account.
		ensureServiceReadableDir(filepath.Dir(configPath), gid)
		// Creating the first journal/snapshot directory uses MkdirAll(..., 0700),
		// which also creates /etc/idleleo and /etc/idleleo/conf with 0700 on a
		// fresh host. Add traversal only (no listing), matching the Bash
		// xray_config_directory_permissions loop.
		ensureDirectoryTraverse(filepath.Dir(filepath.Dir(configPath)))
		ensureDirectoryTraverse(filepath.Dir(filepath.Dir(filepath.Dir(configPath))))
		// Xray (User=xray) writes access.log/error.log itself, so the directory
		// and any leftover log files must belong to the service account.
		if err := os.Chown(logDir, uid, gid); err == nil {
			_ = os.Chmod(logDir, 0o750)
		}
		for _, name := range []string{"access.log", "error.log"} {
			p := filepath.Join(logDir, name)
			if _, statErr := os.Lstat(p); statErr == nil {
				_ = os.Chown(p, uid, gid)
			}
		}
	}

	owned := []string{binaryRel, configRel, unitRel}
	if len(nginxFiles) > 0 {
		owned = append(owned, nginxDirRel+"/00-xray.conf")
		for name := range generated.NginxFragments {
			owned = append(owned, nginxDirRel+"/"+name)
		}
	}
	meta := store.Metadata{
		SchemaVersion:     store.ManagerSchemaVersion,
		ActiveEngine:      "xray",
		Provenance:        "native",
		Role:              "node",
		TLS:               rep.TLS,
		Transport:         rep.Transport,
		RuntimeConfigPath: configRel,
		RuntimeSHA256:     store.HashBytes(configBytes),
		OwnedResources:    owned,
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	// TLS alone cannot tell a reality-balance primary from reality-nginx, and
	// `xray balance` refuses to guess. Record the role so the managed backend
	// list can be identified safely later.
	if spec.Mode == xraycfg.ModeRealityBalance {
		meta.BalanceRole = spec.BalanceRole
	}
	// Snapshot what Bash keeps in install_config.json. The port is required, so
	// an install whose entry port cannot be determined omits the snapshot rather
	// than writing metadata that could never be loaded again.
	if port := installPort(spec, configBytes, nginxDir); port > 0 {
		target, serverNames := realityOrigin(configBytes)
		// Record the effective redirect listener, not the zero value a caller
		// left unset: Generate renders listen 80 by default for TLS fronts, so
		// an omitted snapshot redirectPort made metadata disagree with Nginx.
		effectiveRedirectPort := 0
		if strings.EqualFold(spec.Mode, xraycfg.ModeTLS) || strings.EqualFold(rep.Mode, "TLS") {
			effectiveRedirectPort = spec.RedirectPort
			if effectiveRedirectPort == 0 {
				effectiveRedirectPort = 80
			}
		}
		meta.Install = &store.InstallSnapshot{
			EngineVersion: engineVersion(ctx, installedBin),
			ShellVersion:  buildinfo.Current(),
			Port:          port,
			RedirectPort:  effectiveRedirectPort,
			Host:          publicShareHost(spec, serverNames, target),
			Target:        target,
			ServerNames:   serverNames,
			IDC:           rep.IDC,
			SpiderX:       rep.SpiderX,
		}
		if identity.IDC != "" {
			meta.Install.IDC = identity.IDC
		}
	}
	if !rep.Preserved {
		if identity.IDC == "" {
			identity.IDC = spec.UUID5
			if identity.IDC == "" {
				identity.IDC = rep.IDC
			}
		}
		if rep.UUID != "" && (rep.ShortID != "" || rep.SpiderX != "") {
			existing := identity.RealityClients[rep.UUID]
			if existing.ShortIDs == "" {
				existing.ShortIDs = rep.ShortID
			}
			if existing.SpiderXPath == "" {
				existing.SpiderXPath = rep.SpiderX
			}
			identity.SetRealityClient(rep.UUID, existing)
		}
	} else if identity.IDC == "" && spec.UUID5 != "" {
		identity.IDC = spec.UUID5
	}
	if err := store.SaveIdentity(paths, identity); err != nil {
		return fail(err)
	}
	metaBytes, _ := json.MarshalIndent(meta, "", "  ")
	metaBytes = append(metaBytes, '\n')
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o755); err != nil {
		return fail(err)
	}
	if err := writeFileAtomic(metaPath, metaBytes, store.MetadataFileMode); err != nil {
		return fail(err)
	}
	if _, err := store.SyncLegacyShellVersion(paths, buildinfo.Current()); err != nil {
		return fail(err)
	}

	rep.BinaryPath, rep.ConfigPath, rep.UnitPath, rep.MetadataPath = installedBin, configPath, unitPath, metaPath
	rep.ConfigSHA256 = store.HashBytes(configBytes)
	rep.OwnedResources = meta.OwnedResources
	if rep.NginxVerified {
		rep.Warnings = append(rep.Warnings, "nginx-syntax-verified; routing verified only by the Docker e2e harness")
	}
	// T11: a certificate pair that was kept from the operator (not issued by
	// this manager) is marked user-managed before any renewal can run, matching
	// Bash ssl_judge_and_install.
	markCert := func() error {
		if warning, markErr := markKeptCertificate(paths, spec); markErr != nil {
			return markErr
		} else if warning != "" && !containsWarning(rep.Warnings, warning) {
			rep.Warnings = append(rep.Warnings, warning)
		}
		return nil
	}
	if spec.NoService || !serviceManaged(paths.Root) {
		if err := markCert(); err != nil {
			return fail(err)
		}
		if err := journalMarkCommitted(paths, &j); err != nil {
			return fail(err)
		}
		return rep, nil
	}
	if err := serviceCommand(ctx, "daemon-reload"); err != nil {
		return fail(err)
	}
	if err := serviceCommand(ctx, "enable", "xray"); err != nil {
		return fail(err)
	}
	if err := serviceCommand(ctx, "restart", "xray"); err != nil {
		return fail(err)
	}
	rep.ServiceEnabled = serviceQuery(ctx, "is-enabled", "xray")
	rep.ServiceActive = waitActive(ctx)
	if rep.ServiceActive != "active" {
		return fail(fmt.Errorf("xray.service is %q after start", rep.ServiceActive))
	}
	// A simple unit is "active" as soon as the process exists, not when it has
	// bound the public port. A caller that starts a client immediately would
	// otherwise race the first listen() on a slow or emulated host. Best effort:
	// a port that never opens is still reported by the caller's own probe.
	waitForListener(ctx, 10*time.Second, "127.0.0.1", spec.PublicPort)
	if err := markCert(); err != nil {
		return fail(err)
	}
	if err := journalMarkCommitted(paths, &j); err != nil {
		return fail(err)
	}
	return rep, nil
}

// markKeptCertificate blocks native renewal from overwriting an operator
// supplied certificate pair. A fresh install whose pair is missing is left
// alone; only an existing pair that lacks both ownership markers is claimed as
// user-managed (mirrors Bash ssl_judge_and_install keep path).
func markKeptCertificate(paths host.Paths, spec InstallSpec) (string, error) {
	certPath, keyPath := spec.CertFile, spec.KeyFile
	if certPath == "" && (spec.Mode == xraycfg.ModeTLS || spec.Mode == "") {
		certPath, keyPath = xraycfg.DefaultCertFile, xraycfg.DefaultKeyFile
	}
	if certPath == "" || keyPath == "" {
		return "", nil
	}
	rooted := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Join(paths.Root, p)
		}
		return filepath.Join(paths.Root, p)
	}
	certHost, keyHost := rooted(certPath), rooted(keyPath)
	if _, err := os.Stat(certHost); err != nil {
		return "", nil
	}
	if _, err := os.Stat(keyHost); err != nil {
		return "", nil
	}
	if acme.IsUserManaged(certHost) || acme.HasManagedOwnership(certHost) {
		return "", nil
	}
	if err := acme.MarkUserManaged(certHost); err != nil {
		return "", fmt.Errorf("mark kept certificate %s as user-managed: %w", certPath, err)
	}
	return fmt.Sprintf("existing certificate %s kept and marked user-managed; native renewal will not overwrite it", certPath), nil
}

func containsWarning(warnings []string, target string) bool {
	for _, w := range warnings {
		if w == target {
			return true
		}
	}
	return false
}

// waitForListener blocks until addr accepts a TCP connection or budget expires.
func waitForListener(ctx context.Context, budget time.Duration, hostName string, port int) {
	if port <= 0 {
		return
	}
	addr := net.JoinHostPort(hostName, strconv.Itoa(port))
	deadline := time.Now().Add(budget)
	for {
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// requiresNginx reports whether the mode cannot provide a public entry point
// on its own. The primary balance role terminates the public port in Nginx;
// the secondary listens directly and does not need it.
func requiresNginx(mode, role string) bool {
	switch mode {
	case xraycfg.ModeTLS, xraycfg.ModeRealityNginx:
		return true
	case xraycfg.ModeRealityBalance:
		return role == "" || role == xraycfg.BalanceRolePrimary
	}
	return false
}

func writeNginxArtifacts(dir string, g *xraycfg.Generated) error {
	if g.NginxConf == "" {
		return fmt.Errorf("generated mode has no Nginx configuration to install")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	keep := map[string]bool{"00-xray.conf": true}
	for name := range g.NginxFragments {
		keep[name] = true
	}
	// Bash keeps the fragment directory tidy, but operators also drop their own
	// backend files here (scripts/file_manager.sh writes <host>.<suffix>). A
	// reinstall must therefore remove only what this tool generates: the fixed
	// site names and the 127.0.0.1.* upstream files. A backend an operator added
	// by hand survives, so reinstalling cannot silently drop live traffic.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if keep[name] || !entry.Type().IsRegular() {
			continue
		}
		stale := name == "01-xray-80.conf" || name == "02-xray-server.conf" || name == "03-isolate.conf"
		if !stale && strings.HasPrefix(name, "127.0.0.1.") {
			for _, suffix := range []string{".serverNames", ".realityServers", ".wsServers", ".grpcServers", ".xhttpServers"} {
				if strings.HasSuffix(name, suffix) {
					stale = true
					break
				}
			}
		}
		if stale {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return err
			}
		}
	}
	if err := writeFileAtomic(filepath.Join(dir, "00-xray.conf"), []byte(g.NginxConf), 0o644); err != nil {
		return err
	}
	for name, body := range g.NginxFragments {
		if err := writeFileAtomic(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// verifyNginx runs a real `nginx -t` against the generated artifacts. Absolute
// Bash-owned paths are rewritten to a throwaway directory only for the test so
// nothing under /etc or /usr/local is touched; the written artifacts stay
// byte-identical to what an operator will include.
func verifyNginx(ctx context.Context, bin, conf string, frags map[string]string, dir string) error {
	if bin == "" {
		return fmt.Errorf("nginx verification requires --nginx-bin")
	}
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("nginx binary %s: %w", bin, err)
	}
	tmp, err := os.MkdirTemp("", "idleleo-nginx-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	fragDir := filepath.Join(tmp, "frags")
	logsDir := filepath.Join(tmp, "logs")
	if err := os.MkdirAll(fragDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		return err
	}
	rewrite := func(body string) string {
		body = strings.ReplaceAll(body, "/etc/idleleo/conf/nginx", fragDir)
		body = strings.ReplaceAll(body, "/usr/local/nginx/logs", logsDir)
		return body
	}
	body := rewrite(conf)
	for name, fragment := range frags {
		if err := os.WriteFile(filepath.Join(fragDir, name), []byte(rewrite(fragment)), 0o644); err != nil {
			return err
		}
	}

	var wrapper strings.Builder
	stream := strings.Contains(conf, "stream {")
	if stream {
		// Ubuntu/Debian ship the stream module dynamically; load_module is a
		// main-context directive and nginx rejects it once "events" has started,
		// so it must be emitted before any other directive.
		if module := streamModule(ctx, bin); module != "" {
			wrapper.WriteString("load_module " + module + ";\n")
		}
	}
	wrapper.WriteString("worker_processes 1;\n")
	wrapper.WriteString("pid " + filepath.Join(tmp, "nginx.pid") + ";\n")
	wrapper.WriteString("error_log " + filepath.Join(tmp, "error.log") + " notice;\n")
	wrapper.WriteString("events { worker_connections 128; }\n")
	if stream {
		wrapper.WriteString(body)
		// ssl_reject_handshake belongs to ngx_http_ssl_module: the Bash
		// isolate site is included from the http block, never from stream.
		if _, ok := frags["03-isolate.conf"]; ok {
			wrapper.WriteString("http {\n    include " + filepath.Join(fragDir, "03-isolate.conf") + ";\n}\n")
		}
	} else {
		// The TLS site references upstreams that live in the fragment files, so
		// the verification wrapper must include them exactly like the managed
		// main config does.
		wrapper.WriteString("http {\n" + body + "\n    include " + filepath.Join(fragDir, "*.conf") + ";\n}\n")
	}
	wrapperPath := filepath.Join(tmp, "nginx.conf")
	if err := os.WriteFile(wrapperPath, []byte(wrapper.String()), 0o600); err != nil {
		return err
	}
	res, err := host.Run(ctx, host.ExecSpec{Path: bin, Args: []string{"-t", "-c", wrapperPath, "-p", tmp}, Timeout: 20 * time.Second})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("nginx -t rejected generated artifacts (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// moduleProbeTimeout bounds the nginx -V probe. It is a variable so tests can
// prove the timeout without waiting for the production default.
var moduleProbeTimeout = host.DefaultTimeout

// streamModule reports the dynamic stream module path when nginx was built with
// it. The probe goes through host.Run so it gets the fixed PATH, a hard timeout
// and the same redaction as every other external command.
func streamModule(ctx context.Context, bin string) string {
	if !filepath.IsAbs(bin) {
		// Never resolve "nginx" through the caller or host PATH; managed and
		// external probes always pass an absolute binary path.
		return ""
	}
	res, err := host.Run(ctx, host.ExecSpec{
		Path: bin, Args: []string{"-V"}, Timeout: moduleProbeTimeout,
	})
	probe := res.Stdout + "\n" + res.Stderr
	if err != nil || res.ExitCode != 0 || !strings.Contains(probe, "--with-stream=dynamic") {
		return ""
	}
	// The module that belongs to this nginx build wins over a host-wide path:
	// otherwise a sandboxed or alternate nginx would load another build's ABI.
	candidates := []string{
		filepath.Join(filepath.Dir(bin), "..", "lib", "nginx", "modules", "ngx_stream_module.so"),
		"/usr/lib/nginx/modules/ngx_stream_module.so",
		"/usr/local/nginx/modules/ngx_stream_module.so",
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return ""
}

// Seams for the systemd-free product container path used by Uninstall.
var (
	uninstallDirectContainer = func(root string) bool {
		return root == "/" && container.DetectMode(root) == container.ModeDirect
	}
	uninstallContainerDown = container.Down
)

// Uninstall stops and removes the Go-managed resources. Config is kept unless
// purge is requested, so a reinstall can preserve user customisations.
func Uninstall(ctx context.Context, spec UninstallSpec) (UninstallReport, error) {
	paths, err := host.NewPaths(spec.Root)
	if err != nil {
		return UninstallReport{}, err
	}
	if err := requireWriteAccess(paths, spec.AllowContainerWrites); err != nil {
		return UninstallReport{}, err
	}
	lock, err := host.AcquireUpdate(paths.LockFile())
	if err != nil {
		return UninstallReport{}, err
	}
	defer lock.Release()
	if _, err := recoverPendingLocked(ctx, paths); err != nil {
		return UninstallReport{}, err
	}
	rep := UninstallReport{Warnings: []string{}}
	// In the systemd-free product container the services are owned by the Go
	// container runtime (pid files under /run/idleleo), not systemd. Stop those
	// direct processes through container.Down; otherwise the unit path lookup
	// below would call a non-systemd systemctl shim and leave Xray listening
	// after its config and binary were removed.
	directRoot := uninstallDirectContainer(paths.Root)
	if directRoot {
		down, downErr := uninstallContainerDown(ctx, container.Spec{
			Root:                 paths.Root,
			AllowContainerWrites: spec.AllowContainerWrites,
		})
		if downErr != nil {
			rep.Warnings = append(rep.Warnings, "container service stop failed: "+downErr.Error())
		} else if len(down.Stopped) > 0 {
			rep.ServiceStopped = true
		}
		rep.Warnings = append(rep.Warnings, down.Warnings...)
	} else if err := preflightManagedStop(ctx, paths.Root); err != nil {
		// Preflight the managed front before removing anything. If Nginx cannot
		// be stopped, abort here: deleting Xray first would leave the host with
		// Xray gone while Nginx keeps serving.
		return rep, err
	}
	unitPath, _ := paths.Join(unitRel, false)
	if _, statErr := os.Stat(unitPath); statErr == nil {
		if paths.Root == "/" && !directRoot {
			if err := service(ctx, "stop", "xray"); err == nil {
				rep.ServiceStopped = true
			} else {
				rep.Warnings = append(rep.Warnings, "xray service stop failed; verify the service before considering uninstall complete")
			}
			if err := service(ctx, "disable", "xray"); err == nil {
				rep.ServiceDisabled = true
			} else {
				rep.Warnings = append(rep.Warnings, "xray service disable failed; verify boot state before considering uninstall complete")
			}
			_ = service(ctx, "daemon-reload")
		}
		if err := os.Remove(unitPath); err == nil {
			rep.Removed = append(rep.Removed, unitRel)
		} else if !os.IsNotExist(err) {
			rep.Warnings = append(rep.Warnings, "xray unit removal failed; verify remaining managed service metadata")
		}
	}
	for _, rel := range []string{binaryRel, paths.ManagerMetadata()} {
		p, joinErr := paths.Join(rel, false)
		if joinErr != nil {
			continue
		}
		if err := os.Remove(p); err == nil {
			rep.Removed = append(rep.Removed, rel)
		} else if !os.IsNotExist(err) {
			rep.Warnings = append(rep.Warnings, "managed xray component removal was incomplete; verify remaining files before reinstall")
		}
	}
	// The managed front is part of the product: stop it and remove its tree and
	// unit even when the caller keeps the configuration. The fragment directory
	// is removed by default so a reinstall starts clean; --keep-nginx-conf
	// opts out.
	ngRep, ngErr := nginx.Uninstall(ctx, nginx.UninstallSpec{
		Root:      paths.Root,
		KeepConf:  spec.KeepNginxConf && !spec.Purge,
		NoService: directRoot,
	})
	if ngErr != nil {
		rep.Warnings = append(rep.Warnings, ngErr.Error())
	} else {
		rep.Removed = append(rep.Removed, ngRep.Removed...)
		rep.ServiceStopped = rep.ServiceStopped || ngRep.ServiceStopped
		rep.ServiceDisabled = rep.ServiceDisabled || ngRep.ServiceDisabled
		rep.ConfigPreserved = rep.ConfigPreserved || ngRep.ConfigPreserved
		rep.Warnings = append(rep.Warnings, ngRep.Warnings...)
	}
	if spec.Purge {
		for _, rel := range []string{configRel, blockStateRel, nginxDirRel, logDirRel, editBackupRel} {
			p, joinErr := joinDir(paths, rel)
			if joinErr != nil {
				if os.IsNotExist(joinErr) {
					continue
				}
				continue
			}
			if err := os.RemoveAll(p); err == nil {
				rep.Removed = append(rep.Removed, rel)
			} else {
				rep.Warnings = append(rep.Warnings, "purge removal was incomplete; verify retained configuration/log directories before considering uninstall complete")
			}
		}
	} else {
		rep.ConfigPreserved = true
	}
	return rep, ngErr
}

// fileState is the prior content, mode, ownership and link target of one
// install target. A rollback must restore ownership as well: the runtime runs
// as an unprivileged user and a root:root 0640 config would become unreadable
// even though the bytes were "restored".
type fileState struct {
	path        string
	data        []byte
	mode        os.FileMode
	uid         int
	gid         int
	link        string
	exists      bool
	missingDirs []string
}

type serviceState struct {
	managed     bool
	unitExisted bool
	enabled     string
	active      string
}

func captureFiles(paths []string) ([]fileState, error) {
	out := make([]fileState, 0, len(paths))
	for _, p := range paths {
		st, err := captureFile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

func captureFile(path string) (fileState, error) {
	st := fileState{path: path, uid: -1, gid: -1, missingDirs: missingDirChain(filepath.Dir(path))}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return fileState{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return fileState{}, err
		}
		st.link, st.exists = target, true
		return st, nil
	}
	if !info.Mode().IsRegular() {
		return fileState{}, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fileState{}, err
	}
	st.data, st.mode, st.exists = b, info.Mode().Perm(), true
	if raw, ok := info.Sys().(*syscall.Stat_t); ok {
		st.uid, st.gid = int(raw.Uid), int(raw.Gid)
	}
	return st, nil
}

// chownFile is a test seam; production restore must run as root to put back a
// root:xray 0640 config that the unprivileged Xray user can still read.
var chownFile = os.Chown

func (s fileState) restore() error {
	if !s.exists {
		if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		removeEmptyDirs(s.missingDirs)
		return nil
	}
	if s.link != "" {
		if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return os.Symlink(s.link, s.path)
	}
	if err := writeFileAtomic(s.path, s.data, s.mode); err != nil {
		return err
	}
	if s.uid >= 0 && s.gid >= 0 {
		if err := chownFile(s.path, s.uid, s.gid); err != nil {
			return err
		}
	}
	return os.Chmod(s.path, s.mode)
}

// missingDirChain returns the not-yet-existing ancestors of dir, deepest first.
// A fresh install creates them; a rollback may remove only the empty ones.
func missingDirChain(dir string) []string {
	var out []string
	for {
		if _, err := os.Lstat(dir); err == nil || !os.IsNotExist(err) {
			return out
		}
		out = append(out, dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			return out
		}
		dir = parent
	}
}

func removeEmptyDirs(dirs []string) {
	for _, dir := range dirs {
		_ = os.Remove(dir)
	}
}

func captureService(ctx context.Context, unitPath, root string, noService bool) serviceState {
	if noService || !serviceManaged(root) {
		return serviceState{}
	}
	st := serviceState{managed: true}
	if _, err := os.Lstat(unitPath); err == nil {
		st.unitExisted = true
	}
	st.enabled = serviceQuery(ctx, "is-enabled", "xray")
	st.active = serviceQuery(ctx, "is-active", "xray")
	return st
}

// restoreTransaction puts back the captured files and service state. When any
// part cannot be restored the error names the remaining manual work; callers
// never report the original failure as if the host were clean.
func restoreTransaction(ctx context.Context, backups []fileState, snap serviceState, logDirMissing []string) error {
	if snap.managed && !snap.unitExisted {
		// A fresh install may have started and enabled the new unit. Stop and
		// disable it before the restored file set removes the unit itself, so
		// no dangling wants/ symlink survives the rollback.
		_ = serviceCommand(ctx, "stop", "xray")
		_ = serviceCommand(ctx, "disable", "xray")
	}
	for i := len(backups) - 1; i >= 0; i-- {
		_ = os.Remove(backups[i].path + ".tmp")
		if err := backups[i].restore(); err != nil {
			return err
		}
	}
	removeEmptyDirs(logDirMissing)
	if err := restoreService(ctx, snap); err != nil {
		return err
	}
	if snap.managed && !snap.unitExisted {
		if err := serviceCommand(ctx, "daemon-reload"); err != nil {
			return err
		}
		if got := serviceQuery(ctx, "is-enabled", "xray"); strings.Contains(got, "enabled") {
			return fmt.Errorf("xray.service is still enabled (%q)", got)
		}
	}
	return nil
}

func restoreService(ctx context.Context, snap serviceState) error {
	if !snap.managed || !snap.unitExisted {
		return nil
	}
	if err := serviceCommand(ctx, "daemon-reload"); err != nil {
		return err
	}
	wantEnabled := strings.Contains(snap.enabled, "enabled")
	if wantEnabled {
		if err := serviceCommand(ctx, "enable", "xray"); err != nil {
			return err
		}
	} else if err := serviceCommand(ctx, "disable", "xray"); err != nil {
		return err
	}
	wantActive := snap.active == "active"
	if wantActive {
		if err := serviceCommand(ctx, "restart", "xray"); err != nil {
			return err
		}
	} else if err := serviceCommand(ctx, "stop", "xray"); err != nil {
		return err
	}
	if gotEnabled := serviceQuery(ctx, "is-enabled", "xray"); strings.Contains(gotEnabled, "enabled") != wantEnabled {
		return fmt.Errorf("service enabled state is %q, want enabled=%v", gotEnabled, wantEnabled)
	}
	if gotActive := serviceQuery(ctx, "is-active", "xray"); (gotActive == "active") != wantActive {
		return fmt.Errorf("service active state is %q, want active=%v", gotActive, wantActive)
	}
	return nil
}

func joinDir(paths host.Paths, rel string) (string, error) {
	p, err := paths.Join(rel, false)
	if err == nil {
		return p, nil
	}
	if os.IsNotExist(err) {
		return paths.Join(rel, true)
	}
	return "", err
}

// newMigrationBackupDir returns the operator-visible directory that will hold
// the bytes a preserved-config migration replaces. The journal records it
// before the directory is created, so crash recovery can remove a partial copy.
func newMigrationBackupDir(paths host.Paths) (string, error) {
	base, err := joinDir(paths, editBackupRel)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "migrate-"+time.Now().UTC().Format("20060102T150405")), nil
}

// writeMigrationBackup keeps the bytes a preserved-config migration replaces in
// the same operator-visible backup root the edit and traffic-block paths use.
// The install journal is transaction state and disappears on commit; this copy
// survives so a manual rollback never depends on the tool. A failed write
// removes the half-written directory instead of leaving a partial manifest.
func writeMigrationBackup(dir, configPath string, original, migrated []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, "config.json"), original, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	manifest, _ := json.MarshalIndent(map[string]any{
		"configPath": configPath,
		"reason":     "preserved runtime config migrated with the Xray 26.11 Freedom allow finalRules default",
		"oldSha256":  store.HashBytes(original),
		"newSha256":  store.HashBytes(migrated),
		"createdAt":  time.Now().UTC().Format(time.RFC3339),
	}, "", "  ")
	manifest = append(manifest, '\n')
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	return nil
}

// removeMigrationBackup deletes a migration backup whose transaction was rolled
// back. Removal is best-effort: the rollback itself already restored the live
// bytes, and a leftover directory is reported through the journal rather than
// turned into a second failure.
func removeMigrationBackup(dir string) {
	if dir == "" {
		return
	}
	_ = os.RemoveAll(dir)
}

func requireWriteAccess(paths host.Paths, ack bool) error {
	return host.RequireSystemWrite(paths.Root, ack)
}

func ensureServiceAccount(ctx context.Context) (string, error) {
	if res, err := host.Run(ctx, host.ExecSpec{Path: "id", Args: []string{"-u", "xray"}}); err == nil && res.ExitCode == 0 {
		return "xray", nil
	}
	if res, err := host.Run(ctx, host.ExecSpec{Path: "groupadd", Args: []string{"--system", "xray"}}); err != nil || res.ExitCode != 0 {
		return "", fmt.Errorf("create xray group failed: %s", strings.TrimSpace(res.Stderr))
	}
	if res, err := host.Run(ctx, host.ExecSpec{Path: "useradd", Args: []string{
		"--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--gid", "xray", "xray",
	}}); err != nil || res.ExitCode != 0 {
		return "", fmt.Errorf("create xray user failed: %s", strings.TrimSpace(res.Stderr))
	}
	return "xray", nil
}

func uidOf(name string) int {
	if u, err := user.Lookup(name); err == nil {
		var uid int
		if _, err := fmt.Sscanf(u.Uid, "%d", &uid); err == nil {
			return uid
		}
	}
	return -1
}

func groupID(name string) int {
	if g, err := user.LookupGroup(name); err == nil {
		var gid int
		if _, err := fmt.Sscanf(g.Gid, "%d", &gid); err == nil {
			return gid
		}
	}
	return -1
}

// ensureServiceReadableDir gives the service account's group traverse+read on
// a directory that holds files the unit must open, without widening it to
// other users. Ownership stays root-owned; only the group changes.
func ensureDirectoryTraverse(dir string) {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return
	}
	_ = os.Chmod(dir, fi.Mode().Perm()|0o111)
}

func ensureServiceReadableDir(dir string, gid int) {
	if gid < 0 {
		return
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Gid) != gid {
		if err := os.Chown(dir, -1, gid); err != nil {
			return
		}
	}
	if perm := fi.Mode().Perm(); perm&0o050 != 0o050 {
		_ = os.Chmod(dir, perm|0o050)
	}
}

func unitContent(bin, config, account string) string {
	userLine := ""
	if account != "" {
		userLine = "User=" + account + "\nGroup=" + account + "\n"
	}
	return fmt.Sprintf(`[Unit]
Description=Xray Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
%sCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=%s run -config %s
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
`, userLine, bin, config)
}

// service and waitActive are seams so the edit transaction can be exercised
// without systemd in sandbox tests.
var service = func(ctx context.Context, args ...string) error {
	res, err := host.Run(ctx, host.ExecSpec{Path: "systemctl", Args: args, Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl %s failed (exit %d): %s", strings.Join(args, " "), res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func queryService(ctx context.Context, args ...string) string {
	res, err := host.Run(ctx, host.ExecSpec{Path: "systemctl", Args: args, Timeout: 10 * time.Second})
	if err != nil {
		return "unknown"
	}
	out := strings.TrimSpace(res.Stdout)
	if out == "" {
		return fmt.Sprintf("exit-%d", res.ExitCode)
	}
	return out
}

var waitActive = func(ctx context.Context) string {
	state := ""
	for i := 0; i < 20; i++ {
		state = serviceQuery(ctx, "is-active", "xray")
		if state == "failed" {
			return state
		}
		if state == "active" {
			// systemd marks a unit active as soon as ExecStart is forked, so a
			// service that dies on a config error still reports "active" for one
			// poll. Require a settled second observation before declaring success,
			// otherwise a broken restart is reported as applied.
			time.Sleep(400 * time.Millisecond)
			if confirm := serviceQuery(ctx, "is-active", "xray"); confirm == "active" {
				return confirm
			}
			continue
		}
		time.Sleep(250 * time.Millisecond)
	}
	return state
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Best-effort directory durability; some filesystems do not support fsync
	// on a directory even though the rename itself succeeded.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func classifyConfig(raw []byte) (mode, transport string, err error) {
	var root struct {
		Inbounds []struct {
			StreamSettings struct {
				Network  string `json:"network"`
				Security string `json:"security"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		return "", "", err
	}
	if len(root.Inbounds) == 0 {
		return "", "", fmt.Errorf("config has no inbounds")
	}
	network, security := root.Inbounds[0].StreamSettings.Network, root.Inbounds[0].StreamSettings.Security
	switch security {
	case "reality":
		return xraycfg.ModeReality, xraycfg.TransportRaw, nil
	case "tls":
		return xraycfg.ModeTLS, network, nil
	default:
		return xraycfg.ModeNone, network, nil
	}
}

// promoteFrontMode re-attaches the mode classifyConfig cannot see. A TLS
// install behind the managed front has a loopback inbound with security "none",
// and a Reality front looks like a direct Reality node; only the presence of
// 00-xray.conf proves the installation is fronted. Without this, a repeat
// install with --keep-config classifies the preserved runtime as direct and
// leaves the managed Nginx stopped.
func promoteFrontMode(paths host.Paths, mode, transport string) (string, string) {
	if mode != xraycfg.ModeReality && mode != xraycfg.ModeNone {
		return mode, transport
	}
	mainConf, err := paths.Join(filepath.Join(nginxDirRel, nginx.MainConf), false)
	if err != nil {
		return mode, transport
	}
	if _, err := os.Stat(mainConf); err != nil {
		return mode, transport
	}
	if mode == xraycfg.ModeReality {
		if realityBackends(filepath.Dir(mainConf)) > 1 {
			return xraycfg.ModeRealityBalance, transport
		}
		return xraycfg.ModeRealityNginx, transport
	}
	return xraycfg.ModeTLS, transport
}

// engineVersion reports the Xray version the way Bash records it: the second
// field of `xray version`. A failure is not fatal; the snapshot simply omits
// the version instead of failing the install. Tests replace it to stay
// independent of the host binary.
var engineVersion = func(ctx context.Context, bin string) string {
	res, err := host.Run(ctx, host.ExecSpec{Path: bin, Args: []string{"version"}, Timeout: 30 * time.Second})
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	fields := strings.Fields(res.Stdout)
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

// realityOrigin reads the effective Reality target and serverNames from the
// runtime config, so the metadata snapshot also describes adopted configs
// rather than only what the current request asked for.
func realityOrigin(raw []byte) (target string, serverNames []string) {
	var doc struct {
		Inbounds []struct {
			StreamSettings struct {
				Security        string `json:"security"`
				RealitySettings struct {
					Target      string   `json:"target"`
					Dest        string   `json:"dest"`
					ServerNames []string `json:"serverNames"`
				} `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil
	}
	for _, in := range doc.Inbounds {
		if in.StreamSettings.Security != "reality" {
			continue
		}
		rs := in.StreamSettings.RealitySettings
		target = rs.Target
		if target == "" {
			target = rs.Dest
		}
		return target, append([]string(nil), rs.ServerNames...)
	}
	return "", nil
}

// adoptFrontPort keeps an adopted Nginx front on the port it already serves.
// Generate fills the TLS public port with 443 when it is unset, so without this
// a --keep-config reinstall moves an existing 8443 front and records
// metadata.install.port=443 even though the operator changed nothing.
func adoptFrontPort(spec *InstallSpec, paths host.Paths) {
	if spec.PublicPort != 0 {
		return
	}
	mainConf, err := paths.Join(filepath.Join(nginxDirRel, nginx.MainConf), false)
	if err == nil {
		if body, readErr := os.ReadFile(mainConf); readErr == nil {
			if port := listenPort(string(body), 0); port > 0 {
				spec.PublicPort = port
				return
			}
		}
	}
	// An external Nginx (or a front whose main config is missing) is not in the
	// managed tree, so the recorded install port is the only evidence of the
	// front the operator already runs. Without it Generate falls back to 443 and
	// a --keep-config reinstall silently records the wrong public entry.
	meta, _, metaErr := store.LoadMetadata(paths)
	if metaErr == nil && meta.Install != nil && meta.Install.Port > 0 {
		spec.PublicPort = meta.Install.Port
	}
}

// adoptRedirectPort keeps the managed HTTP->HTTPS listener of an adopted TLS
// front when a --keep-config reinstall omits --redirect-port. The fragment is
// the live truth; metadata is the fallback for external-front layouts.
func adoptRedirectPort(spec *InstallSpec, paths host.Paths) {
	if spec.RedirectPort != 0 || !strings.EqualFold(spec.Mode, xraycfg.ModeTLS) {
		return
	}
	if frag, err := paths.Join(filepath.Join(nginxDirRel, "01-xray-80.conf"), false); err == nil {
		if body, readErr := os.ReadFile(frag); readErr == nil {
			if port := listenPort(string(body), 0); port > 0 {
				spec.RedirectPort = port
				return
			}
		}
	}
	if meta, _, metaErr := store.LoadMetadata(paths); metaErr == nil && meta.Install != nil && meta.Install.RedirectPort > 0 {
		spec.RedirectPort = meta.Install.RedirectPort
	}
}

// installPort is the port clients dial, mirroring Bash's install_config "port":
// the managed Nginx front when the mode has one, the Xray inbound otherwise.
// Explicit flags win so a reinstall that moves the front records the new value,
// and a preserved config reports where it really listens.
func installPort(spec InstallSpec, config []byte, nginxDir string) int {
	if spec.PublicPort > 0 {
		return spec.PublicPort
	}
	if nginxDir != "" {
		if body, err := os.ReadFile(filepath.Join(nginxDir, nginx.MainConf)); err == nil {
			if port := listenPort(string(body), 0); port > 0 {
				return port
			}
		}
	}
	if spec.Port > 0 {
		return spec.Port
	}
	return firstInboundPort(config)
}

// adoptRuntimeSettings fills unset transport settings from the config being
// adopted. Generated Nginx fragments must point at the ports and paths the
// preserved inbounds really use; the generator defaults (10000+, /ray) belong
// to a fresh layout and would break traffic after a Bash takeover.
func adoptRuntimeSettings(spec *InstallSpec, raw []byte) {
	var doc struct {
		Inbounds []struct {
			Port           any `json:"port"`
			StreamSettings struct {
				Network    string `json:"network"`
				WSSettings struct {
					Path string `json:"path"`
				} `json:"wsSettings"`
				GRPCSettings struct {
					ServiceName string `json:"serviceName"`
				} `json:"grpcSettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	for _, in := range doc.Inbounds {
		port := 0
		switch v := in.Port.(type) {
		case float64:
			port = int(v)
		case string:
			p, err := strconv.Atoi(v)
			if err != nil {
				continue
			}
			port = p
		}
		if port <= 0 {
			continue
		}
		switch in.StreamSettings.Network {
		case "ws":
			if spec.WSPort == 0 {
				spec.WSPort = port
			}
			if spec.Path == "" {
				spec.Path = in.StreamSettings.WSSettings.Path
			}
		case "grpc":
			if spec.GRPCPort == 0 {
				spec.GRPCPort = port
			}
			if spec.ServiceName == "" {
				spec.ServiceName = in.StreamSettings.GRPCSettings.ServiceName
			}
		case "xhttp":
			if spec.XHTTPPort == 0 {
				spec.XHTTPPort = port
			}
		}
	}
}

// reuseRewriteIdentity carries the existing primary user email/UUID and the
// transport path/serviceName across an explicit --rewrite-config mode switch.
// Values already provided in the spec always win; malformed or empty fields
// are simply skipped so a corrupt legacy config cannot block a rewrite.
func reuseRewriteIdentity(spec *InstallSpec, raw []byte) {
	var doc struct {
		Inbounds []struct {
			StreamSettings struct {
				Network    string `json:"network"`
				WSSettings struct {
					Path string `json:"path"`
				} `json:"wsSettings"`
				GRPCSettings struct {
					ServiceName string `json:"serviceName"`
				} `json:"grpcSettings"`
				XHTTPSettings struct {
					Path string `json:"path"`
				} `json:"xhttpSettings"`
			} `json:"streamSettings"`
			Settings struct {
				Clients []struct {
					ID    string `json:"id"`
					Email string `json:"email"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	for _, in := range doc.Inbounds {
		if spec.UUID == "" {
			for _, c := range in.Settings.Clients {
				if c.ID != "" {
					spec.UUID = c.ID
					break
				}
			}
		}
		if spec.Email == "" {
			for _, c := range in.Settings.Clients {
				if c.Email != "" {
					spec.Email = c.Email
					break
				}
			}
		}
		switch in.StreamSettings.Network {
		case "ws":
			if spec.Path == "" {
				spec.Path = in.StreamSettings.WSSettings.Path
			}
		case "grpc":
			if spec.ServiceName == "" {
				spec.ServiceName = in.StreamSettings.GRPCSettings.ServiceName
			}
		case "xhttp":
			if spec.Path == "" {
				spec.Path = in.StreamSettings.XHTTPSettings.Path
			}
		}
	}
}

// firstInboundPort reads the port the runtime config listens on. Xray accepts
// both a number and a numeric string there, and so does Bash when it backfills
// install_config from the runtime.
func firstInboundPort(raw []byte) int {
	var doc struct {
		Inbounds []struct {
			Port any `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0
	}
	for _, in := range doc.Inbounds {
		switch v := in.Port.(type) {
		case float64:
			return int(v)
		case string:
			if port, err := strconv.Atoi(v); err == nil {
				return port
			}
		}
	}
	return 0
}

func tlsLabel(mode string) string {
	switch mode {
	case xraycfg.ModeReality, xraycfg.ModeRealityNginx, xraycfg.ModeRealityBalance:
		return "Reality"
	case xraycfg.ModeTLS:
		return "TLS"
	default:
		return "None"
	}
}

// publicShareHost mirrors Bash install_config.json host selection: an explicit
// --domain wins; no-TLS installs use a concrete listen address or the local IP;
// Reality always dials the server's real local IP (Bash install_config_reality
// writes host=local_ip), never the camouflage serverName/target.
func publicShareHost(spec InstallSpec, serverNames []string, target string) string {
	if d := strings.TrimSpace(spec.Domain); d != "" {
		return d
	}
	mode := strings.ToLower(strings.TrimSpace(spec.Mode))
	if mode == xraycfg.ModeNone {
		if l := strings.TrimSpace(spec.Listen); l != "" && l != "0.0.0.0" && l != "::" && l != "[::]" {
			return l
		}
		if sh := strings.TrimSpace(spec.ShareHost); sh != "" {
			return sh
		}
		if li := strings.TrimSpace(spec.LocalIP); li != "" {
			return li
		}
	}
	if mode == xraycfg.ModeReality || mode == xraycfg.ModeRealityNginx || mode == xraycfg.ModeRealityBalance {
		if sh := strings.TrimSpace(spec.ShareHost); sh != "" {
			return sh
		}
		return strings.TrimSpace(spec.LocalIP)
	}
	for _, sn := range serverNames {
		if sn = strings.TrimSpace(sn); sn != "" {
			return sn
		}
	}
	if host, _, ok := strings.Cut(strings.TrimSpace(target), ":"); ok && host != "" {
		return host
	}
	return ""
}
