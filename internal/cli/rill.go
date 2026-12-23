package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/rill"
)

// rillRun is the external-command seam so tests can assert the exact manager,
// helper and installer invocations without a live Rill payload.
var rillRun = host.Run

// rillDownload fetches one release asset into dest. It is bounded by ctx.
func rillDownload(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := host.NewDownloadClient(120 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: unexpected HTTP status %d", url, resp.StatusCode)
	}
	tmp := dest + ".partial"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// Release assets (bundle/helper) are tens of MB; a hard cap prevents an
	// unexpected or hostile origin from filling the disk before digest checks.
	const maxReleaseAssetBytes = 512 << 20
	written, err := io.Copy(f, io.LimitReader(resp.Body, maxReleaseAssetBytes+1))
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if written > maxReleaseAssetBytes {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("download %s exceeds %d bytes", url, maxReleaseAssetBytes)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

func rillPrintError(opts Options, format string, args ...any) int {
	fmt.Fprintf(opts.Err, format, args...)
	return 8
}

// rillCommand dispatches the Rill status and management surface. Mutating
// commands reuse the host write gate; read-only commands never require root.
func rillCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "cli.help.rill")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "status":
		return rillStatusCommand(opts, cfg, rest)
	case "rillml":
		return rillMLCommand(ctx, opts, cfg, rest)
	case "verify", "verify-static", "diagnose", "timeline", "fuse-ack":
		if rc, ok := checkFlags(opts, cfg, rest, "rill "+sub); ok && rc != 0 {
			return rc
		}
		cfg.json = cfg.json || hasFlag(rest, "--json")
		write := sub == "fuse-ack"
		return rillInvokeCommand(ctx, opts, cfg, sub, rillManagerArgs(sub, nil), write, rest)
	case "mode":
		if rc, ok := checkFlags(opts, cfg, rest, "rill mode"); ok && rc != 0 {
			return rc
		}
		cfg.json = cfg.json || hasFlag(rest, "--json")
		value, ok := rillSingleValue(rest)
		if !ok || !oneOf(value, "observe-only", "normal", "safe-disabled") {
			return usage(opts, cfg.lang, "cli.rill.usage.mode")
		}
		return rillInvokeCommand(ctx, opts, cfg, "mode", []string{"apply-mode", value}, true, rest)
	case "route-stage":
		if rc, ok := checkFlags(opts, cfg, rest, "rill route-stage"); ok && rc != 0 {
			return rc
		}
		cfg.json = cfg.json || hasFlag(rest, "--json")
		value, ok := rillSingleValue(rest)
		if !ok || !oneOf(value, "observe", "assist", "auto") {
			return usage(opts, cfg.lang, "cli.rill.usage.route")
		}
		return rillInvokeCommand(ctx, opts, cfg, "route-stage", []string{"route-stage", value}, true, rest)
	case "auto":
		if len(rest) == 0 {
			return usage(opts, cfg.lang, "cli.rill.usage.auto")
		}
		mode, flags := rest[0], rest[1:]
		var managerArgs []string
		write := false
		switch mode {
		case "status":
			managerArgs = []string{"auto-status"}
		case "confirm":
			managerArgs, write = []string{"auto-confirm"}, true
		case "revoke":
			managerArgs, write = []string{"auto-revoke"}, true
		default:
			return usage(opts, cfg.lang, "cli.rill.usage.auto")
		}
		if rc, ok := checkFlags(opts, cfg, flags, "rill auto "+mode); ok && rc != 0 {
			return rc
		}
		cfg.json = cfg.json || hasFlag(flags, "--json")
		return rillInvokeCommand(ctx, opts, cfg, "auto "+mode, managerArgs, write, flags)
	case "self-check", "host-health", "post-verify", "reload-manager", "sync-helpers",
		"candidate-guard", "reconcile", "reconfigure", "download-candidate",
		"replace-candidate", "refresh-main", "units", "candidate-failure":
		return rillNativeCommand(ctx, opts, cfg, sub, rest)
	case "install":
		if rc, ok := checkFlags(opts, cfg, rest, "rill install"); ok && rc != 0 {
			return rc
		}
		cfg.json = cfg.json || hasFlag(rest, "--json")
		return rillInstallCommand(ctx, opts, cfg, rest)
	case "uninstall":
		if rc, ok := checkFlags(opts, cfg, rest, "rill uninstall"); ok && rc != 0 {
			return rc
		}
		cfg.json = cfg.json || hasFlag(rest, "--json")
		return rillUninstallCommand(ctx, opts, cfg, rest)
	default:
		return usage(opts, cfg.lang, "cli.help.rill")
	}
}

func rillManagerArgs(sub string, value []string) []string {
	switch sub {
	case "verify":
		return []string{"verify-live"}
	case "diagnose":
		return []string{"runtime-forward", "diagnose"}
	case "timeline":
		return []string{"runtime-forward", "timeline"}
	case "fuse-ack":
		return []string{"fuse-ack"}
	}
	return append([]string{}, value...)
}

func oneOf(value string, allowed ...string) bool {
	for _, item := range allowed {
		if value == item {
			return true
		}
	}
	return false
}

func rillSingleValue(args []string) (string, bool) {
	positional := []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if _, _, hasInline, _ := splitFlagToken(a); !hasInline && (a == "--container" || a == "--json" || a == "--help" || a == "-h") {
				continue
			}
			continue
		}
		positional = append(positional, a)
	}
	if len(positional) != 1 {
		return "", false
	}
	return positional[0], true
}

func rillStatusCommand(opts Options, cfg config, args []string) int {
	if rc, ok := checkFlags(opts, cfg, args, "rill status"); ok && rc != 0 {
		return rc
	}
	cfg.root = rillRoot(cfg, args)
	cfg.json = cfg.json || hasFlag(args, "--json")
	info := legacybridge.RillStatus(cfg.root)
	if cfg.json {
		return writeJSON(opts, map[string]any{"schemaVersion": 1, "rill": info})
	}
	fmt.Fprintf(opts.Out, "installed=%t status=%s enabled=%t mode=%s observationAge=%ds\n",
		info.Installed, info.Status, info.Enabled, info.Mode, info.ObservationAgeSeconds)
	if info.Binary != "" {
		fmt.Fprintf(opts.Out, "binary=%s config=%s observation=%s\n", info.Binary, info.ConfigPath, info.ObservationPath)
	}
	if info.Warning != "" {
		fmt.Fprintf(opts.Out, "warning=%s\n", info.Warning)
	}
	return 0
}

// rillRoot resolves the effective root for a Rill command. The menu passes
// --sandbox so sandbox sessions stay isolated from the real host root.
func rillRoot(cfg config, args []string) string {
	if root := flagValue(args, "--sandbox"); root != "" {
		return root
	}
	return cfg.root
}

func rillManagerEnv(p rill.Paths) []string {
	env := []string{}
	if p.Root != "/" {
		env = append(env,
			"RILL_XRAY_AGENT_HOME="+p.Home,
			"RILL_XRAY_AGENT_CONFIG="+p.Config,
			"RILL_XRAY_AGENT_STATE="+p.State,
			"RILL_XRAY_AGENT_STATUS="+p.Observation,
		)
	}
	if override := os.Getenv("RILL_XRAY_AGENT_MANAGE"); override != "" {
		env = append(env, "RILL_XRAY_AGENT_MANAGE="+override)
	}
	return env
}

func rillScriptEnv(p rill.Paths) []string {
	env := []string{}
	if p.Root != "/" {
		env = append(env, "DESTDIR="+p.Root)
	}
	if override := os.Getenv("RILL_XRAY_AGENT_MANAGE"); override != "" {
		env = append(env, "RILL_XRAY_AGENT_MANAGE="+override)
	}
	if override := os.Getenv("RILL_XRAY_AGENT_INSTALL_HELPER"); override != "" {
		env = append(env, "RILL_XRAY_AGENT_INSTALL_HELPER="+override)
	}
	return env
}

// rillRequireWrite enforces root and the host write gate for mutating Rill
// commands. Sandbox roots still need their disposable marker.
func rillRequireWrite(opts Options, cfg config, args []string) int {
	if cfg.root == "/" && os.Geteuid() != 0 {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "permission", "root required"))
		return 5
	}
	if err := host.RequireSystemWrite(cfg.root, hasFlag(args, "--container")); err != nil {
		return fail(opts, cfg, err)
	}
	return 0
}

func rillInvokeCommand(ctx context.Context, opts Options, cfg config, sub string, managerArgs []string, write bool, flags []string) int {
	if write {
		if rc := rillRequireWrite(opts, cfg, flags); rc != 0 {
			return rc
		}
	}
	p := rill.NewPaths(rillRoot(cfg, flags))
	if err := rill.ValidateScriptFile(p.Manage); err != nil {
		if os.IsNotExist(err) {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.managerUnavailable", p.Manage))
			return 6
		}
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.managerUnavailable", err))
		return 6
	}
	info, err := os.Stat(p.Manage)
	if err != nil || info.Mode().Perm()&0o111 == 0 {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.managerUnavailable", p.Manage))
		return 6
	}
	if sub == "verify-static" {
		if err := rill.StaticVerify(ctx, p.Root, rillRun, rillManagerEnv(p)); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.commandFailed", 1, err.Error()))
			return 8
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{
				"schemaVersion": 1,
				"ok":            true,
				"subcommand":    "verify-static",
				"mode":          "static",
				"root":          p.Root,
				"exitCode":      0,
			})
		}
		fmt.Fprintf(opts.Out, "rill verify-static: mode=static root=%s status=ok\n", p.Root)
		return 0
	}
	res, err := rillRun(ctx, host.ExecSpec{
		Path:    p.Manage,
		Args:    managerArgs,
		Env:     rillManagerEnv(p),
		Timeout: 120 * time.Second,
	})
	if err != nil {
		return rillPrintError(opts, "%s\n", err.Error())
	}
	if res.ExitCode != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(res.Stdout)
		}
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.commandFailed", res.ExitCode, detail))
		return 8
	}
	if cfg.json {
		trimmed := strings.TrimSpace(res.Stdout)
		if trimmed != "" && json.Valid([]byte(trimmed)) {
			fmt.Fprintln(opts.Out, trimmed)
			return 0
		}
		payload := map[string]any{
			"schemaVersion": 1,
			"subcommand":    sub,
			"exitCode":      0,
		}
		if trimmed != "" {
			payload["output"] = trimmed
		}
		return writeJSON(opts, payload)
	}
	if res.Stdout != "" {
		fmt.Fprint(opts.Out, res.Stdout)
		if !strings.HasSuffix(res.Stdout, "\n") {
			fmt.Fprintln(opts.Out)
		}
	}
	if res.Stderr != "" {
		fmt.Fprint(opts.Err, res.Stderr)
	}
	return 0
}

type rillInstallReport struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	Root          string `json:"root"`
	State         string `json:"state"`
	Upgrade       bool   `json:"upgrade"`
	BundleSha256  string `json:"bundleSha256"`
	HelperSha256  string `json:"helperSha256"`
	Release       string `json:"release,omitempty"`
}

func rillInstallCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	cfg.root = rillRoot(cfg, args)
	if !hasFlag(args, "--yes") {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.confirmInstall"))
		return 1
	}
	if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
		return rc
	}
	p := rill.NewPaths(cfg.root)
	value := func(flag, env string) string {
		if v := flagValue(args, "--"+flag); v != "" {
			return v
		}
		return os.Getenv(env)
	}
	bundle := value("bundle", "RILL_XRAY_AGENT_BUNDLE_FILE")
	releaseVersion := flagValue(args, "--release-version")
	if bundle == "" && releaseVersion == "" {
		return usage(opts, cfg.lang, "cli.rill.installInput")
	}
	triple, asset, ok := rill.HostTriple()
	if !ok {
		return usage(opts, cfg.lang, "cli.rill.unsupportedArch")
	}
	pinPath := flagValue(args, "--pin")
	if pinPath == "" {
		pinPath = os.Getenv("RILL_XRAY_AGENT_PIN")
	}
	var pin *rill.Pin
	if pinPath != "" {
		loaded, err := rill.LoadPin(pinPath)
		if err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		pin = &loaded
	}

	tmpDir, err := os.MkdirTemp("", "idleleo-rill-install-*")
	if err != nil {
		return rillPrintError(opts, "%s\n", err.Error())
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer host.SecureRemove(tmpDir)

	var (
		bundleSHA string
		helper    string
		helperSHA string
	)
	if releaseVersion != "" {
		if err := rill.ValidateReleaseVersion(releaseVersion); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		base := flagValue(args, "--release-base-url")
		if base == "" {
			base = "https://github.com/hello-yunshu/Xray_bash_onekey/releases/download/v" + releaseVersion
		}
		base = strings.TrimRight(base, "/")
		sumsPath := filepath.Join(tmpDir, "SHA256SUMS")
		if err := rillDownload(ctx, base+"/SHA256SUMS", sumsPath); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		sumsRaw, err := os.ReadFile(sumsPath)
		if err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		if pin == nil {
			// Without an operator pin, SHA256SUMS must carry a detached
			// Ed25519 signature from the embedded release trust anchor;
			// SUMS and assets from the same mutable origin are not a trust root.
			sigPath := filepath.Join(tmpDir, "SHA256SUMS.sig")
			if err := rillDownload(ctx, base+"/SHA256SUMS.sig", sigPath); err != nil {
				fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed",
					"SHA256SUMS.sig unavailable; pass --pin to anchor the bundle ("+err.Error()+")"))
				return 8
			}
			sigRaw, readErr := os.ReadFile(sigPath)
			if readErr != nil {
				fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", readErr.Error()))
				return 8
			}
			if err := release.VerifyDetachedEd25519(sumsRaw, string(sigRaw)); err != nil {
				fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", "SHA256SUMS signature: "+err.Error()))
				return 8
			}
		}
		bundleSHA, err = rill.ParseSHA256SUMS(sumsRaw, "rill-xray-agent-xray-bundle.tar.gz")
		if err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		helperSHA, err = rill.ParseSHA256SUMS(sumsRaw, asset)
		if err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		if pin != nil {
			if pin.BundleSha256 != bundleSHA {
				fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed",
					fmt.Sprintf("release bundle sha256 %s conflicts with pin %s", bundleSHA, pin.BundleSha256)))
				return 8
			}
			if pinned, ok := pin.NativeHelpers[triple]; ok && pinned.SHA256 != helperSHA {
				fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed",
					fmt.Sprintf("release helper sha256 %s conflicts with pin %s", helperSHA, pinned.SHA256)))
				return 8
			}
		}
		bundle = filepath.Join(tmpDir, "rill-xray-agent-xray-bundle.tar.gz")
		if err := rillDownload(ctx, base+"/rill-xray-agent-xray-bundle.tar.gz", bundle); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		if err := rill.VerifyDigest(bundle, bundleSHA); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		helper = filepath.Join(tmpDir, asset)
		if err := rillDownload(ctx, base+"/"+asset, helper); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		if err := os.Chmod(helper, 0o700); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		if err := rill.VerifyDigest(helper, helperSHA); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
	} else {
		bundleSHA = value("bundle-sha256", "RILL_XRAY_AGENT_BUNDLE_SHA256")
		if bundleSHA == "" && pin != nil {
			bundleSHA = pin.BundleSha256
		}
		if rill.ValidSHA256(bundleSHA) == false {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", "missing or invalid trusted bundle SHA-256"))
			return 8
		}
		if err := rill.VerifyDigest(bundle, bundleSHA); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
		helper = value("helper", "RILL_XRAY_AGENT_HELPER_FILE")
		helperSHA = value("helper-sha256", "RILL_XRAY_AGENT_HELPER_SHA256")
		if pin != nil {
			pinned, ok := pin.NativeHelpers[triple]
			if helper != "" {
				if !rill.ValidSHA256(helperSHA) {
					fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", "helper SHA-256 is required with --helper"))
					return 8
				}
				if ok && pinned.SHA256 != helperSHA {
					fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed",
						fmt.Sprintf("helper digest %s conflicts with pin %s", helperSHA, pinned.SHA256)))
					return 8
				}
			} else {
				if !ok || pinned.Asset != asset || !rill.ValidSHA256(pinned.SHA256) {
					fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed",
						fmt.Sprintf("pin has no %s entry for %s", asset, triple)))
					return 8
				}
				helperSHA = pinned.SHA256
				helper = filepath.Join(tmpDir, asset)
				if err := rill.ExtractHelper(bundle, triple, helper); err != nil {
					fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
					return 8
				}
			}
		} else if helper == "" {
			return usage(opts, cfg.lang, "cli.rill.installInput")
		}
		if err := rill.VerifyDigest(helper, helperSHA); err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.trustFailed", err.Error()))
			return 8
		}
	}

	upgrade := hasFlag(args, "--upgrade")
	if info, statErr := os.Stat(p.Binary); statErr == nil && info.Mode().IsRegular() {
		upgrade = true
	}
	tree := filepath.Join(tmpDir, "tree")
	if err := os.Mkdir(tree, 0o700); err != nil {
		return rillPrintError(opts, "%s\n", err.Error())
	}
	res, err := rillRun(ctx, host.ExecSpec{
		Path:    helper,
		Args:    []string{"bundle", "--file", bundle, "--sha256", bundleSHA, "--extract", tree},
		Timeout: 180 * time.Second,
	})
	if err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.installFailed", err.Error()))
		return 8
	}
	if res.ExitCode != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(res.Stdout)
		}
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.installFailed", fmt.Sprintf("helper exit %d: %s", res.ExitCode, detail)))
		return 8
	}
	installer := filepath.Join(tree, "scripts", "rill_xray_agent_install.sh")
	if err := rill.ValidateScriptFile(installer); err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.installFailed", err.Error()))
		return 8
	}
	check, err := rillRun(ctx, host.ExecSpec{Path: "bash", Args: []string{"-n", installer}, Timeout: 30 * time.Second})
	if err != nil || check.ExitCode != 0 {
		detail := strings.TrimSpace(check.Stderr)
		if err == nil && detail == "" {
			detail = errString(err)
		}
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.installFailed", detail))
		return 8
	}
	installerArgs := []string{installer}
	if upgrade {
		installerArgs = append(installerArgs, "--upgrade")
	}
	env := rillScriptEnv(p)
	env = append(env, "RILL_XRAY_AGENT_INSTALL_HELPER="+helper)
	res, err = rillRun(ctx, host.ExecSpec{Path: "bash", Args: installerArgs, Env: env, Timeout: 300 * time.Second})
	if err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.installFailed", err.Error()))
		return 8
	}
	if res.ExitCode != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(res.Stdout)
		}
		if detail != "" {
			fmt.Fprintln(opts.Err, detail)
		}
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.installFailed", fmt.Sprintf("installer exit %d", res.ExitCode)))
		return 8
	}
	report := rillInstallReport{
		SchemaVersion: 1, Action: "install", Root: cfg.root, State: "installed",
		Upgrade: upgrade, BundleSha256: bundleSHA, HelperSha256: helperSHA, Release: releaseVersion,
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "rill install: state=installed upgrade=%t bundleSha256=%s helperSha256=%s\n",
		report.Upgrade, report.BundleSha256, report.HelperSha256)
	return 0
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func rillUninstallCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	cfg.root = rillRoot(cfg, args)
	p := rill.NewPaths(cfg.root)
	if hasFlag(args, "--abort") {
		rill.AbortUninstall(cfg.root, "operator aborted")
		if cfg.json {
			return writeJSON(opts, map[string]any{"schemaVersion": 1, "action": "uninstall-abort", "status": "aborted"})
		}
		fmt.Fprintln(opts.Out, "rill uninstall: state=aborted data=preserved")
		return 0
	}
	if !p.Installed() {
		if cfg.json {
			return writeJSON(opts, map[string]any{"schemaVersion": 1, "action": "uninstall", "installed": false, "purged": hasFlag(args, "--purge")})
		}
		fmt.Fprintln(opts.Out, "installed=false")
		return 0
	}
	if !hasFlag(args, "--yes") {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.confirmUninstall"))
		return 1
	}
	if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
		return rc
	}
	if err := rill.ValidateScriptFile(p.UninstallScript); err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.uninstallScriptUnavailable", err.Error()))
		return 6
	}
	purge := hasFlag(args, "--purge")
	// Go-native two-phase intent: freeze Rill in observe-only and persist the
	// durable prepared intent BEFORE invoking the bundle uninstall script.
	prep, prepared, prepErr := rill.PrepareUninstall(cfg.root)
	if prepErr != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.uninstallFailed", prepErr.Error()))
		return 8
	}
	_ = prep
	if !prepared {
		// No config file exists; still continue with best-effort script cleanup
		// without a prepared intent.
	}
	scriptArgs := []string{p.UninstallScript}
	if purge {
		scriptArgs = append(scriptArgs, "--purge")
	}
	res, err := rillRun(ctx, host.ExecSpec{
		Path:    "bash",
		Args:    scriptArgs,
		Env:     rillScriptEnv(p),
		Timeout: 180 * time.Second,
	})
	if err != nil {
		rill.AbortUninstall(cfg.root, err.Error())
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.uninstallFailed", err.Error()))
		return 8
	}
	if res.ExitCode != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(res.Stdout)
		}
		if detail != "" {
			fmt.Fprintln(opts.Err, detail)
		}
		rill.AbortUninstall(cfg.root, fmt.Sprintf("uninstall script exit %d", res.ExitCode))
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.uninstallFailed", fmt.Sprintf("uninstall script exit %d", res.ExitCode)))
		return 8
	}
	// Persist the committed intent and converge any remaining Go-managed
	// artifacts (units, runtime dirs) after the bundle script succeeds.
	commit, commitErr := rill.CommitUninstall(cfg.root, false)
	if commitErr != nil {
		rill.AbortUninstall(cfg.root, commitErr.Error())
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.uninstallFailed", commitErr.Error()))
		return 8
	}
	if cfg.json {
		return writeJSON(opts, map[string]any{
			"schemaVersion": 1, "action": "uninstall", "installed": true,
			"purged": purge, "exitCode": 0, "phases": commit.Phases,
			"intentPath": commit.IntentPath, "removed": commit.Removed,
		})
	}
	fmt.Fprintf(opts.Out, "rill uninstall: state=removed purged=%t phases=%s\n", purge, strings.Join(commit.Phases, ","))
	return 0
}

func rillMLCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	if rc, ok := checkFlags(opts, cfg, args, "rill rillml"); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	action := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			name, _, inline, _ := splitFlagToken(a)
			if (name == "--sandbox" || name == "--root") && !inline && i+1 < len(args) {
				i++
			}
			continue
		}
		action = a
		break
	}
	if action == "" {
		return usage(opts, cfg.lang, "cli.help.rill")
	}
	root := rillRoot(cfg, args)
	out, err := rill.RillML(ctx, root, action)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			fmt.Fprintln(opts.Err, detail)
		}
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.rill.commandFailed", 1, err.Error()))
		return 8
	}
	if cfg.json {
		var parsed any
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" && json.Unmarshal([]byte(trimmed), &parsed) == nil {
			return writeJSON(opts, parsed)
		}
		return writeJSON(opts, map[string]any{"schemaVersion": 1, "action": action, "output": trimmed})
	}
	fmt.Fprint(opts.Out, string(out))
	if len(out) > 0 && out[len(out)-1] != '\n' {
		fmt.Fprintln(opts.Out)
	}
	return 0
}
