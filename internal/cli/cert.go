package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/acme"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"

	"crypto/sha256"
	"encoding/hex"
	neturl "net/url"
)

// acmeIssueFn, acmeRenewFn and acmePreflightFn are variables so tests can
// verify flow decisions without contacting a CA.
var (
	acmeIssueFn     = acme.Issue
	acmeRenewFn     = acme.Renew
	acmePreflightFn = acme.Preflight
	acmeRevokeFn    = acme.Revoke
)

// xrayCert implements `xray cert issue|renew`. The directory defaults to Let's
// Encrypt staging; production requires --production or IDLELEO_ACME_DIRECTORY.
func xrayCert(ctx context.Context, opts Options, cfg config, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	action, rest := args[0], args[1:]
	switch action {
	case "issue", "renew":
	case "auto-update":
		return xrayCertAutoUpdate(ctx, opts, cfg, rest)
	case "clear":
		return xrayCertClear(ctx, opts, cfg, rest)
	case "status":
		return xrayCertStatus(ctx, opts, cfg, rest)
	case "revoke":
		return xrayCertRevoke(ctx, opts, cfg, rest)
	default:
		return usage(opts, cfg.lang, "help")
	}

	domain := flagValue(rest, "--domain")
	webroot := flagValue(rest, "--webroot")
	certFile := flagValue(rest, "--cert-out")
	keyFile := flagValue(rest, "--key-out")
	challenge := certOption(rest, "challenge", "IDLELEO_ACME_CHALLENGE")
	if challenge == "" {
		challenge = acme.HTTP01Challenge
	}
	dnsProvider := certOption(rest, "dns-provider", "IDLELEO_ACME_DNS_PROVIDER")
	dnsHook := certOption(rest, "dns-hook", "IDLELEO_ACME_DNS_HOOK")
	dnsNameserver := certOption(rest, "dns-nameserver", "IDLELEO_ACME_DNS_NAMESERVER")
	dnsZone := certOption(rest, "dns-zone", "IDLELEO_ACME_DNS_ZONE")
	dnsTSIGKey := certOption(rest, "dns-tsig-key", "IDLELEO_ACME_DNS_TSIG_KEY")
	dnsTSIGSecret := certOption(rest, "dns-tsig-secret", "IDLELEO_ACME_DNS_TSIG_SECRET")
	dnsTSIGAlgorithm := certOption(rest, "dns-tsig-algorithm", "IDLELEO_ACME_DNS_TSIG_ALGORITHM")
	dnsResolver := certOption(rest, "dns-resolver", "IDLELEO_ACME_DNS_RESOLVER")
	eabKid := certOption(rest, "eab-kid", "IDLELEO_ACME_EAB_KID")
	eabHMAC := certOption(rest, "eab-hmac", "IDLELEO_ACME_EAB_HMAC")
	var dnsPropagationTimeout, dnsPollingInterval time.Duration
	if raw := certOption(rest, "dns-propagation-timeout", "IDLELEO_ACME_DNS_PROPAGATION_TIMEOUT"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 {
			return fail(opts, cfg, &change.UsageError{Msg: "--dns-propagation-timeout must be a duration such as 60s"})
		}
		dnsPropagationTimeout = d
	}
	if raw := certOption(rest, "dns-polling-interval", "IDLELEO_ACME_DNS_POLLING_INTERVAL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return fail(opts, cfg, &change.UsageError{Msg: "--dns-polling-interval must be a positive duration such as 2s"})
		}
		dnsPollingInterval = d
	}
	explicitDirectory := flagValue(rest, "--directory")
	if explicitDirectory == "" {
		explicitDirectory = os.Getenv("IDLELEO_ACME_DIRECTORY")
	}
	production := hasFlag(rest, "--production")
	takeover := hasFlag(rest, "--takeover")
	if domain != "" && webroot != "" && certFile != "" && keyFile != "" &&
		(os.Getenv("IDLELEO_ACME_LEGACY") == "1" || hasFlag(rest, "--legacy-acme-sh")) {
		return xrayCertWithLegacyACMESh(ctx, opts, cfg, action, domain, webroot, certFile, keyFile, takeover)
	}
	directory := explicitDirectory
	if directory == "" {
		if production {
			directory = acme.ProductionDirectory
		} else {
			directory = acme.StagingDirectory
		}
	}
	if action == "renew" {
		// Legacy -cu / manual renewal knows the install's renewal parameters;
		// fill omissions from the schedule config instead of failing usage.
		if saved, loadErr := schedule.LoadConfig(cfg.root); loadErr == nil {
			if domain == "" {
				domain = saved.CertDomain
			}
			if webroot == "" {
				webroot = saved.CertWebroot
			}
			if certFile == "" {
				certFile = saved.CertFile
			}
			if keyFile == "" {
				keyFile = saved.CertKeyFile
			}
			if explicitDirectory == "" && saved.ACMEDirectory != "" {
				directory = saved.ACMEDirectory
				explicitDirectory = saved.ACMEDirectory
			}
		}
	}
	switch challenge {
	case acme.HTTP01Challenge:
		if domain == "" || webroot == "" || certFile == "" || keyFile == "" {
			return usage(opts, cfg.lang, "help")
		}
	case acme.DNS01Challenge:
		if domain == "" || certFile == "" || keyFile == "" {
			return usage(opts, cfg.lang, "help")
		}
	default:
		return fail(opts, cfg, &change.UsageError{Msg: "--challenge must be http-01 or dns-01"})
	}
	if cfg.root != "/" {
		return usage(opts, cfg.lang, "help")
	}

	accountDir := flagValue(rest, "--account-dir")
	if accountDir == "" {
		accountDir = acme.DefaultAccountDir
	}
	accountKey := flagValue(rest, "--account-key")
	stateFile := flagValue(rest, "--state")
	if accountKey == "" {
		accountKey = filepath.Join(accountDir, "account.key")
	}
	if stateFile == "" {
		stateFile = filepath.Join(accountDir, "account.json")
	}
	certGroup := flagValue(rest, "--cert-group")
	if certGroup == "" {
		certGroup = defaultNginxCertGroup(certFile)
	}
	renewBefore := 720 * time.Hour
	if raw := flagValue(rest, "--renew-before"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fail(opts, cfg, &change.UsageError{Msg: "--renew-before must be a duration such as 720h"})
		}
		renewBefore = d
	}

	spec := acme.Config{
		DirectoryURL:            directory,
		CACertFile:              flagValue(rest, "--ca-cert"),
		Insecure:                hasFlag(rest, "--insecure-skip-verify"),
		Email:                   flagValue(rest, "--email"),
		Domain:                  domain,
		Webroot:                 webroot,
		CertFile:                certFile,
		KeyFile:                 keyFile,
		AccountKeyFile:          accountKey,
		StateFile:               stateFile,
		RenewBefore:             renewBefore,
		Force:                   hasFlag(rest, "--force"),
		ReloadCommand:           flagValue(rest, "--reload-command"),
		CertGroup:               certGroup,
		Takeover:                takeover,
		Challenge:               challenge,
		DNSProvider:             dnsProvider,
		DNSHook:                 dnsHook,
		DNSNameserver:           dnsNameserver,
		DNSZone:                 dnsZone,
		DNSTSIGKey:              dnsTSIGKey,
		DNSTSIGSecret:           dnsTSIGSecret,
		DNSTSIGAlgorithm:        dnsTSIGAlgorithm,
		DNSResolver:             dnsResolver,
		DNSPropagationTimeout:   dnsPropagationTimeout,
		DNSPollingInterval:      dnsPollingInterval,
		DNSSkipPropagationCheck: hasFlag(rest, "--dns-skip-propagation-check"),
		EABKid:                  eabKid,
		EABHMAC:                 eabHMAC,
	}

	cfg.json = cfg.json || hasFlag(rest, "--json")
	if action == "renew" && hasFlag(rest, "--dry-run") {
		ins, err := acme.Inspect(certFile, renewBefore)
		if err != nil {
			return fail(opts, cfg, err)
		}
		ins.Domain = domain
		ins.Key = keyFile
		if cfg.json {
			return writeJSON(opts, ins)
		}
		state := "not-due"
		switch {
		case ins.Missing:
			state = "missing"
		case ins.UserManaged:
			state = "user-managed"
		case ins.Due:
			state = "due"
		}
		fmt.Fprintf(opts.Out, "cert renew (dry-run): domain=%s state=%s\n", domain, state)
		fmt.Fprintf(opts.Out, "certificate: %s\nkey: %s\n", certFile, keyFile)
		if ins.NotAfter != "" {
			fmt.Fprintf(opts.Out, "notAfter: %s\n", ins.NotAfter)
		}
		if ins.RenewAt != "" {
			fmt.Fprintf(opts.Out, "renewAt: %s\n", ins.RenewAt)
		}
		fmt.Fprintf(opts.Out, "renewBefore: %s\n", ins.RenewBefore)
		if challenge == acme.DNS01Challenge {
			detail := dnsProvider
			if dnsProvider == acme.DNSProviderExec {
				detail = fmt.Sprintf("exec hook %s", dnsHook)
			} else if dnsProvider == acme.DNSProviderRFC2136 {
				detail = fmt.Sprintf("rfc2136 nameserver %s", dnsNameserver)
			}
			fmt.Fprintf(opts.Out, "challenge: dns-01 (%s)\n", detail)
		} else {
			fmt.Fprintf(opts.Out, "challenge: http-01 (webroot %s)\n", webroot)
		}
		if eabKid != "" {
			fmt.Fprintf(opts.Out, "eab: kid=%s (hmac configured)\n", eabKid)
		}
		fmt.Fprintf(opts.Out, "directory: %s\n", directory)
		reload := "none (idleleo schedule reloads services after renewal)"
		if spec.ReloadCommand != "" {
			reload = "configured"
		}
		fmt.Fprintf(opts.Out, "reload: %s\n", reload)
		if ins.Reason != "" {
			fmt.Fprintf(opts.Out, "reason: %s\n", ins.Reason)
		}
		return 0
	}

	// Standalone HTTP-01: before Nginx exists on a fresh TLS install the webroot
	// has no listener, so bind :80 temporarily and serve only the challenge tree.
	if hasFlag(rest, "--standalone") && !(action == "renew" && hasFlag(rest, "--dry-run")) {
		if cfg.root != "/" {
			return fail(opts, cfg, &change.UsageError{Msg: i18n.T(cfg.lang, "cli.cert.standaloneRealRoot")})
		}
		if err := os.MkdirAll(filepath.Join(webroot, ".well-known", "acme-challenge"), 0o755); err != nil {
			return fail(opts, cfg, err)
		}
		shutdown, err := startStandaloneChallenge(webroot)
		if err != nil {
			return fail(opts, cfg, err)
		}
		defer shutdown()
	}
	// Mirror the acme.sh flow the Bash installer used: validate against staging
	// and only then consume production quota. An explicit --directory (including
	// the Pebble test harness) opts out because the caller already chose the CA.
	// A user-managed certificate without --takeover is refused by Issue itself,
	// so probing staging first would only burn a round trip.
	userManaged := acme.IsUserManaged(certFile) && !takeover
	if action == "issue" && production && explicitDirectory == "" &&
		!hasFlag(rest, "--no-staging-check") && !userManaged {
		if err := acmePreflightFn(ctx, spec); err != nil {
			return fail(opts, cfg, fmt.Errorf("staging preflight failed: %w", err))
		}
	}

	var (
		result acme.Result
		err    error
	)
	if action == "renew" {
		result, err = acmeRenewFn(ctx, spec)
	} else {
		result, err = acmeIssueFn(ctx, spec)
	}
	if err != nil {
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, result)
	}
	state := "issued"
	switch {
	case result.Skipped:
		state = "skipped"
	case result.Issued:
		state = "issued"
	}
	fmt.Fprintf(opts.Out, "cert %s: domain=%s state=%s notAfter=%s\n", action, result.Domain, state, result.NotAfter)
	fmt.Fprintf(opts.Out, "certificate: %s\nkey: %s\n", result.Certificate, result.Key)
	fmt.Fprintf(opts.Out, "account: %s\n", result.AccountURL)
	if result.OrderURL != "" {
		fmt.Fprintf(opts.Out, "order: %s\n", result.OrderURL)
	}
	if result.Reason != "" {
		fmt.Fprintf(opts.Out, "reason: %s\n", result.Reason)
	}
	if result.Reloaded {
		fmt.Fprintln(opts.Out, "reload: done")
	}
	return 0
}

// certOption resolves a flag first and falls back to its documented
// IDLELEO_ACME_* environment variable. Secrets (EAB HMAC, TSIG secret) should
// prefer the environment so they never appear in process arguments.
func certOption(args []string, flag, env string) string {
	if value := flagValue(args, "--"+flag); value != "" {
		return value
	}
	return os.Getenv(env)
}

// xrayCertAutoUpdate replaces Bash -cau/acme_cron_update: ensure the native
// cert-renew job exists with a valid domain and a <=30 day window, clean legacy
// ssl_update.sh cron and report the resulting schedule (C14).
func xrayCertAutoUpdate(ctx context.Context, opts Options, cfg config, args []string) int {
	if rc, ok := checkFlags(opts, cfg, args, "xray cert auto-update"); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	saved, err := schedule.LoadConfig(cfg.root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	domain := flagValue(args, "--domain")
	if domain == "" {
		domain = saved.CertDomain
	}
	if domain == "" {
		if paths, pathErr := host.NewPaths(cfg.root); pathErr == nil {
			if meta, _, metaErr := store.LoadMetadata(paths); metaErr == nil && meta.Install != nil {
				for _, name := range meta.Install.ServerNames {
					if strings.Contains(name, ".") && !strings.ContainsAny(name, " /\\") {
						domain = name
						break
					}
				}
			}
		}
	}
	if domain == "" {
		return fail(opts, cfg, &change.UsageError{Msg: i18n.T(cfg.lang, "cli.cert.domainRequired")})
	}
	webroot := saved.CertWebroot
	if webroot == "" {
		webroot = flagValue(args, "--webroot")
	}
	if webroot == "" {
		webroot = "/var/www/html"
	}
	certFile := saved.CertFile
	if certFile == "" {
		certFile = flagValue(args, "--cert-out")
	}
	if certFile == "" {
		certFile = xraycfg.DefaultCertFile
	}
	keyFile := saved.CertKeyFile
	if keyFile == "" {
		keyFile = flagValue(args, "--key-out")
	}
	if keyFile == "" {
		keyFile = xraycfg.DefaultKeyFile
	}
	hasJob := false
	for _, job := range saved.Jobs {
		if job == "cert-renew" {
			hasJob = true
		}
	}
	needsInstall := !hasJob || saved.CertDomain != domain || saved.CertWebroot != webroot ||
		saved.CertFile != certFile || saved.CertKeyFile != keyFile
	if needsInstall {
		rep, installErr := schedule.Install(ctx, schedule.InstallOptions{
			Root: cfg.root, IntervalSeconds: saved.IntervalSeconds, GeodataURL: saved.GeodataURL,
			CertDomain: domain, CertWebroot: webroot, CertFile: certFile, CertKeyFile: keyFile,
			ACMEDirectory: saved.ACMEDirectory, ACMEEmail: saved.ACMEEmail, AlertWebhook: saved.AlertWebhook,
		})
		if installErr != nil {
			return fail(opts, cfg, installErr)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{
				"configured": true, "installed": true, "domain": domain, "renewBefore": schedule.CertRenewWindow.String(),
				"report": rep,
			})
		}
		fmt.Fprintf(opts.Out, "cert auto-update: installed=true domain=%s renewBefore=%s\n", domain, schedule.CertRenewWindow)
		return 0
	}
	status, statusErr := schedule.Status(ctx, cfg.root)
	if statusErr != nil {
		return fail(opts, cfg, statusErr)
	}
	if cfg.json {
		return writeJSON(opts, map[string]any{
			"configured": true, "installed": false, "domain": domain, "renewBefore": schedule.CertRenewWindow.String(),
			"timer": status.Timer, "installedState": status.Installed,
		})
	}
	fmt.Fprintf(opts.Out, "cert auto-update: installed=false domain=%s renewBefore=%s timer=%s\n",
		domain, schedule.CertRenewWindow, status.Timer)
	return 0
}

// xrayCertWithLegacyACMESh keeps the Bash acme.sh fallback available when the
// operator sets IDLELEO_ACME_LEGACY=1 (or passes --legacy-acme-sh), matching
// install.sh ssl_install's acme.sh path (ec-256, HTTP-01 webroot).
func xrayCertWithLegacyACMESh(ctx context.Context, opts Options, cfg config, action, domain, webroot, certFile, keyFile string, takeover bool) int {
	if !takeover {
		if acme.IsUserManaged(certFile) {
			return fail(opts, cfg, fmt.Errorf("certificate %s is marked as user-managed; refusing to overwrite it (pass --takeover to adopt it)", certFile))
		}
		if _, err := os.Stat(certFile); err == nil && !acme.HasManagedOwnership(certFile) {
			return fail(opts, cfg, fmt.Errorf("certificate %s exists without an ownership marker; refusing to overwrite a custom pair (pass --takeover to adopt it)", certFile))
		}
	}
	home := "/root/" + ".acme.sh"
	if cfg.root != "/" {
		home = filepath.Join(cfg.root, "root", ".acme.sh")
	}
	script := filepath.Join(home, "acme.sh")
	if st, err := os.Stat(script); err != nil || !st.Mode().IsRegular() {
		if bootErr := bootstrapLegacyACMESh(ctx, cfg, home); bootErr != nil {
			return fail(opts, cfg, fmt.Errorf("legacy acme.sh fallback requested but %s is missing: %w", script, bootErr))
		}
	}
	if st, err := os.Stat(script); err != nil || !st.Mode().IsRegular() {
		return fail(opts, cfg, fmt.Errorf("legacy acme.sh fallback requested but %s is missing", script))
	}
	issueArgs := []string{script, "--home", home, "--issue", "-d", domain, "-w", webroot, "--keylength", "ec-256"}
	if takeover {
		issueArgs = append(issueArgs, "--force")
	}
	if out, err := runLegacyScript(ctx, home, issueArgs); err != nil {
		return fail(opts, cfg, fmt.Errorf("acme.sh issue failed: %w: %s", err, lastOutputLine(out)))
	}
	installArgs := []string{script, "--home", home, "--install-cert", "-d", domain, "--ecc",
		"--key-file", keyFile, "--fullchain-file", certFile}
	if out, err := runLegacyScript(ctx, home, installArgs); err != nil {
		return fail(opts, cfg, fmt.Errorf("acme.sh install-cert failed: %w: %s", err, lastOutputLine(out)))
	}
	if err := acme.AdoptManaged(certFile, keyFile, ""); err != nil {
		return fail(opts, cfg, fmt.Errorf("record ownership for acme.sh certificate: %w", err))
	}
	report := map[string]any{"action": action, "domain": domain, "certificateFile": certFile, "keyFile": keyFile, "backend": "acme.sh"}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "certificate %s issued via legacy acme.sh for %s\n", certFile, domain)
	return 0
}

// bootstrapLegacyACMESh mirrors Bash install_acme_sh: download the official
// bootstrap script and run it with an email argument under the target root's
// HOME so acme.sh lands in the sandbox root's .acme.sh home. The URL can be overridden for
// mirrors/tests, but the default is the same public entrypoint Bash uses.
func bootstrapLegacyACMESh(ctx context.Context, cfg config, home string) error {
	url := os.Getenv("IDLELEO_ACME_SH_BOOTSTRAP_URL")
	if url == "" {
		url = "https://get.acme.sh"
	}
	parsed, err := neturl.Parse(url)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid acme.sh bootstrap URL %q", url)
	}
	if parsed.Scheme != "https" {
		hostOnly := parsed.Hostname()
		if parsed.Scheme != "http" || (hostOnly != "127.0.0.1" && hostOnly != "::1" && hostOnly != "localhost") {
			return fmt.Errorf("acme.sh bootstrap URL must use https (loopback http allowed for tests): %q", url)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build acme.sh bootstrap request: %w", err)
	}
	client := host.NewDownloadClient(60 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download acme.sh bootstrap: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download acme.sh bootstrap: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return fmt.Errorf("read acme.sh bootstrap: %w", err)
	}
	if len(body) == 0 {
		return errors.New("download acme.sh bootstrap: empty response")
	}
	if want := strings.TrimSpace(os.Getenv("IDLELEO_ACME_SH_BOOTSTRAP_SHA256")); want != "" {
		sum := sha256.Sum256(body)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), want) {
			return fmt.Errorf("acme.sh bootstrap SHA256 mismatch: got %x want %s", sum, want)
		}
	}
	if err := os.MkdirAll(filepath.Dir(home), 0o755); err != nil {
		return fmt.Errorf("create acme.sh home parent: %w", err)
	}
	// A private, unpredictable directory avoids clobbering or executing a
	// pre-planted file in the shared root home, and is always removed.
	workDir, err := os.MkdirTemp(filepath.Dir(home), ".acme-bootstrap-*")
	if err != nil {
		return fmt.Errorf("create acme.sh bootstrap dir: %w", err)
	}
	defer os.RemoveAll(workDir)
	bootstrap := filepath.Join(workDir, "acme-bootstrap.sh")
	if err := os.WriteFile(bootstrap, body, 0o700); err != nil {
		return fmt.Errorf("write acme.sh bootstrap: %w", err)
	}
	if out, err := exec.CommandContext(ctx, "bash", "-n", bootstrap).CombinedOutput(); err != nil {
		return fmt.Errorf("acme.sh bootstrap failed syntax check: %w: %s", err, lastOutputLine(string(out)))
	}
	homeDir := "/root"
	if cfg.root != "/" {
		homeDir = filepath.Join(cfg.root, "root")
	}
	cmd := exec.CommandContext(ctx, "bash", bootstrap, "email=")
	// Do not inherit arbitrary caller environment (proxies, BASH_ENV, shell
	// options); pass only what the official bootstrap needs.
	cmd.Env = []string{
		"HOME=" + homeDir,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TMPDIR=" + workDir,
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("run acme.sh bootstrap: %w: %s", err, lastOutputLine(string(out)))
	}
	return nil
}

// minimalSubprocessEnv keeps only what a controlled external script needs.
// The caller's proxy variables, BASH_ENV, shell options and operator environment
// must not leak into the spawned process.
func minimalSubprocessEnv(home string) []string {
	if home == "" {
		home = "/"
	}
	return []string{
		"HOME=" + home,
		"PATH=" + host.FixedPATH,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TMPDIR=/tmp",
	}
}

func runLegacyScript(ctx context.Context, home string, args []string) (string, error) {
	cmd := exec.CommandContext(ctx, "bash", args...)
	cmd.Env = minimalSubprocessEnv(home)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func lastOutputLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

// startStandaloneChallenge serves only /.well-known/acme-challenge/ on :80 for
// the duration of a standalone HTTP-01 issuance.
func startStandaloneChallenge(webroot string) (func(), error) {
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		return nil, fmt.Errorf("standalone ACME challenge cannot bind :80: %w", err)
	}
	challengeDir := filepath.Join(webroot, ".well-known", "acme-challenge")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/.well-known/acme-challenge/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		token := strings.TrimPrefix(r.URL.Path, prefix)
		if token == "" || strings.ContainsAny(token, `/\`) || strings.Contains(token, "..") {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(challengeDir, token))
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}, nil
}

type certRenewalStatus struct {
	Configured bool   `json:"configured"`
	JobEnabled bool   `json:"jobEnabled"`
	Timer      string `json:"timer"`
	LastRun    string `json:"lastRun,omitempty"`
	LastResult string `json:"lastResult,omitempty"`
	Alert      bool   `json:"alert"`
}

type certStatusReport struct {
	Certificate acme.Inspection   `json:"certificate"`
	KeyPresent  bool              `json:"keyPresent"`
	Renewal     certRenewalStatus `json:"renewal"`
}

// xrayCertStatus is a read-only replacement for the legacy certificate menu.
// It reports certificate lifetime and the native renewal job without offering
// to issue a certificate or changing files/services.
// xrayCertRevoke asks the ACME directory to revoke an installed certificate.
// It never deletes the local pair; use `xray cert clear` afterwards.
func xrayCertRevoke(ctx context.Context, opts Options, cfg config, args []string) int {
	cfg.json = cfg.json || hasFlag(args, "--json")
	certFile := flagValue(args, "--cert-out")
	if certFile == "" {
		certFile = filepath.Join(acme.ManagedCertDir, "xray.crt")
	}
	directory := flagValue(args, "--directory")
	if directory == "" {
		directory = os.Getenv("IDLELEO_ACME_DIRECTORY")
	}
	if directory == "" {
		if hasFlag(args, "--production") {
			directory = acme.ProductionDirectory
		} else {
			directory = acme.StagingDirectory
		}
	}
	accountDir := flagValue(args, "--account-dir")
	if accountDir == "" {
		accountDir = acme.DefaultAccountDir
	}
	spec := acme.Config{
		DirectoryURL:   directory,
		CACertFile:     flagValue(args, "--ca-cert"),
		Insecure:       hasFlag(args, "--insecure-skip-verify"),
		Email:          flagValue(args, "--email"),
		Domain:         flagValue(args, "--domain"),
		CertFile:       certFile,
		KeyFile:        flagValue(args, "--key-out"),
		AccountKeyFile: flagValue(args, "--account-key"),
		StateFile:      flagValue(args, "--state"),
		EABKid:         certOption(args, "eab-kid", "IDLELEO_ACME_EAB_KID"),
		EABHMAC:        certOption(args, "eab-hmac", "IDLELEO_ACME_EAB_HMAC"),
	}
	if spec.AccountKeyFile == "" {
		spec.AccountKeyFile = filepath.Join(accountDir, "account.key")
	}
	if spec.StateFile == "" {
		spec.StateFile = filepath.Join(accountDir, "account.json")
	}
	res, err := acmeRevokeFn(ctx, spec)
	if cfg.json {
		if err != nil {
			_ = writeJSONNoExit(opts.Out, res)
		} else {
			return writeJSON(opts, res)
		}
	}
	if err != nil {
		return fail(opts, cfg, err)
	}
	fmt.Fprintf(opts.Out, "revoked=%t domain=%s certificate=%s serial=%s\n", res.Revoked, res.Domain, res.Certificate, res.Serial)
	return 0
}

func xrayCertStatus(ctx context.Context, opts Options, cfg config, args []string) int {
	if rc, ok := checkFlags(opts, cfg, args, "xray cert status"); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		fmt.Fprintln(opts.Err, err)
		return 1
	}
	certRel := flagValue(args, "--cert")
	if certRel == "" {
		certRel = filepath.Join(acme.ManagedCertDir, "xray.crt")
		certRel = strings.TrimPrefix(filepath.Clean(certRel), string(filepath.Separator))
	}
	keyRel := flagValue(args, "--key")
	if keyRel == "" {
		keyRel = filepath.Join(filepath.Dir(certRel), "xray.key")
	}
	renewalDomainConfigured, renewalJobConfigured := false, false
	schedulePath, schedulePathErr := paths.Join(schedule.ConfigRel, false)
	scheduleExists := schedulePathErr == nil
	if scheduleExists {
		// Paths.Join treats a missing final component as a valid write target.
		// Status must distinguish "file absent" from "schedule installed".
		if _, statErr := os.Stat(schedulePath); statErr != nil {
			if !os.IsNotExist(statErr) {
				fmt.Fprintln(opts.Err, statErr)
				return 1
			}
			scheduleExists = false
		}
	}
	if scheduleExists {
		var saved struct {
			CertFile    string   `json:"certFile"`
			CertKeyFile string   `json:"certKeyFile"`
			CertDomain  string   `json:"certDomain"`
			Jobs        []string `json:"jobs"`
		}
		b, readErr := os.ReadFile(schedulePath)
		if readErr != nil {
			fmt.Fprintln(opts.Err, readErr)
			return 1
		}
		if err := json.Unmarshal(b, &saved); err != nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.cert.schedulejson"))
			return 1
		}
		if flagValue(args, "--cert") == "" && saved.CertFile != "" {
			certRel = saved.CertFile
		}
		if flagValue(args, "--key") == "" && saved.CertKeyFile != "" {
			keyRel = saved.CertKeyFile
		}
		renewalDomainConfigured = saved.CertDomain != ""
		renewalJobConfigured = containsString(saved.Jobs, "cert-renew")
	} else if schedulePathErr != nil && !os.IsNotExist(schedulePathErr) {
		fmt.Fprintln(opts.Err, schedulePathErr)
		return 1
	}
	certPath, err := paths.Join(certRel, false)
	if err != nil {
		if !os.IsNotExist(err) {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.cert.path.unsafe", err))
			return 1
		}
		certPath = filepath.Join(paths.Root, certRel)
	}
	// Paths.Join returns the resolved path even when the final component does
	// not exist yet (write targets), so presence must be checked explicitly.
	keyPath, err := paths.Join(keyRel, false)
	keyPresent := false
	if err != nil && !os.IsNotExist(err) {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.cert.key.unsafe", err))
		return 1
	}
	if err == nil {
		if info, statErr := os.Lstat(keyPath); statErr == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			keyPresent = true
		}
	}
	inspection, err := acme.Inspect(certPath, schedule.CertRenewWindow)
	if err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.cert.status.unavailable", err))
		return 1
	}
	inspection.Key = filepath.Join(paths.Root, keyRel)
	status := certStatusReport{
		Certificate: inspection,
		KeyPresent:  keyPresent,
		Renewal:     certRenewalStatus{Timer: "not-installed"},
	}
	if scheduleExists {
		report, statusErr := schedule.Status(ctx, cfg.root)
		if statusErr != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.cert.renew.unavailable", statusErr))
			return 1
		}
		status.Renewal.Configured = report.Installed
		status.Renewal.JobEnabled = report.Installed && renewalDomainConfigured && renewalJobConfigured
		status.Renewal.Timer = report.Timer
		if last, ok := report.State.Jobs["cert-renew"]; ok {
			status.Renewal.LastRun = last.LastRun
			status.Renewal.LastResult = last.Result
		}
		for _, alert := range report.Alerts {
			if alert.Job == "cert-renew" {
				status.Renewal.Alert = true
			}
		}
	} else {
		status.Renewal.Timer = "not-installed"
	}
	if cfg.json {
		return writeJSON(opts, status)
	}
	state := "valid"
	switch {
	case inspection.Missing:
		state = "missing"
	case inspection.UserManaged:
		state = "user-managed"
	case inspection.Expired:
		state = "expired"
	case inspection.Due:
		state = "renewal-due"
	}
	fmt.Fprintf(opts.Out, "cert state=%s keyPresent=%t notBefore=%s notAfter=%s elapsedDays=%d remainingDays=%d renewAt=%s\n",
		state, status.KeyPresent, inspection.NotBefore, inspection.NotAfter, inspection.ElapsedDays, inspection.RemainingDays, inspection.RenewAt)
	fmt.Fprintf(opts.Out, "renewal configured=%t jobEnabled=%t timer=%s lastRun=%s lastResult=%s alert=%t\n",
		status.Renewal.Configured, status.Renewal.JobEnabled, status.Renewal.Timer, status.Renewal.LastRun, status.Renewal.LastResult, status.Renewal.Alert)
	return 0
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// xrayCertClear removes only certificates proven to belong to this project and
// not referenced by an effective Nginx/Xray/schedule configuration. An unclear
// owner is kept with a warning, never guessed away.
func xrayCertClear(ctx context.Context, opts Options, cfg config, args []string) int {
	cfg.json = cfg.json || hasFlag(args, "--json")
	dryRun := hasFlag(args, "--dry-run")
	if !dryRun && !hasFlag(args, "--yes") {
		if !confirmEdit(opts) {
			return fail(opts, cfg, &change.UsageError{Msg: "certificate deletion cancelled"})
		}
	}
	report, err := deploy.ClearCertificates(ctx, deploy.ClearCertsSpec{
		Root:                 cfg.root,
		AllowContainerWrites: hasFlag(args, "--container"),
		DryRun:               dryRun,
		IncludePlanSHA256:    hasFlag(args, "--include-plan-sha256"),
		ExpectedPlanSHA256:   flagValue(args, "--expected-plan-sha256"),
	})
	if err != nil {
		if errors.Is(err, deploy.ErrClearPlanChanged) {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cert.clear.planChanged"))
			return 7
		}
		return fail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	if report.Missing {
		fmt.Fprint(opts.Out, i18n.T(cfg.lang, "cli.cert.clear.missing", report.Dir))
		return 0
	}
	fmt.Fprintf(opts.Out, "cert clear: dir=%s dryRun=%t removed=%d kept=%d recovered=%t\n",
		report.Dir, report.DryRun, len(report.Removed), len(report.Skipped), report.Recovered)
	for _, entry := range report.Planned {
		fmt.Fprintf(opts.Out, "plan action=%s owner=%s inUse=%t kind=%s path=%s\n",
			entry.Action, entry.Owner, entry.InUse, entry.Kind, entry.Path)
		if entry.Reason != "" {
			fmt.Fprintf(opts.Out, "  reason=%s\n", entry.Reason)
		}
		for _, source := range entry.ReferencedBy {
			fmt.Fprintf(opts.Out, "  referencedBy=%s\n", source)
		}
	}
	for _, path := range report.Removed {
		fmt.Fprintf(opts.Out, "removed=%s\n", path)
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(opts.Out, "warning=%s\n", warning)
	}
	return 0
}

// defaultNginxCertGroup enables the layered permission model only for the
// managed certificate directory and only when its worker group exists. A
// manual issuance into another directory keeps standalone 0644/0600 modes.
func defaultNginxCertGroup(certFile string) string {
	if filepath.Clean(filepath.Dir(certFile)) != acme.ManagedCertDir {
		return ""
	}
	const group = "idleleo-nginx"
	if _, err := user.LookupGroup(group); err != nil {
		return ""
	}
	return group
}
