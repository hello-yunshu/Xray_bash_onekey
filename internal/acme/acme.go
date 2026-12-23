// Package acme implements the certificate workflow (account, order, HTTP-01,
// CSR, finalize, download, install, renew) on top of the lego ACME library.
//
// The protocol layer is provided by github.com/go-acme/lego/v5 in library mode:
// no external lego binary and no acme.sh invocation. Everything that touches
// local state on purpose stays in this package: the account key/state files,
// the webroot token check, the atomic certificate-pair install (0644/0600),
// reload and the rollback of a failed install. The package is used against a
// local Pebble CA in tests (ACME_LOCAL_CA); it is not a public-CA acceptance and
// the CLI requires an explicit --directory URL so a production CA is never
// contacted implicitly.
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
)

// Config describes one issuance or renewal run.
type Config struct {
	DirectoryURL   string
	CACertFile     string
	Insecure       bool
	Email          string
	Domain         string
	Webroot        string
	CertFile       string
	KeyFile        string
	AccountKeyFile string
	StateFile      string
	RenewBefore    time.Duration
	Force          bool
	ReloadCommand  string
	// ReloadFunc lets an in-process caller validate and reload the newly
	// installed pair while retaining ACME's atomic rollback snapshot.
	ReloadFunc func(context.Context) error
	// CertGroup switches the installed pair to the layered nginx model:
	// directory 0750, certificate and key 0640, owned by root:<group>.
	// Empty keeps the standalone 0644/0600 pair owned by the caller.
	CertGroup string
	// Takeover replaces a certificate that the operator marked as user-managed.
	Takeover bool

	// Challenge selects the ACME challenge: "http-01" (default, webroot) or
	// "dns-01" (wildcards and hosts without a public HTTP webroot).
	Challenge string
	// DNS-01 provider settings. Provider "exec" runs DNSHook with
	// "present|cleanup <fqdn> <value>"; "rfc2136" performs signed or unsigned
	// RFC 2136 dynamic updates against DNSNameserver.
	DNSProvider             string
	DNSHook                 string
	DNSNameserver           string
	DNSZone                 string
	DNSTSIGKey              string
	DNSTSIGSecret           string
	DNSTSIGAlgorithm        string
	DNSResolver             string
	DNSPropagationTimeout   time.Duration
	DNSPollingInterval      time.Duration
	DNSSkipPropagationCheck bool
	// EABKid/EABHMAC enable ACME external account binding (RFC 8555 §7.3.4)
	// for CAs such as ZeroSSL or private CAs.
	EABKid  string
	EABHMAC string
}

// Result reports what happened.
type Result struct {
	Domain       string `json:"domain"`
	DirectoryURL string `json:"directoryUrl"`
	AccountURL   string `json:"accountUrl"`
	OrderURL     string `json:"orderUrl"`
	Certificate  string `json:"certificateFile"`
	Key          string `json:"keyFile"`
	NotAfter     string `json:"notAfter,omitempty"`
	Serial       string `json:"serial,omitempty"`
	Issued       bool   `json:"issued"`
	Skipped      bool   `json:"skipped"`
	Reason       string `json:"reason,omitempty"`
	Reloaded     bool   `json:"reloaded,omitempty"`
}

const (
	wellKnownPath  = "/.well-known/acme-challenge/"
	defaultTimeout = 30 * time.Second

	// StagingDirectory and ProductionDirectory are the two Let's Encrypt
	// endpoints the Bash installer used through acme.sh. Staging is the CLI
	// default so a manual run can never consume production quota by accident.
	StagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"

	// DefaultAccountDir keeps ACME account state outside the certificate
	// directory. acme.sh used /root/.acme.sh for the same reason: the cert
	// tree has a group-readable layered permission model, and an account key
	// must never be exposed to the nginx worker group.
	DefaultAccountDir = "/etc/idleleo/acme"

	// ManagedCertDir is the only directory whose mode the layered model owns.
	// Issuing into any other directory must never rewrite that directory.
	ManagedCertDir = "/etc/idleleo/cert"

	// userManagedMarker marks a certificate that the operator supplied and
	// renews elsewhere. Native issuance and renewal never overwrite it unless
	// Takeover is set.
	userManagedMarker = ".user-managed"

	// managedMarker records that this manager issued the installed pair. The
	// Bash installer uses its absence (together with missing acme.sh state) to
	// recognise an operator-supplied certificate on a later run.
	managedMarker = ".managed-by-idleleo"
)

// Issue performs a full ACME issuance and installs the certificate.
func Issue(ctx context.Context, cfg Config) (Result, error) {
	if err := validateConfig(cfg); err != nil {
		return Result{}, err
	}
	if IsUserManaged(cfg.CertFile) && !cfg.Takeover {
		return Result{}, fmt.Errorf("certificate %s is marked as user-managed; refusing to overwrite it (pass --takeover to adopt it)", cfg.CertFile)
	}
	if !cfg.Takeover {
		// An existing pair without any ownership marker is indistinguishable
		// from an operator-supplied custom certificate. Refuse to overwrite it
		// until explicitly adopted (C13/T08).
		if _, statErr := os.Stat(cfg.CertFile); statErr == nil && !HasManagedOwnership(cfg.CertFile) {
			return Result{}, fmt.Errorf("certificate %s exists without an ownership marker; refusing to overwrite a custom pair (pass --takeover to adopt it)", cfg.CertFile)
		}
	}
	if err := migrateLegacyAccount(cfg); err != nil {
		return Result{}, err
	}
	res := Result{Domain: cfg.Domain, DirectoryURL: cfg.DirectoryURL,
		Certificate: cfg.CertFile, Key: cfg.KeyFile}
	// Keep the installed pair in memory so a failed install/reload restores the
	// previous, still-usable certificate instead of leaving a half-applied pair.
	old := snapshotPair(cfg.CertFile, cfg.KeyFile)
	client, accountURL, err := newLegoClient(ctx, cfg)
	if err != nil {
		return res, err
	}
	res.AccountURL = accountURL
	resource, err := obtainWithLego(ctx, client, cfg.Domain)
	if err != nil && isAccountMissing(err) && cfg.StateFile != "" {
		// The persisted account is unknown to this CA (fresh Pebble instance or
		// a reset state dir): forget the URL, register with the same key, retry.
		if rmErr := os.Remove(cfg.StateFile); rmErr == nil || os.IsNotExist(rmErr) {
			client, accountURL, err = newLegoClient(ctx, cfg)
			if err != nil {
				return res, err
			}
			res.AccountURL = accountURL
			resource, err = obtainWithLego(ctx, client, cfg.Domain)
		}
	}
	if err != nil {
		return res, err
	}
	cert, err := firstCertificate(resource.Certificate)
	if err != nil {
		return res, err
	}
	if _, err := tls.X509KeyPair(resource.Certificate, resource.PrivateKey); err != nil {
		return res, fmt.Errorf("issued certificate and key are not a valid pair: %w", err)
	}
	keyBlock, _ := pem.Decode(resource.PrivateKey)
	if keyBlock == nil {
		return res, fmt.Errorf("issued private key is not PEM")
	}
	res.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	res.Serial = cert.SerialNumber.Text(16)
	if err := replacePair(cfg.CertFile, cfg.KeyFile, resource.Certificate, keyBlock.Bytes); err != nil {
		return res, err
	}
	if err := applyPairPermissions(cfg.CertFile, cfg.KeyFile, cfg.CertGroup); err != nil {
		if restoreErr := old.restore(cfg.CertFile, cfg.KeyFile); restoreErr != nil {
			return res, fmt.Errorf("certificate installed but permissions could not be applied: %w (restoring the previous pair also failed: %v)", err, restoreErr)
		}
		return res, fmt.Errorf("certificate installed but permissions could not be applied; previous pair restored: %w", err)
	}
	res.Issued = true
	if err := reloadOrRestore(ctx, cfg, old); err != nil {
		return res, err
	}
	// Ownership is recorded only after the new pair is live and accepted by the
	// service. Doing it earlier would clear the user-managed marker even when a
	// failed reload rolled the operator's certificate back into place.
	if err := markManaged(cfg.CertFile, cfg.KeyFile, cfg.CertGroup); err != nil {
		return res, err
	}
	if err := clearUserManaged(cfg.CertFile); err != nil {
		return res, err
	}
	res.Reloaded = cfg.ReloadCommand != "" || cfg.ReloadFunc != nil
	return res, nil
}

// reloadOrRestore runs the reload command after a successful install. If the
// reload fails the newly installed pair is rolled back to the previous one, so
// the service never keeps a certificate it refused to load.
func reloadOrRestore(ctx context.Context, cfg Config, old pairSnapshot) error {
	if cfg.ReloadCommand == "" && cfg.ReloadFunc == nil {
		return nil
	}
	reload := func() error {
		if cfg.ReloadFunc != nil {
			return cfg.ReloadFunc(ctx)
		}
		return runReload(ctx, cfg.ReloadCommand)
	}
	reloadErr := reload()
	if reloadErr != nil {
		if restoreErr := old.restore(cfg.CertFile, cfg.KeyFile); restoreErr != nil {
			return fmt.Errorf("certificate installed but reload failed, and restoring the previous pair also failed: %w (restore: %v)", reloadErr, restoreErr)
		}
		if old.certExisted && old.keyExisted {
			if rollbackReloadErr := reload(); rollbackReloadErr != nil {
				return fmt.Errorf("certificate installed but reload failed; previous pair restored, but reloading it also failed: %w (rollback reload: %v)", reloadErr, rollbackReloadErr)
			}
			return fmt.Errorf("certificate installed but reload failed; previous pair restored and reloaded: %w", reloadErr)
		}
		return fmt.Errorf("certificate installed but reload failed; previous pair restored: %w", reloadErr)
	}
	return nil
}

// Renew reissues only when the installed certificate is inside the renew
// window (or Force is set). It is the same protocol flow as Issue; the result
// reports Skipped when the current certificate is still valid.
func Renew(ctx context.Context, cfg Config) (Result, error) {
	res := Result{Domain: cfg.Domain, DirectoryURL: cfg.DirectoryURL,
		Certificate: cfg.CertFile, Key: cfg.KeyFile}
	if IsUserManaged(cfg.CertFile) && !cfg.Takeover {
		res.Skipped = true
		res.Reason = "certificate is marked user-managed; renewal is external (pass --takeover to adopt it)"
		return res, nil
	}
	notAfter, err := certNotAfter(cfg.CertFile)
	if err != nil {
		if os.IsNotExist(err) {
			return Issue(ctx, cfg)
		}
		return res, err
	}
	res.NotAfter = notAfter.UTC().Format(time.RFC3339)
	if !cfg.Force && time.Now().Add(cfg.RenewBefore).Before(notAfter) {
		res.Skipped = true
		res.Reason = fmt.Sprintf("certificate valid until %s; renew window %s not reached",
			notAfter.UTC().Format(time.RFC3339), cfg.RenewBefore)
		return res, nil
	}
	return Issue(ctx, cfg)
}

// Preflight validates the domain and challenge setup against the staging CA
// without installing anything. This mirrors the acme.sh flow the Bash
// installer used: try staging first, discard it, then issue for production.
func Preflight(ctx context.Context, cfg Config) error {
	switch cfg.challengeType() {
	case HTTP01Challenge:
		if cfg.Domain == "" || cfg.Webroot == "" {
			return fmt.Errorf("domain and webroot are required")
		}
		if err := validateDomain(cfg.Domain); err != nil {
			return err
		}
	case DNS01Challenge:
		if cfg.Domain == "" {
			return fmt.Errorf("domain is required")
		}
		if err := validateDNSDomain(cfg.Domain); err != nil {
			return err
		}
		if _, err := newDNSProvider(cfg); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported ACME challenge %q", cfg.Challenge)
	}
	if err := validateEAB(cfg); err != nil {
		return err
	}
	if err := migrateLegacyAccount(cfg); err != nil {
		return err
	}
	probe := cfg
	probe.DirectoryURL = StagingDirectory
	probe.CertFile = ""
	probe.KeyFile = ""
	probe.ReloadCommand = ""
	probe.ReloadFunc = nil
	client, _, err := newLegoClient(ctx, probe)
	if err != nil {
		return err
	}
	_, err = obtainWithLego(ctx, client, cfg.Domain)
	return err
}

// Inspection is the read-only view printed by `cert renew --dry-run`.
type Inspection struct {
	Domain        string `json:"domain,omitempty"`
	Certificate   string `json:"certificateFile"`
	Key           string `json:"keyFile"`
	NotBefore     string `json:"notBefore,omitempty"`
	NotAfter      string `json:"notAfter,omitempty"`
	RenewAt       string `json:"renewAt,omitempty"`
	RenewBefore   string `json:"renewBefore"`
	ElapsedDays   int    `json:"elapsedDays"`
	RemainingDays int    `json:"remainingDays"`
	Due           bool   `json:"due"`
	Expired       bool   `json:"expired"`
	Missing       bool   `json:"missing,omitempty"`
	UserManaged   bool   `json:"userManaged,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// Inspect reports certificate lifetime and the next renewal point without
// contacting the CA or touching any file.
func Inspect(certFile string, renewBefore time.Duration) (Inspection, error) {
	ins := Inspection{
		Certificate: certFile,
		RenewBefore: renewBefore.String(),
		UserManaged: IsUserManaged(certFile),
	}
	notBefore, notAfter, err := certValidity(certFile)
	if err != nil {
		if os.IsNotExist(err) {
			ins.Due = true
			ins.Missing = true
			ins.Reason = "certificate file does not exist"
			return ins, nil
		}
		return ins, err
	}
	now := time.Now()
	ins.NotBefore = notBefore.UTC().Format(time.RFC3339)
	ins.NotAfter = notAfter.UTC().Format(time.RFC3339)
	renewAt := notAfter.Add(-renewBefore)
	ins.RenewAt = renewAt.UTC().Format(time.RFC3339)
	ins.ElapsedDays = int(now.Sub(notBefore).Hours() / 24)
	ins.RemainingDays = int(notAfter.Sub(now).Hours() / 24)
	ins.Expired = !now.Before(notAfter)
	ins.Due = !now.Before(renewAt)
	switch {
	case ins.UserManaged:
		ins.Reason = "certificate is user-managed; renewal is external"
	case ins.Due:
		ins.Reason = fmt.Sprintf("renew window reached (expires in %s)", time.Until(notAfter).Round(time.Hour))
	default:
		ins.Reason = fmt.Sprintf("next renewal at %s (expires in %s)", ins.RenewAt, time.Until(notAfter).Round(time.Hour))
	}
	return ins, nil
}

func validateConfig(cfg Config) error {
	if cfg.DirectoryURL == "" {
		return fmt.Errorf("acme directory URL is required")
	}
	switch cfg.challengeType() {
	case HTTP01Challenge:
		if cfg.Domain == "" || cfg.Webroot == "" || cfg.CertFile == "" || cfg.KeyFile == "" {
			return fmt.Errorf("domain, webroot, cert file and key file are required")
		}
		if err := validateDomain(cfg.Domain); err != nil {
			return err
		}
	case DNS01Challenge:
		if cfg.Domain == "" || cfg.CertFile == "" || cfg.KeyFile == "" {
			return fmt.Errorf("domain, cert file and key file are required")
		}
		if err := validateDNSDomain(cfg.Domain); err != nil {
			return err
		}
		if _, err := newDNSProvider(cfg); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported ACME challenge %q (supported: http-01, dns-01)", cfg.Challenge)
	}
	return validateEAB(cfg)
}

func isAccountMissing(err error) bool {
	var problem *legoacme.ProblemDetails
	return errors.As(err, &problem) && problem.Type == legoacme.AccountDoesNotExistErrorType
}

func rootPool(caFile string, insecure bool) (*x509.CertPool, error) {
	if insecure {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if caFile != "" {
		raw, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("no certificates found in %s", caFile)
		}
	}
	return pool, nil
}

func validateDomain(domain string) error {
	if strings.ContainsAny(domain, "/ \t\r\n:*") || !strings.Contains(domain, ".") {
		return fmt.Errorf("invalid ACME domain %q", domain)
	}
	return nil
}

// validateDNSDomain allows a single leading wildcard label for DNS-01 while
// keeping the same rejection rules for every other character.
func validateDNSDomain(domain string) error {
	if strings.HasPrefix(domain, "*.") {
		return validateDomain(strings.TrimPrefix(domain, "*."))
	}
	return validateDomain(domain)
}

func loadOrCreateAccountKey(path string) (crypto.Signer, error) {
	if path == "" {
		return nil, fmt.Errorf("account key file is required")
	}
	if raw, err := os.ReadFile(path); err == nil {
		key, err := parseAccountKey(raw)
		if err != nil {
			return nil, fmt.Errorf("parse account key %s: %w", path, err)
		}
		return key, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writePEM(path, "PRIVATE KEY", der, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// parseAccountKey accepts the unencrypted PEM encodings emitted by acme.sh
// (SEC1 EC and PKCS#1 RSA) as well as PKCS#8. It intentionally rejects
// encrypted PEM and non-signing key types instead of silently creating a new
// account key, which would break account continuity during a handoff.
func parseAccountKey(raw []byte) (crypto.Signer, error) {
	block, rest := pem.Decode(raw)
	if block == nil || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("key is not a single PEM block")
	}
	var key any
	var err error
	switch block.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM type %q", block.Type)
	}
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("key type %T cannot sign ACME requests", key)
	}
	switch signer.(type) {
	case *ecdsa.PrivateKey, *rsa.PrivateKey:
		return signer, nil
	default:
		return nil, fmt.Errorf("unsupported ACME account key type %T", signer)
	}
}

func firstCertificate(chain []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("certificate response is not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func certNotAfter(path string) (time.Time, error) {
	_, notAfter, err := certValidity(path)
	return notAfter, err
}

func certValidity(path string) (time.Time, time.Time, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	cert, err := firstCertificate(raw)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return cert.NotBefore, cert.NotAfter, nil
}

// validToken accepts only the RFC 8555 base64url token alphabet. A token is
// joined into the webroot path, so anything that could traverse directories
// (slashes, dots, whitespace) is rejected before a file is written.
func validToken(token string) bool {
	if token == "" || len(token) > 256 {
		return false
	}
	for _, r := range token {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// replacePair installs a certificate and key as one transaction: both temp
// files are written and fsynced first, the certificate is renamed into place,
// then the key. If the key cannot be renamed the previous certificate is
// restored, so callers never observe a new certificate with an old key.
func replacePair(certPath, keyPath string, chain, keyDER []byte) error {
	if _, err := firstCertificate(chain); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return err
	}
	old := snapshotPair(certPath, keyPath)
	certPEM := chain
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certTmp, err := stageFile(certPath, certPEM, 0o644)
	if err != nil {
		return err
	}
	keyTmp, err := stageFile(keyPath, keyPEM, 0o600)
	if err != nil {
		os.Remove(certTmp)
		return err
	}
	if err := os.Rename(certTmp, certPath); err != nil {
		os.Remove(certTmp)
		os.Remove(keyTmp)
		return fmt.Errorf("install certificate: %w", err)
	}
	if err := os.Rename(keyTmp, keyPath); err != nil {
		os.Remove(keyTmp)
		// Roll the certificate back to the pair that was working before this run.
		if restoreErr := old.restore(certPath, keyPath); restoreErr != nil {
			return fmt.Errorf("install private key: %w (certificate rollback also failed: %v)", err, restoreErr)
		}
		return fmt.Errorf("install private key: %w", err)
	}
	if err := os.Chmod(certPath, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return err
	}
	return nil
}

// stageFile writes a temp file next to the destination and fsyncs it so the
// later rename cannot publish a partially written artifact.
func stageFile(dest string, body []byte, mode os.FileMode) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".idleleo-acme-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		os.Remove(name)
		return "", err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(name)
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// readMaybe returns the file contents and whether anything existed at path. A
// file that exists but cannot be read is reported as existing with nil contents
// so a rollback never deletes or overwrites it.
func readMaybe(path string) ([]byte, bool) {
	raw, err := os.ReadFile(path)
	if err == nil {
		return raw, true
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	return nil, true
}

// pairSnapshot captures the previous pair and its permission bits so a
// rollback restores the layered ownership model instead of resetting the files
// to the standalone 0644/0600 defaults.
type pairSnapshot struct {
	cert, key               []byte
	certExisted             bool
	keyExisted              bool
	certMode, keyMode       os.FileMode
	certModeSet, keyModeSet bool
	certUID, certGID        int
	certOwnerSet            bool
	keyUID, keyGID          int
	keyOwnerSet             bool
}

func snapshotPair(certPath, keyPath string) pairSnapshot {
	s := pairSnapshot{}
	s.cert, s.certExisted = readMaybe(certPath)
	s.key, s.keyExisted = readMaybe(keyPath)
	if info, err := os.Stat(certPath); err == nil {
		s.certMode, s.certModeSet = info.Mode().Perm(), true
		s.certUID, s.certGID, s.certOwnerSet = fileOwner(info)
	}
	if info, err := os.Stat(keyPath); err == nil {
		s.keyMode, s.keyModeSet = info.Mode().Perm(), true
		s.keyUID, s.keyGID, s.keyOwnerSet = fileOwner(info)
	}
	return s
}

// fileOwner reads the numeric owner of a file. A rollback rewrites the pair
// through a temp file, so ownership must be captured and re-applied explicitly;
// otherwise a restored 0640 key would be left root:root and the nginx worker
// would lose read access.
func fileOwner(info os.FileInfo) (int, int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func (s pairSnapshot) restore(certPath, keyPath string) error {
	var errs []string
	if err := restoreOneMode(certPath, s.cert, s.certExisted, 0o644, s.certMode, s.certModeSet, s.certUID, s.certGID, s.certOwnerSet); err != nil {
		errs = append(errs, "certificate: "+err.Error())
	}
	if err := restoreOneMode(keyPath, s.key, s.keyExisted, 0o600, s.keyMode, s.keyModeSet, s.keyUID, s.keyGID, s.keyOwnerSet); err != nil {
		errs = append(errs, "key: "+err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func restoreOneMode(dest string, body []byte, existed bool, fallback os.FileMode, mode os.FileMode, haveMode bool, uid, gid int, haveOwner bool) error {
	if body == nil {
		if existed {
			return nil
		}
		if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if !haveMode {
		mode = fallback
	}
	if err := stageReplace(dest, body, mode); err != nil {
		return err
	}
	if haveOwner && os.Geteuid() == 0 {
		if err := os.Chown(dest, uid, gid); err != nil {
			return &os.PathError{Op: "chown", Path: dest, Err: err}
		}
	}
	return nil
}

// applyPairPermissions enforces the certificate permission contract. Bash
// installs the pair as 0640 root:idleleo-nginx inside a 0750 directory so the
// nginx worker group can read it; without a group the pair stays 0644/0600.
func applyPairPermissions(certPath, keyPath, group string) error {
	if group == "" {
		if err := os.Chmod(certPath, 0o644); err != nil {
			return err
		}
		return os.Chmod(keyPath, 0o600)
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return fmt.Errorf("lookup certificate group %q: %w", group, err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return fmt.Errorf("certificate group %q has invalid gid %q: %w", group, g.Gid, err)
	}
	chown := os.Geteuid() == 0
	dirs := []string{filepath.Dir(certPath)}
	if filepath.Dir(keyPath) != dirs[0] {
		dirs = append(dirs, filepath.Dir(keyPath))
	}
	for _, dir := range dirs {
		// Only the managed certificate directory has a known contract. A manual
		// --cert-out elsewhere (a harness, /tmp, an existing Nginx tree) must
		// keep its own mode; tightening it would break unrelated traversal.
		if filepath.Clean(dir) != ManagedCertDir {
			continue
		}
		if chown {
			if err := os.Chown(dir, 0, gid); err != nil {
				return fmt.Errorf("chown certificate directory %s: %w", dir, err)
			}
		}
		if err := os.Chmod(dir, 0o750); err != nil {
			return fmt.Errorf("chmod certificate directory %s: %w", dir, err)
		}
	}
	for _, path := range []string{certPath, keyPath} {
		if chown {
			if err := os.Chown(path, 0, gid); err != nil {
				return fmt.Errorf("chown %s: %w", path, err)
			}
		}
		if err := os.Chmod(path, 0o640); err != nil {
			return fmt.Errorf("chmod %s: %w", path, err)
		}
	}
	return nil
}

// IsUserManaged reports whether the operator supplied this certificate and
// renews it elsewhere. The marker lives next to the pair, so it follows
// backups and survives installer re-runs.
func IsUserManaged(certFile string) bool {
	_, err := os.Stat(UserManagedMarker(certFile))
	return err == nil
}

// AdoptManaged records native ownership after a successful legacy acme.sh
// issuance so later native renewal can manage the pair (T03).
func AdoptManaged(certFile, keyFile, group string) error {
	if err := markManaged(certFile, keyFile, group); err != nil {
		return err
	}
	return clearUserManaged(certFile)
}

// HasManagedOwnership reports whether the native marker shows this manager
// issued the installed pair (mirrors Bash cert_has_manager_ownership).
func HasManagedOwnership(certFile string) bool {
	if certFile == "" {
		return false
	}
	_, err := os.Stat(ManagedMarker(certFile))
	return err == nil
}

// UserManagedMarker returns the path of the user-managed marker.
func UserManagedMarker(certFile string) string {
	return filepath.Join(filepath.Dir(certFile), userManagedMarker)
}

// MarkUserManaged marks the installed certificate as externally managed.
func MarkUserManaged(certFile string) error {
	if err := os.MkdirAll(filepath.Dir(certFile), 0o755); err != nil {
		return err
	}
	body := []byte("managed-by=user\n")
	return os.WriteFile(UserManagedMarker(certFile), body, 0o640)
}

// ManagedMarker returns the path of the marker that records native ownership.
func ManagedMarker(certFile string) string {
	return filepath.Join(filepath.Dir(certFile), managedMarker)
}

// markManaged records that this manager issued the installed pair. The record
// carries the content hashes of the certificate and key so a later cleanup can
// prove ownership by file identity instead of trusting a name, a domain or the
// directory marker alone. It lives in the certificate directory, which the
// layered model makes group readable, so it must be chowned like the pair itself
// or the next `verify_nginx_layered_permissions` pass would reject it.
func markManaged(certFile, keyFile, group string) error {
	dir := filepath.Dir(certFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	var gid = -1
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return fmt.Errorf("lookup certificate group %q: %w", group, err)
		}
		gid, err = strconv.Atoi(g.Gid)
		if err != nil {
			return fmt.Errorf("certificate group %q has invalid gid %q: %w", group, g.Gid, err)
		}
		mode = 0o640
	}
	// Ownership is bound to the relative path, the file type and the content
	// digest. A bare digest would also claim an unregistered byte-identical copy
	// somewhere in the same directory, which this manager never created.
	body := []byte("managed-by=idleleo\nformat=2\n")
	for _, file := range []string{certFile, keyFile} {
		if file == "" {
			continue
		}
		rel, err := filepath.Rel(dir, file)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("ownership record for %s must stay inside %s", file, dir)
		}
		sum, err := fileSHA256(file)
		if err != nil {
			return fmt.Errorf("hash %s for the ownership record: %w", file, err)
		}
		body = append(body, []byte("file="+filepath.ToSlash(rel)+"\ttype=regular\tsha256="+sum+"\n")...)
	}
	if err := os.WriteFile(ManagedMarker(certFile), body, mode); err != nil {
		return err
	}
	if gid >= 0 && os.Geteuid() == 0 {
		if err := os.Chown(ManagedMarker(certFile), 0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", ManagedMarker(certFile), err)
		}
	}
	return nil
}

func clearUserManaged(certFile string) error {
	if err := os.Remove(UserManagedMarker(certFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// migrateLegacyAccount moves account state out of <cert dir>/acme, where the
// Bash permission pass would have exposed the account key to the nginx group.
func migrateLegacyAccount(cfg Config) error {
	if cfg.AccountKeyFile == "" || cfg.StateFile == "" || cfg.CertFile == "" {
		return nil
	}
	newDir := filepath.Dir(cfg.AccountKeyFile)
	legacyDir := filepath.Join(filepath.Dir(cfg.CertFile), "acme")
	if filepath.Clean(newDir) == filepath.Clean(legacyDir) {
		return nil
	}
	entries, err := os.ReadDir(legacyDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || (entry.Name() != "account.key" && entry.Name() != "account.json") {
			return fmt.Errorf("legacy ACME state %s contains unexpected entry %q; refusing to migrate", legacyDir, entry.Name())
		}
	}
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		return err
	}
	// The legacy directory sat inside the certificate tree, where the Bash
	// permission pass makes files group-readable. A rename would carry that
	// ownership along, so the target directory and every account artifact are
	// re-tightened to root-only here.
	if err := os.Chmod(newDir, 0o700); err != nil {
		return fmt.Errorf("secure ACME account directory %s: %w", newDir, err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(newDir, 0, 0); err != nil {
			return fmt.Errorf("secure ACME account directory %s: %w", newDir, err)
		}
	}
	tighten := func(path string) error {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("migrate ACME state %s: %w", path, err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(path, 0, 0); err != nil {
				return fmt.Errorf("migrate ACME state %s: %w", path, err)
			}
		}
		return nil
	}
	for _, entry := range entries {
		src := filepath.Join(legacyDir, entry.Name())
		dst := filepath.Join(newDir, entry.Name())
		if info, err := os.Stat(dst); err == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("ACME state target %s is not a regular file; refusing to migrate", dst)
			}
			if err := os.Remove(src); err != nil {
				return err
			}
			if err := tighten(dst); err != nil {
				return err
			}
			continue
		}
		if err := os.Rename(src, dst); err != nil {
			raw, readErr := os.ReadFile(src)
			if readErr != nil {
				return fmt.Errorf("migrate ACME state %s: %w", src, readErr)
			}
			if werr := os.WriteFile(dst, raw, 0o600); werr != nil {
				return fmt.Errorf("migrate ACME state %s: %w", src, werr)
			}
			if rerr := os.Remove(src); rerr != nil {
				return fmt.Errorf("migrate ACME state %s: %w", src, rerr)
			}
		}
		if err := tighten(dst); err != nil {
			return err
		}
	}
	if err := os.Remove(legacyDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("legacy ACME state migrated but %s could not be removed: %w", legacyDir, err)
	}
	return nil
}

func stageReplace(dest string, body []byte, mode os.FileMode) error {
	tmp, err := stageFile(dest, body, mode)
	if err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

func writePEM(path, blockType string, der []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	buf := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	return os.WriteFile(path, buf, mode)
}

// runReload executes a configured reload command without a shell. The
// command is a sequence of argv segments joined by "&&"; shell metacharacters,
// pipelines, redirection, substitution and env-assignment prefixes are
// rejected. This closes command injection through operator/config input while
// still supporting the shipped Bash default
// (chown ... && chmod ... && systemctl restart nginx && systemctl restart xray).
func runReload(ctx context.Context, command string) error {
	segments, err := parseReloadCommand(command)
	if err != nil {
		return fmt.Errorf("reload command rejected: %w", err)
	}
	for _, argv := range segments {
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		// Isolate the reload process from the caller's proxy variables,
		// BASH_ENV, shell options and other operator environment.
		cmd.Env = minimalSubprocessEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("reload command failed (%s): %v: %s", argv[0], err, out)
		}
	}
	return nil
}

// minimalSubprocessEnv keeps only the fixed PATH, HOME and locale that a
// controlled reload/hook command needs. Nothing from the caller's environment
// is inherited.
func minimalSubprocessEnv() []string {
	return []string{
		"HOME=/",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}
}

func parseReloadCommand(command string) ([][]string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, errors.New("empty reload command")
	}
	if strings.ContainsAny(command, "\n\r\x00;|<>`$\\(){}*?!~") {
		return nil, errors.New("shell metacharacters are not allowed")
	}
	var out [][]string
	for _, raw := range strings.Split(command, "&&") {
		fields := strings.Fields(raw)
		if len(fields) == 0 {
			return nil, errors.New("empty && segment")
		}
		base := filepath.Base(fields[0])
		switch base {
		case "sh", "bash", "dash", "zsh", "ksh", "fish", "env", "eval", "exec":
			return nil, fmt.Errorf("shell interpreter %q is not allowed", base)
		}
		if strings.Contains(fields[0], "=") {
			return nil, errors.New("environment assignment is not allowed")
		}
		out = append(out, fields)
	}
	return out, nil
}

// RevokeResult reports a certificate revocation against the configured CA.
type RevokeResult struct {
	Domain       string `json:"domain"`
	DirectoryURL string `json:"directoryUrl"`
	Certificate  string `json:"certificateFile"`
	Serial       string `json:"serial,omitempty"`
	Revoked      bool   `json:"revoked"`
}

// Revoke asks the CA to revoke the certificate at cfg.CertFile. The private
// key and installed files are left untouched; the operator decides whether to
// clear or replace the pair afterwards.
func Revoke(ctx context.Context, cfg Config) (RevokeResult, error) {
	res := RevokeResult{Domain: cfg.Domain, DirectoryURL: cfg.DirectoryURL, Certificate: cfg.CertFile}
	if strings.TrimSpace(cfg.CertFile) == "" {
		return res, fmt.Errorf("certificate path is required")
	}
	pemBytes, err := os.ReadFile(cfg.CertFile)
	if err != nil {
		return res, fmt.Errorf("read certificate: %w", err)
	}
	cert, err := firstCertificate(pemBytes)
	if err != nil {
		return res, fmt.Errorf("parse certificate: %w", err)
	}
	if res.Domain == "" {
		res.Domain = cert.Subject.CommonName
	}
	res.Serial = cert.SerialNumber.Text(16)
	client, _, err := newLegoClient(ctx, cfg)
	if err != nil {
		return res, err
	}
	if err := client.Certificate.Revoke(ctx, pemBytes); err != nil {
		return res, fmt.Errorf("revoke certificate: %w", err)
	}
	res.Revoked = true
	return res, nil
}
