package acme

import (
	"bufio"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/lego"
	legolog "github.com/go-acme/lego/v5/log"
	"github.com/go-acme/lego/v5/registration"
)

// legoUser adapts the account key and registration URL kept on disk to the
// registration.User interface lego expects. The account key stays in our own
// PEM file (0600) so an existing installation keeps its account identity.
type legoUser struct {
	email string
	key   crypto.Signer
	reg   *legoacme.ExtendedAccount
}

func (u *legoUser) GetEmail() string                           { return u.email }
func (u *legoUser) GetRegistration() *legoacme.ExtendedAccount { return u.reg }
func (u *legoUser) GetPrivateKey() crypto.Signer               { return u.key }

// webrootProvider serves HTTP-01 tokens from an externally managed webroot.
// The token is validated with the same base64url alphabet rule D-018 requires
// before it is joined into a path, so a hostile CA response can never traverse
// directories.
type webrootProvider struct {
	root string
}

func (p *webrootProvider) Present(ctx context.Context, domain, token, keyAuth string) error {
	if !validToken(token) {
		return fmt.Errorf("CA returned an unsafe http-01 token %q", token)
	}
	path := filepath.Join(p.root, filepath.FromSlash(strings.TrimPrefix(wellKnownPath, "/")), token)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(keyAuth), 0o644)
}

func (p *webrootProvider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	if !validToken(token) {
		return nil
	}
	path := filepath.Join(p.root, filepath.FromSlash(strings.TrimPrefix(wellKnownPath, "/")), token)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// newLegoClient builds a lego client for cfg and restores (or creates) the ACME
// account. Registration is the only protocol step kept here; issuance is driven
// by obtainWithLego.
func newLegoClient(ctx context.Context, cfg Config) (*lego.Client, string, error) {
	// lego's default logger writes to stdout, which would corrupt `--json`
	// output. Keep the diagnostics but send them to stderr.
	legolog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	key, err := loadOrCreateAccountKey(cfg.AccountKeyFile)
	if err != nil {
		return nil, "", err
	}
	pool, err := rootPool(cfg.CACertFile, cfg.Insecure)
	if err != nil {
		return nil, "", err
	}
	user := &legoUser{email: cfg.Email, key: key}
	if kid := readAccountURL(cfg.StateFile, cfg.DirectoryURL); kid != "" {
		user.reg = &legoacme.ExtendedAccount{Location: kid}
	}
	legoCfg := lego.NewConfig(user)
	legoCfg.CADirURL = cfg.DirectoryURL
	legoCfg.Certificate.Timeout = 120 * time.Second
	legoCfg.HTTPClient = &http.Client{
		Timeout: defaultTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, InsecureSkipVerify: cfg.Insecure},
		},
	}
	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return nil, "", err
	}
	if user.reg == nil {
		var account *legoacme.ExtendedAccount
		if cfg.EABKid != "" || cfg.EABHMAC != "" {
			if err := validateEAB(cfg); err != nil {
				return nil, "", err
			}
			account, err = client.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{
				TermsOfServiceAgreed: true,
				Kid:                  cfg.EABKid,
				HmacEncoded:          cfg.EABHMAC,
			})
		} else {
			account, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
			if err != nil && isExternalAccountRequired(err) {
				err = fmt.Errorf("%w (this CA requires external account binding; pass --eab-kid and --eab-hmac or set IDLELEO_ACME_EAB_KID/IDLELEO_ACME_EAB_HMAC)", err)
			}
		}
		if err != nil {
			return nil, "", err
		}
		if account.Location == "" {
			return nil, "", fmt.Errorf("newAccount did not return an account URL")
		}
		user.reg = account
		if err := writeAccountURL(cfg.StateFile, cfg.DirectoryURL, account.Location); err != nil {
			return nil, "", err
		}
	}
	switch cfg.challengeType() {
	case DNS01Challenge:
		provider, err := newDNSProvider(cfg)
		if err != nil {
			return nil, "", err
		}
		if err := client.Challenge.SetDNS01Provider(provider, dnsChallengeOptions(cfg)...); err != nil {
			return nil, "", err
		}
	default:
		if err := client.Challenge.SetHTTP01Provider(&webrootProvider{root: cfg.Webroot}); err != nil {
			return nil, "", err
		}
	}
	return client, user.reg.Location, nil
}

func isExternalAccountRequired(err error) bool {
	var problem *legoacme.ProblemDetails
	return errors.As(err, &problem) && problem.Type == legoacme.ExternalAccountRequiredErrorType
}

// obtainWithLego runs the ACME order through lego and returns the issued chain
// and private key as PEM. Installing them atomically remains our responsibility.
func obtainWithLego(ctx context.Context, client *lego.Client, domain string) (*certificate.Resource, error) {
	return client.Certificate.Obtain(ctx, certificate.ObtainRequest{
		Domains: []string{domain},
		Bundle:  true,
		KeyType: certcrypto.EC256,
	})
}

// accountState keeps one account URL per ACME directory. Staging preflight and
// production issuance use different CAs, so a single account URL is not enough.
// The legacy flat shape is still readable for installs created before the move.
type accountState struct {
	DirectoryURL string            `json:"directoryUrl,omitempty"`
	AccountURL   string            `json:"accountUrl,omitempty"`
	Accounts     map[string]string `json:"accounts,omitempty"`
}

func readAccountURL(stateFile, directoryURL string) string {
	st := loadAccountState(stateFile)
	if st.Accounts != nil {
		return st.Accounts[directoryURL]
	}
	if st.DirectoryURL == directoryURL {
		return st.AccountURL
	}
	return ""
}

func writeAccountURL(stateFile, directoryURL, accountURL string) error {
	if stateFile == "" {
		return nil
	}
	st := loadAccountState(stateFile)
	if st.Accounts == nil {
		st.Accounts = map[string]string{}
	}
	if st.DirectoryURL != "" && st.AccountURL != "" {
		st.Accounts[st.DirectoryURL] = st.AccountURL
	}
	st.Accounts[directoryURL] = accountURL
	st.DirectoryURL = ""
	st.AccountURL = ""
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		return err
	}
	return writePrivateState(stateFile, append(raw, '\n'))
}

// LegacyAccountImport identifies the acme.sh files used to preserve an
// existing CA account during a writer handoff.
type LegacyAccountImport struct {
	DirectoryURL string
	CAConfigFile string
	KeyFile      string
	AccountKey   string
	StateFile    string
}

// LegacyAccountImportResult identifies only destination files created by this
// import. Existing idempotent account files are never claimed for rollback.
type LegacyAccountImportResult struct {
	AccountKeyCreated    bool
	AccountStateCreated  bool
	AccountKeySHA256     string
	AccountStateSHA256   string
	AccountKeyIdentity   string
	AccountStateIdentity string
}

// LegacyAccountImportError reports only artifacts created by this import that
// could not be removed. A conflicting preexisting destination is never claimed.
type LegacyAccountImportError struct {
	Err                  error
	ResidualAccountKey   bool
	ResidualAccountState bool
	AccountKeySHA256     string
	AccountStateSHA256   string
	AccountKeyIdentity   string
	AccountStateIdentity string
}

func (e *LegacyAccountImportError) Error() string { return e.Err.Error() }
func (e *LegacyAccountImportError) Unwrap() error { return e.Err }

// ValidateLegacyAccountImport performs the credential and KID checks without
// writing to either source or destination files.
func ValidateLegacyAccountImport(in LegacyAccountImport) error {
	if in.DirectoryURL == "" || in.CAConfigFile == "" || in.KeyFile == "" {
		return fmt.Errorf("legacy ACME account source paths and directory are required")
	}
	kid, recordedKeyHash, err := readLegacyCAAccount(in.CAConfigFile)
	if err != nil {
		return err
	}
	if recordedKeyHash == "" {
		return fmt.Errorf("legacy ca.conf has no CA_KEY_HASH; account identity cannot be bound to its key")
	}
	if err := validateLegacyAccountURL(in.DirectoryURL, kid); err != nil {
		return err
	}
	keyBytes, err := readPrivatePEM(in.KeyFile)
	if err != nil {
		return err
	}
	if _, err := parseAccountKey(keyBytes); err != nil {
		return fmt.Errorf("parse legacy account key: %w", err)
	}
	keyHash := legacyAccountKeyHash(keyBytes)
	if keyHash != recordedKeyHash {
		return fmt.Errorf("legacy account key does not match ca.conf CA_KEY_HASH")
	}
	return nil
}

// ImportLegacyAccount imports the existing key and KID without contacting the
// CA or registering a new account. Source files are retained for rollback.
func ImportLegacyAccount(in LegacyAccountImport) error {
	_, err := ImportLegacyAccountDetailed(in)
	return err
}

// ImportLegacyAccountDetailed returns the destination ownership identities
// created by this call. A successful idempotent read returns no owned files.
func ImportLegacyAccountDetailed(in LegacyAccountImport) (LegacyAccountImportResult, error) {
	if in.DirectoryURL == "" || in.CAConfigFile == "" || in.KeyFile == "" || in.AccountKey == "" || in.StateFile == "" {
		return LegacyAccountImportResult{}, fmt.Errorf("legacy ACME account import paths and directory are required")
	}
	kid, recordedKeyHash, err := readLegacyCAAccount(in.CAConfigFile)
	if err != nil {
		return LegacyAccountImportResult{}, err
	}
	if recordedKeyHash == "" {
		return LegacyAccountImportResult{}, fmt.Errorf("legacy ca.conf has no CA_KEY_HASH; account identity cannot be bound to its key")
	}
	if err := validateLegacyAccountURL(in.DirectoryURL, kid); err != nil {
		return LegacyAccountImportResult{}, err
	}
	legacyKey, err := readPrivatePEM(in.KeyFile)
	if err != nil {
		return LegacyAccountImportResult{}, err
	}
	if _, err := parseAccountKey(legacyKey); err != nil {
		return LegacyAccountImportResult{}, fmt.Errorf("parse legacy account key: %w", err)
	}
	keyHash := legacyAccountKeyHash(legacyKey)
	if keyHash != recordedKeyHash {
		return LegacyAccountImportResult{}, fmt.Errorf("legacy account key does not match ca.conf CA_KEY_HASH")
	}
	if existingInfo, err := os.Lstat(in.AccountKey); err == nil {
		if existingInfo.Mode()&os.ModeSymlink != 0 || !existingInfo.Mode().IsRegular() || existingInfo.Mode().Perm()&0o077 != 0 {
			return LegacyAccountImportResult{}, fmt.Errorf("Go ACME account key is unsafe")
		}
		existing, err := os.ReadFile(in.AccountKey)
		if err != nil {
			return LegacyAccountImportResult{}, err
		}
		state, stateErr := readPrivateAccountState(in.StateFile)
		if stateErr != nil {
			return LegacyAccountImportResult{}, fmt.Errorf("Go ACME account state is unsafe or unreadable")
		}
		_, parseErr := parseAccountKey(existing)
		if parseErr == nil && legacyAccountKeyHash(existing) == keyHash && readAccountURL(in.StateFile, in.DirectoryURL) == kid && stateHasDirectory(state, in.DirectoryURL) {
			return LegacyAccountImportResult{}, nil
		}
		return LegacyAccountImportResult{}, fmt.Errorf("Go ACME account state already exists and conflicts with the legacy account")
	} else if !os.IsNotExist(err) {
		return LegacyAccountImportResult{}, err
	}
	if _, err := os.Lstat(in.StateFile); err == nil {
		return LegacyAccountImportResult{}, fmt.Errorf("Go ACME account state already exists without its account key")
	} else if !os.IsNotExist(err) {
		return LegacyAccountImportResult{}, err
	}
	keyCreated, keyIdentity, err := writePrivateStateExclusive(in.AccountKey, legacyKey)
	if err != nil {
		return LegacyAccountImportResult{}, &LegacyAccountImportError{
			Err:                fmt.Errorf("write imported account key: %w", err),
			ResidualAccountKey: keyCreated,
			AccountKeySHA256:   sha256Hex(legacyKey),
			AccountKeyIdentity: keyIdentity,
		}
	}
	stateCreated, stateIdentity, stateBytes, err := writeImportedAccountURL(in.StateFile, in.DirectoryURL, kid)
	stateSHA256 := sha256Hex(stateBytes)
	if err != nil {
		keyResidual, stateResidual, cleanupErr := removeOwnedImportArtifacts(in.AccountKey, in.StateFile, keyCreated, stateCreated, sha256Hex(legacyKey), stateSHA256, keyIdentity, stateIdentity)
		wrappedErr := fmt.Errorf("write imported account URL: %w", err)
		if cleanupErr != nil {
			wrappedErr = fmt.Errorf("%w; cleanup partial account state: %v", wrappedErr, cleanupErr)
		}
		return LegacyAccountImportResult{}, &LegacyAccountImportError{
			Err:                  wrappedErr,
			ResidualAccountKey:   keyResidual,
			ResidualAccountState: stateResidual,
			AccountKeySHA256:     sha256Hex(legacyKey),
			AccountStateSHA256:   stateSHA256,
			AccountKeyIdentity:   keyIdentity,
			AccountStateIdentity: stateIdentity,
		}
	}
	return LegacyAccountImportResult{
		AccountKeyCreated:    keyCreated,
		AccountStateCreated:  stateCreated,
		AccountKeySHA256:     sha256Hex(legacyKey),
		AccountStateSHA256:   stateSHA256,
		AccountKeyIdentity:   keyIdentity,
		AccountStateIdentity: stateIdentity,
	}, nil
}

func writeImportedAccountURL(stateFile, directoryURL, accountURL string) (bool, string, []byte, error) {
	st := accountState{Accounts: map[string]string{directoryURL: accountURL}}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return false, "", nil, err
	}
	raw = append(raw, '\n')
	created, identity, err := writePrivateStateExclusive(stateFile, raw)
	return created, identity, raw, err
}

func removeOwnedImportArtifacts(keyFile, stateFile string, keyCreated, stateCreated bool, keyHash, stateHash, keyIdentity, stateIdentity string) (bool, bool, error) {
	var firstErr error
	keyResidual, stateResidual := false, false
	for _, item := range []struct {
		path, hash, identity string
		created              bool
		residue              *bool
	}{{stateFile, stateHash, stateIdentity, stateCreated, &stateResidual}, {keyFile, keyHash, keyIdentity, keyCreated, &keyResidual}} {
		if !item.created {
			continue
		}
		if err := RemoveImportedArtifact(item.path, item.hash, item.identity); err != nil {
			*item.residue = true
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if keyCreated && !keyResidual {
		if err := syncAccountDir(filepath.Dir(keyFile)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if stateCreated && !stateResidual && filepath.Dir(stateFile) != filepath.Dir(keyFile) {
		if err := syncAccountDir(filepath.Dir(stateFile)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return keyResidual, stateResidual, firstErr
}

func stateHasDirectory(st accountState, directory string) bool {
	if st.Accounts != nil {
		_, ok := st.Accounts[directory]
		return ok
	}
	return st.DirectoryURL == directory && st.AccountURL != ""
}

func readPrivateAccountState(path string) (accountState, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || fi.Size() > 1<<20 {
		return accountState{}, fmt.Errorf("state file is unavailable or unsafe")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return accountState{}, err
	}
	var st accountState
	if err := json.Unmarshal(raw, &st); err != nil {
		return accountState{}, err
	}
	return st, nil
}

func readLegacyCAAccount(path string) (string, string, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return "", "", fmt.Errorf("legacy ca.conf is unavailable or unsafe")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	values := map[string]string{}
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1024), 1<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		for _, name := range []string{"ACCOUNT_URL", "CA_KEY_HASH"} {
			if !strings.HasPrefix(line, name+"=") {
				continue
			}
			if _, exists := values[name]; exists {
				return "", "", fmt.Errorf("legacy ca.conf repeats %s", name)
			}
			value := strings.TrimSpace(strings.TrimPrefix(line, name+"="))
			if len(value) >= 2 && ((value[0] == '\'' && value[len(value)-1] == '\'') || (value[0] == '"' && value[len(value)-1] == '"')) {
				value = value[1 : len(value)-1]
			}
			if value == "" || strings.ContainsAny(value, "'\"$`\\;|&<> \t\r\n") {
				return "", "", fmt.Errorf("legacy ca.conf %s is not a plain literal", name)
			}
			values[name] = value
		}
	}
	if err := s.Err(); err != nil {
		return "", "", err
	}
	if values["ACCOUNT_URL"] == "" {
		return "", "", fmt.Errorf("legacy ca.conf has no ACCOUNT_URL")
	}
	return values["ACCOUNT_URL"], values["CA_KEY_HASH"], nil
}

func validateLegacyAccountURL(directoryURL, accountURL string) error {
	dir, err := url.Parse(directoryURL)
	if err != nil || dir.Scheme != "https" || dir.Host == "" || dir.User != nil || dir.Fragment != "" {
		return fmt.Errorf("ACME directory URL is invalid")
	}
	kid, err := url.Parse(accountURL)
	if err != nil || kid.Scheme != "https" || kid.Host == "" || kid.User != nil || kid.Fragment != "" || kid.RawQuery != "" {
		return fmt.Errorf("legacy account URL is invalid")
	}
	if !strings.EqualFold(dir.Hostname(), kid.Hostname()) || dir.Port() != kid.Port() {
		return fmt.Errorf("legacy account URL authority does not match the ACME directory")
	}
	return nil
}

// legacyAccountKeyHash mirrors acme.sh __calcAccountKeyHash: SHA-256 of
// the exact account.key PEM bytes, encoded with standard padded Base64.
func legacyAccountKeyHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func readPrivatePEM(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > 1<<20 || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("legacy account key is unavailable or unsafe")
	}
	return os.ReadFile(path)
}

func writePrivateState(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".account-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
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
	err = os.Rename(tmp, path)
	if err == nil {
		err = syncAccountDir(filepath.Dir(path))
	}
	return err
}

func writePrivateStateExclusive(path string, raw []byte) (created bool, identity string, retErr error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, "", err
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return false, "", err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".account-import-*")
	if err != nil {
		return false, "", err
	}
	tmp := f.Name()
	defer func() {
		if err := os.Remove(tmp); err == nil && created {
			if info, statErr := os.Lstat(path); statErr == nil {
				if id, idErr := identityFromFileInfo(info); idErr == nil {
					identity = id
				}
			}
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return false, "", err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return false, "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return false, "", err
	}
	if err := f.Close(); err != nil {
		return false, "", err
	}
	if err := os.Link(tmp, path); err != nil {
		return false, "", err
	}
	tmpRemoveErr := os.Remove(tmp)
	info, err := os.Lstat(path)
	if err != nil {
		return true, "", fmt.Errorf("inspect imported account file identity: %w", err)
	}
	identity, err = identityFromFileInfo(info)
	if err != nil {
		return true, "", fmt.Errorf("inspect imported account file identity: %w", err)
	}
	if tmpRemoveErr != nil && !os.IsNotExist(tmpRemoveErr) {
		return true, identity, fmt.Errorf("remove temporary account link: %w", tmpRemoveErr)
	}
	if err := syncAccountDir(filepath.Dir(path)); err != nil {
		if removeErr := removeArtifactIfIdentity(path, sha256Hex(raw), identity); removeErr != nil {
			return true, identity, fmt.Errorf("sync imported account directory: %w; remove new file: %v", err, removeErr)
		}
		return false, identity, err
	}
	return true, identity, nil
}

// FileIdentity returns the stable device/inode identity of a private regular
// file. It is used with a content digest and the bridge manager lock when
// recording rollback ownership.
func FileIdentity(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("file identity requires a regular non-symlink file")
	}
	return identityFromFileInfo(info)
}

// RemoveImportedArtifact removes a file only when both its digest and stable
// device/inode/ctime identity match the import transaction's journal.
func RemoveImportedArtifact(path, expectedHash, expectedIdentity string) error {
	return removeArtifactIfIdentity(path, expectedHash, expectedIdentity)
}

func identityFromFileInfo(info os.FileInfo) (string, error) {
	sys := reflect.ValueOf(info.Sys())
	if sys.Kind() == reflect.Ptr {
		sys = sys.Elem()
	}
	if !sys.IsValid() || sys.Kind() != reflect.Struct {
		return "", fmt.Errorf("filesystem does not expose stable file identity")
	}
	dev, ino := sys.FieldByName("Dev"), sys.FieldByName("Ino")
	if !dev.IsValid() || !ino.IsValid() {
		return "", fmt.Errorf("filesystem does not expose device/inode identity")
	}
	ctime := sys.FieldByName("Ctim")
	if !ctime.IsValid() {
		ctime = sys.FieldByName("Ctimespec")
	}
	sec, nsec := int64(0), int64(0)
	if ctime.IsValid() {
		sec = reflectInt64(ctime.FieldByName("Sec"))
		nsec = reflectInt64(ctime.FieldByName("Nsec"))
	} else {
		// Keep a nanosecond timestamp in the identity on filesystems whose
		// Stat_t omits ctime. The content digest remains an independent check.
		sec, nsec = info.ModTime().Unix(), int64(info.ModTime().Nanosecond())
	}
	return fmt.Sprintf("%x:%x:%x:%x", reflectUint64(dev), reflectUint64(ino), uint64(sec), uint64(nsec)), nil
}

func reflectUint64(v reflect.Value) uint64 {
	switch v.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return uint64(v.Int())
	default:
		return 0
	}
}

func reflectInt64(v reflect.Value) int64 {
	if !v.IsValid() {
		return 0
	}
	switch v.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return int64(v.Uint())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int()
	default:
		return 0
	}
}

func removeArtifactIfIdentity(path, expectedHash, expectedIdentity string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if expectedHash == "" || expectedIdentity == "" {
		return fmt.Errorf("owned file is missing its recorded digest or identity")
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("owned file %s is unavailable or unsafe", path)
	}
	identity, err := identityFromFileInfo(info)
	if err != nil || identity != expectedIdentity {
		return fmt.Errorf("owned file %s identity changed; manual recovery required", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil || sha256Hex(raw) != expectedHash {
		return fmt.Errorf("owned file %s digest changed; manual recovery required", path)
	}
	current, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("owned file %s changed during validation; manual recovery required", path)
	}
	currentIdentity, identityErr := identityFromFileInfo(current)
	if identityErr != nil || currentIdentity != expectedIdentity || !os.SameFile(info, current) {
		return fmt.Errorf("owned file %s changed during validation; manual recovery required", path)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncAccountDir(filepath.Dir(path))
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum[:])
}

func syncAccountDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func loadAccountState(stateFile string) accountState {
	var st accountState
	if stateFile == "" {
		return st
	}
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		return st
	}
	if json.Unmarshal(raw, &st) != nil {
		return accountState{}
	}
	return st
}

// compile-time guard: the adapter must keep satisfying lego's User interface.
var _ registration.User = (*legoUser)(nil)
