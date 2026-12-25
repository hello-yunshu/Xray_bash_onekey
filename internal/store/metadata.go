package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// ManagerSchemaVersion is the Phase 01 metadata schema.
const ManagerSchemaVersion = 1

// MetadataFileMode is the owner-only mode for manager metadata files. Metadata
// mirrors the install snapshot, public entry host and IDC mapping: it carries no
// private key or UUID, but it is still operator-private, so it must not be
// world-readable. The runtime config and account key keep their own explicit
// modes; this constant is the single source for metadata writes.
const MetadataFileMode = 0o600

var shaHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Metadata is the ownership record. It never stores UUIDs, private keys or
// shortIds; those remain in the native runtime config.
type Metadata struct {
	SchemaVersion     int              `json:"schemaVersion"`
	ActiveEngine      string           `json:"activeEngine"`
	Provenance        string           `json:"provenance,omitempty"`
	Role              string           `json:"role"`
	TLS               string           `json:"tls"`
	Transport         string           `json:"transport"`
	RuntimeConfigPath string           `json:"runtimeConfigPath"`
	RuntimeSHA256     string           `json:"runtimeSha256"`
	OwnedResources    []string         `json:"ownedResources"`
	UpdatedAt         string           `json:"updatedAt"`
	Install           *InstallSnapshot `json:"install,omitempty"`
	// BalanceRole distinguishes a reality-balance primary (it owns the Nginx
	// front) from reality-nginx, whose TLS label is also "Reality". It is
	// omitted when unknown so metadata written before this field stays readable.
	BalanceRole string `json:"balanceRole,omitempty"`
	// ShareLinkOnly is link decoration, not server configuration: a Reality
	// client may use any uTLS fingerprint or spiderX and the server behaves the
	// same. The JSON name states the scope, and nothing here is written to the
	// runtime config or requires a restart/reload.
	ShareLinkOnly *ShareLinkPrefs `json:"shareLinkOnly,omitempty"`
	// SNIGuard records the online unknown-SNI policy. It is omitted on installs
	// that never changed it, so older metadata stays readable.
	SNIGuard *SNIGuardState `json:"sniGuard,omitempty"`
	// OverlaySHA256 is the digest of overlay.json at the last successful
	// compile. Empty when the install has no overlay.
	OverlaySHA256 string `json:"overlaySha256,omitempty"`
	// ConfigOwnership is ""/"managed" (default) or "manual" (the operator owns
	// config.json directly; managed edits refuse and drift does not block).
	ConfigOwnership string `json:"configOwnership,omitempty"`
	// LastRebaseline records the most recent `xray config rebaseline --accept`.
	LastRebaseline *RebaselineRecord `json:"lastRebaseline,omitempty"`
}

// RebaselineRecord is the non-secret audit trail of an accepted drift.
type RebaselineRecord struct {
	At          string   `json:"at"`
	OldSHA256   string   `json:"oldSha256"`
	NewSHA256   string   `json:"newSha256"`
	Reason      string   `json:"reason,omitempty"`
	ManagedDiff []string `json:"managedDiff"`
}

// SNIGuardState is the non-secret description of the Reality+Nginx guard.
type SNIGuardState struct {
	Enabled     bool   `json:"enabled"`
	Policy      string `json:"policy"`
	DecoyDomain string `json:"decoyDomain,omitempty"`
}

// ShareLinkPrefs carries the share-link-only Reality decorations.
type ShareLinkPrefs struct {
	Fingerprint string `json:"fingerprint,omitempty"`
	SpiderX     string `json:"spiderX,omitempty"`
}

// InstallSnapshot is the non-secret install fingerprint Bash keeps in
// install_config.json: engine version, public entry port and the effective
// Reality origin. Metadata written before this field existed simply lacks it.
type InstallSnapshot struct {
	EngineVersion string `json:"engineVersion,omitempty"`
	// ShellVersion mirrors the non-secret shell_version field Bash keeps in
	// install_config.json so a Go-managed install can round-trip to Bash.
	ShellVersion string `json:"shellVersion,omitempty"`
	Port         int    `json:"port"`
	RedirectPort int    `json:"redirectPort,omitempty"`
	// Host is the operator-visible public address used in share links
	// (Bash install_config.json host). It is not exported to the runtime config.
	Host        string   `json:"host,omitempty"`
	Target      string   `json:"target,omitempty"`
	ServerNames []string `json:"serverNames,omitempty"`
	// IDC is the non-secret UUIDv5 mapping string Bash keeps as .idc.
	IDC string `json:"idc,omitempty"`
	// SpiderX is the primary client's Reality disguise path.
	SpiderX string `json:"spiderX,omitempty"`
}

// LoadMetadata reads and validates metadata without writing.
func LoadMetadata(paths host.Paths) (Metadata, string, error) {
	p, err := paths.Join(paths.ManagerMetadata(), false)
	if err != nil {
		if os.IsNotExist(err) {
			return Metadata{}, "", New(KindNotFound, "manager metadata not installed", err)
		}
		return Metadata{}, "", ClassifyOS("manager metadata path", err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return Metadata{}, "", ClassifyOS("manager metadata read", err)
	}
	var raw map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return Metadata{}, "", New(KindCorrupt, "manager metadata is not valid JSON", err)
	}
	if err := rejectSecrets(raw, "metadata"); err != nil {
		return Metadata{}, "", err
	}
	var m Metadata
	if err := json.Unmarshal(b, &m); err != nil {
		return Metadata{}, "", New(KindCorrupt, "manager metadata schema is invalid", err)
	}
	if m.SchemaVersion > ManagerSchemaVersion {
		return m, digest(b), New(KindSchemaHigh,
			fmt.Sprintf("manager metadata schema %d is newer than supported %d", m.SchemaVersion, ManagerSchemaVersion), nil)
	}
	if m.SchemaVersion != ManagerSchemaVersion {
		return m, digest(b), New(KindCorrupt, "manager metadata schemaVersion must be 1", nil)
	}
	if m.ActiveEngine != "xray" {
		return m, digest(b), New(KindUnsupported, "activeEngine is not xray", nil)
	}
	if m.Role != "node" && m.Role != "relay" {
		return m, digest(b), New(KindUnsupported, "role must be node or relay", nil)
	}
	switch m.TLS {
	case "Reality", "TLS", "None":
	default:
		return m, digest(b), New(KindUnsupported, "unsupported tls mode", nil)
	}
	if m.RuntimeSHA256 != "" && !shaHex.MatchString(m.RuntimeSHA256) {
		return m, digest(b), New(KindCorrupt, "runtimeSha256 must be 64 lowercase hex characters", nil)
	}
	if m.OverlaySHA256 != "" && !shaHex.MatchString(m.OverlaySHA256) {
		return m, digest(b), New(KindCorrupt, "overlaySha256 must be 64 lowercase hex characters", nil)
	}
	switch m.ConfigOwnership {
	case "", "managed", "manual":
	default:
		return m, digest(b), New(KindUnsupported, "configOwnership must be managed or manual", nil)
	}
	if m.LastRebaseline != nil {
		if m.LastRebaseline.OldSHA256 != "" && !shaHex.MatchString(m.LastRebaseline.OldSHA256) {
			return m, digest(b), New(KindCorrupt, "lastRebaseline.oldSha256 must be 64 lowercase hex characters", nil)
		}
		if m.LastRebaseline.NewSHA256 != "" && !shaHex.MatchString(m.LastRebaseline.NewSHA256) {
			return m, digest(b), New(KindCorrupt, "lastRebaseline.newSha256 must be 64 lowercase hex characters", nil)
		}
	}
	if m.Install != nil && (m.Install.Port < 1 || m.Install.Port > 65535) {
		return m, digest(b), New(KindCorrupt, "install.port must be between 1 and 65535", nil)
	}
	return m, digest(b), nil
}

func rejectSecrets(v any, where string) error {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			lower := strings.ToLower(k)
			switch lower {
			case "uuid", "privatekey", "private_key", "shortid", "shortids", "password", "secret":
				return New(KindCorrupt, fmt.Sprintf("%s must not store secret field %q; reference the native config instead", where, k), nil)
			}
			if err := rejectSecrets(child, where+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range t {
			if err := rejectSecrets(child, fmt.Sprintf("%s[%d]", where, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// HashBytes exposes the same SHA256 used for runtime fingerprints.
func HashBytes(b []byte) string { return digest(b) }

// ReadRegular reads a regular file, refusing symlinks and non-files.
func ReadRegular(path, label string) ([]byte, os.FileMode, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, 0, ClassifyOS(label, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, 0, New(KindUnsupported, label+" is a symlink; refusing", nil)
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, New(KindUnsupported, label+" is not a regular file", nil)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, ClassifyOS(label, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil {
		return nil, 0, ClassifyOS(label, err)
	}
	return b, fi.Mode(), nil
}

// ValidateManagerPath prevents an absolute or traversing metadata runtime path.
func ValidateManagerPath(rel string) error {
	if rel == "" || strings.Contains(rel, "..") || strings.HasPrefix(rel, "/") {
		return errors.New("runtimeConfigPath must be a relative path without ..")
	}
	return nil
}
