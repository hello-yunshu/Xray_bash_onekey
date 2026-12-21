package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// IdentityFile is the relative path of the non-Metadata identity sidecar. It
// mirrors the Bash install_config.json fields that describe per-user Reality
// credentials (.reality_clients) and the UUIDv5 mapping string (.idc) without
// weakening Metadata's "no secrets" contract.
const IdentityFile = "etc/idleleo/v1/identity.json"

// RealityClient is one user's Reality binding, mirroring Bash's
// install_config.reality_clients[uuid] = {shortIds, spiderx_path}.
type RealityClient struct {
	ShortIDs    string `json:"shortIds,omitempty"`
	SpiderXPath string `json:"spiderx_path,omitempty"`
}

// Identity mirrors the Bash install_config identity fields Go needs to keep
// users, UUIDv5 mappings and per-user Reality credentials stable.
type Identity struct {
	SchemaVersion  int                      `json:"schemaVersion"`
	IDC            string                   `json:"idc,omitempty"`
	RealityClients map[string]RealityClient `json:"reality_clients,omitempty"`
}

// LoadIdentity reads the identity sidecar. A missing file is an empty state,
// not an error; a corrupt file is refused so callers never silently drop
// per-user credentials.
func LoadIdentity(paths host.Paths) (Identity, error) {
	id := Identity{SchemaVersion: 1, RealityClients: map[string]RealityClient{}}
	p, err := paths.Join(IdentityFile, false)
	if err != nil {
		if os.IsNotExist(err) {
			return id, nil
		}
		return id, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return id, nil
		}
		return id, err
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return id, fmt.Errorf("identity state is not valid JSON: %w", err)
	}
	if err := json.Unmarshal(b, &id); err != nil {
		return id, fmt.Errorf("identity state schema is invalid: %w", err)
	}
	if id.SchemaVersion == 0 {
		id.SchemaVersion = 1
	}
	if id.SchemaVersion != 1 {
		return id, fmt.Errorf("identity schema %d is newer than supported 1", id.SchemaVersion)
	}
	if id.RealityClients == nil {
		id.RealityClients = map[string]RealityClient{}
	}
	return id, nil
}

// SaveIdentity writes the identity sidecar atomically (0600, fsync file and
// directory). An empty map is dropped from disk so no stale credentials survive
// after the last user is removed.
func SaveIdentity(paths host.Paths, id Identity) error {
	id.SchemaVersion = 1
	p, err := paths.Join(IdentityFile, true)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create identity directory: %w", err)
	}
	if len(id.RealityClients) == 0 {
		id.RealityClients = nil
	}
	body, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	tmp, err := os.CreateTemp(dir, ".identity-*")
	if err != nil {
		return fmt.Errorf("create identity temp: %w", err)
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, p); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ImportLegacyIdentity reads the Bash install_config.json identity fields
// (.idc, .reality_clients, .spiderx_path, .multi_user) without modifying the
// legacy file. A missing or unreadable legacy config yields an unchanged
// identity so a pure Go install is unaffected.
func ImportLegacyIdentity(paths host.Paths, id Identity) Identity {
	p, err := paths.Join(paths.LegacyConfig(), false)
	if err != nil {
		return id
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return id
	}
	var legacy struct {
		IDC            string `json:"idc"`
		SpiderX        string `json:"spiderx_path"`
		ID             string `json:"id"`
		MultiUser      string `json:"multi_user"`
		RealityClients map[string]struct {
			ShortIDs    string `json:"shortIds"`
			SpiderXPath string `json:"spiderx_path"`
		} `json:"reality_clients"`
	}
	if err := json.Unmarshal(b, &legacy); err != nil {
		return id
	}
	if id.IDC == "" && legacy.IDC != "" {
		id.IDC = legacy.IDC
	}
	if id.RealityClients == nil {
		id.RealityClients = map[string]RealityClient{}
	}
	for uuid, client := range legacy.RealityClients {
		uuid = strings.TrimSpace(uuid)
		if uuid == "" {
			continue
		}
		if existing, ok := id.RealityClients[uuid]; ok {
			if existing.ShortIDs == "" {
				existing.ShortIDs = client.ShortIDs
			}
			if existing.SpiderXPath == "" {
				existing.SpiderXPath = client.SpiderXPath
			}
			id.RealityClients[uuid] = existing
			continue
		}
		id.RealityClients[uuid] = RealityClient{ShortIDs: client.ShortIDs, SpiderXPath: client.SpiderXPath}
	}
	// Bash's install-time spiderX lives at top level before any user is added.
	if legacy.ID != "" && legacy.SpiderX != "" {
		if existing, ok := id.RealityClients[legacy.ID]; !ok || existing.SpiderXPath == "" {
			existing.SpiderXPath = legacy.SpiderX
			id.RealityClients[legacy.ID] = existing
		}
	}
	if len(id.RealityClients) == 0 {
		id.RealityClients = nil
	}
	return id
}

// SetRealityClient records or updates one user's Reality mapping.
func (id *Identity) SetRealityClient(uuid string, client RealityClient) {
	uuid = strings.TrimSpace(uuid)
	if uuid == "" {
		return
	}
	if id.RealityClients == nil {
		id.RealityClients = map[string]RealityClient{}
	}
	id.RealityClients[uuid] = client
}

// DeleteRealityClient removes one user's mapping and returns it.
func (id *Identity) DeleteRealityClient(uuid string) (RealityClient, bool) {
	if id.RealityClients == nil {
		return RealityClient{}, false
	}
	client, ok := id.RealityClients[uuid]
	delete(id.RealityClients, uuid)
	if len(id.RealityClients) == 0 {
		id.RealityClients = nil
	}
	return client, ok
}

// MultiUser reports whether the runtime config has more than one client in any
// inbound (Bash keeps multi_user=yes only while that is true).
func MultiUser(root map[string]any) bool {
	inbounds, _ := root["inbounds"].([]any)
	for _, item := range inbounds {
		in, _ := item.(map[string]any)
		settings, _ := in["settings"].(map[string]any)
		clients, _ := settings["clients"].([]any)
		if len(clients) > 1 {
			return true
		}
	}
	return false
}
