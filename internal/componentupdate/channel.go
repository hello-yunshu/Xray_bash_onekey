package componentupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
)

const ChannelRel = "etc/idleleo/component-update/channel.json"

var ErrChannelNotConfigured = errors.New("component update channel is not configured")

// Channel selects the independently signed Xray/Nginx component manifest.
// It is intentionally separate from the Go manager self-update channel.
type Channel struct {
	SchemaVersion int    `json:"schemaVersion"`
	ManifestURL   string `json:"manifestUrl"`
	// Components optionally maps a component name to its own signed manifest
	// URL so a single channel can drive both Xray and Nginx automation (C10).
	Components map[string]string `json:"components,omitempty"`
	// VersionsURL optionally points at the channel's own versions metadata
	// JSON (the source for the layer-2 known-good tested version). When
	// empty the manager uses the production endpoints; a custom channel that
	// mirrors the API repo should set this so the rollback target follows the
	// channel identity instead of the default source (B-R2).
	VersionsURL string `json:"versionsUrl,omitempty"`
	// ComponentsVersions optionally overrides the versions metadata source per
	// component, mirroring Components.
	ComponentsVersions map[string]string `json:"componentsVersions,omitempty"`
}

// ManifestURLFor returns the configured manifest URL for one component,
// falling back to the shared ManifestURL when no per-component override exists.
func (c Channel) ManifestURLFor(component string) string {
	if u := strings.TrimSpace(c.Components[component]); u != "" {
		return u
	}
	return strings.TrimSpace(c.ManifestURL)
}

// VersionsURLFor returns the configured versions metadata URL for one component,
// falling back to the shared VersionsURL. An empty result means the caller
// should use the production default endpoints rather than guessing a mirror.
func (c Channel) VersionsURLFor(component string) string {
	if u := strings.TrimSpace(c.ComponentsVersions[component]); u != "" {
		return u
	}
	return strings.TrimSpace(c.VersionsURL)
}

func LoadChannel(root string) (Channel, error) {
	paths, err := host.NewPaths(root)
	if err != nil {
		return Channel{}, err
	}
	// Read status must treat a not-yet-created channel directory as
	// unconfigured while still applying host.Paths' symlink and traversal
	// checks to every existing component.
	p, err := paths.Join(ChannelRel, true)
	if err != nil {
		return Channel{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return Channel{}, ErrChannelNotConfigured
		}
		return Channel{}, err
	}
	var ch Channel
	if err := json.Unmarshal(b, &ch); err != nil {
		return Channel{}, fmt.Errorf("component update channel is not valid JSON: %w", err)
	}
	if ch.SchemaVersion != 1 {
		return Channel{}, fmt.Errorf("component update channel schema %d is not supported", ch.SchemaVersion)
	}
	if ch.ManifestURL == "" && len(ch.Components) == 0 {
		return Channel{}, fmt.Errorf("component update channel has no manifest URL")
	}
	if ch.ManifestURL != "" {
		if err := release.ValidateManifestURL(ch.ManifestURL); err != nil {
			return Channel{}, fmt.Errorf("component update manifest URL: %w", err)
		}
	}
	for component, u := range ch.Components {
		if component != KindXray && component != KindNginx {
			return Channel{}, fmt.Errorf("component update channel has unknown component %q", component)
		}
		if err := release.ValidateManifestURL(u); err != nil {
			return Channel{}, fmt.Errorf("component update manifest URL for %s: %w", component, err)
		}
	}
	if ch.VersionsURL != "" {
		if err := release.ValidateManifestURL(ch.VersionsURL); err != nil {
			return Channel{}, fmt.Errorf("component update versions URL: %w", err)
		}
	}
	for component, u := range ch.ComponentsVersions {
		if component != KindXray && component != KindNginx {
			return Channel{}, fmt.Errorf("component update channel has unknown versions component %q", component)
		}
		if err := release.ValidateManifestURL(u); err != nil {
			return Channel{}, fmt.Errorf("component update versions URL for %s: %w", component, err)
		}
	}
	return ch, nil
}

// ConfigureChannel persists only the component channel URL. It neither
// downloads a manifest nor changes installed binaries.
func ConfigureChannel(root, manifestURL string) (Channel, error) {
	return ConfigureChannelComponent(root, "", manifestURL)
}

// ConfigureChannelComponent stores a manifest URL either as the shared channel
// (component empty) or per component, preserving the other component's entry.
func ConfigureChannelComponent(root, component, manifestURL string) (Channel, error) {
	if err := release.ValidateManifestURL(manifestURL); err != nil {
		return Channel{}, err
	}
	component = strings.ToLower(strings.TrimSpace(component))
	if component != "" && component != KindXray && component != KindNginx {
		return Channel{}, fmt.Errorf("component must be xray or nginx")
	}
	paths, err := host.NewPaths(root)
	if err != nil {
		return Channel{}, err
	}
	p, err := paths.Join(ChannelRel, true)
	if err != nil {
		return Channel{}, err
	}
	ch, loadErr := LoadChannel(root)
	if loadErr != nil {
		if !errors.Is(loadErr, ErrChannelNotConfigured) {
			return Channel{}, loadErr
		}
		ch = Channel{SchemaVersion: 1}
	}
	ch.SchemaVersion = 1
	if component == "" {
		ch.ManifestURL = strings.TrimSpace(manifestURL)
	} else {
		if ch.Components == nil {
			ch.Components = map[string]string{}
		}
		ch.Components[component] = strings.TrimSpace(manifestURL)
	}
	b, err := json.MarshalIndent(ch, "", "  ")
	if err != nil {
		return Channel{}, err
	}
	if err := writeChannelAtomic(p, append(b, '\n')); err != nil {
		return Channel{}, err
	}
	return ch, nil
}

func writeChannelAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".component-channel-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
