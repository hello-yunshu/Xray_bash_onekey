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
	if err := release.ValidateManifestURL(ch.ManifestURL); err != nil {
		return Channel{}, fmt.Errorf("component update manifest URL: %w", err)
	}
	return ch, nil
}

// ConfigureChannel persists only the component channel URL. It neither
// downloads a manifest nor changes installed binaries.
func ConfigureChannel(root, manifestURL string) (Channel, error) {
	if err := release.ValidateManifestURL(manifestURL); err != nil {
		return Channel{}, err
	}
	paths, err := host.NewPaths(root)
	if err != nil {
		return Channel{}, err
	}
	p, err := paths.Join(ChannelRel, true)
	if err != nil {
		return Channel{}, err
	}
	ch := Channel{SchemaVersion: 1, ManifestURL: strings.TrimSpace(manifestURL)}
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
