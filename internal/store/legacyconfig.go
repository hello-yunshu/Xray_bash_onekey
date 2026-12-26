package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// LegacyInstallConfigRel is Bash's install_config.json path relative to root.
const LegacyInstallConfigRel = "etc/idleleo/conf/install_config.json"

// SyncLegacyShellVersion updates only shell_version in an existing Bash
// install_config.json, preserving every other field and the file mode. An
// absent file is left absent: native Go installs do not fabricate Bash
// ownership metadata. The boolean reports whether the file changed.
func SyncLegacyShellVersion(paths host.Paths, version string) (bool, error) {
	version = strings.TrimSpace(version)
	if version == "" {
		return false, nil
	}
	p := filepath.Join(paths.Root, LegacyInstallConfigRel)
	info, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file; refusing to update shell_version", p)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return false, err
	}
	var cfg map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&cfg); err != nil {
		return false, fmt.Errorf("install_config.json is not a JSON object: %w", err)
	}
	if cfg == nil {
		return false, fmt.Errorf("install_config.json is not a JSON object")
	}
	if current, ok := cfg["shell_version"].(string); ok && strings.TrimSpace(current) == version {
		return false, nil
	}
	cfg["shell_version"] = version
	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return false, err
	}
	body = append(body, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(p), ".install-config-*.tmp")
	if err != nil {
		return false, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(name, p); err != nil {
		return false, err
	}
	return true, nil
}
