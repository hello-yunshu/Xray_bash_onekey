package geodata

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// VersionRel is the Bash-compatible metadata path under the managed config.
const VersionRel = "etc/idleleo/conf/xray/geo_version.json"

// AssetManifestRel is stored beside geo_version.json, outside the live
// geodata asset directory, so the directory keeps exactly its two assets.
const AssetManifestRel = "etc/idleleo/conf/xray/geo_assets.json"

var versionTag = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// ResolveVersion pins the immutable release tag like Bash geo_update.sh. For
// the default GitHub release URL it follows releases/latest; custom mirrors
// use their last path segment when it is a valid tag, otherwise "custom".
func ResolveVersion(ctx context.Context, baseURL string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultURL
	}
	if base == DefaultURL {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest", nil)
		if err != nil {
			return "", err
		}
		c := host.NewDownloadClient(30 * time.Second)
		resp, err := c.Do(req)
		if err != nil {
			return "", fmt.Errorf("failed to resolve immutable GeoData release tag: %w", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		path := resp.Request.URL.Path
		idx := strings.LastIndex(path, "/releases/tag/")
		if idx < 0 {
			return "", fmt.Errorf("failed to resolve immutable GeoData release tag: final URL %s is not a release tag", path)
		}
		tag := path[idx+len("/releases/tag/"):]
		if !versionTag.MatchString(tag) {
			return "", fmt.Errorf("failed to resolve immutable GeoData release tag: invalid tag %q", tag)
		}
		return tag, nil
	}
	last := pathBase(base)
	if versionTag.MatchString(last) {
		return last, nil
	}
	return "custom", nil
}

func pathBase(raw string) string {
	raw = strings.TrimRight(raw, "/")
	if idx := strings.LastIndex(raw, "/"); idx >= 0 {
		return raw[idx+1:]
	}
	return raw
}

// WriteVersionMetadata records the pinned tag for both assets at the
// Bash-compatible path, preserving other keys in an existing metadata file.
func WriteVersionMetadata(root, tag string) (string, error) {
	target := filepath.Join(root, VersionRel)
	if info, err := os.Lstat(target); err == nil {
		if !info.Mode().IsRegular() {
			return target, fmt.Errorf("unsafe GeoData version metadata %s: expected a regular file", target)
		}
	} else if !os.IsNotExist(err) {
		return target, err
	}
	doc := map[string]any{}
	if raw, err := os.ReadFile(target); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return target, fmt.Errorf("invalid existing GeoData version metadata: %w", err)
		}
	}
	versions, ok := doc["geo_versions"].(map[string]any)
	if !ok {
		versions = map[string]any{}
	}
	for _, asset := range Assets {
		versions[asset] = tag
	}
	doc["geo_versions"] = versions
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return target, err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return target, err
	}
	if err := writeFileAtomic(target, append(out, '\n'), 0o644); err != nil {
		return target, err
	}
	return target, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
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
	return os.Rename(name, path)
}

// ValidateStaged runs the installed Xray binary with the staged assets before
// anything is committed, mirroring Bash's "run -test" pre-validation. It
// returns validated=false with a detail when binary/config are unavailable.
func ValidateStaged(ctx context.Context, root, stageDir, cfgPath string) (bool, string, error) {
	bin := findXray(root)
	if bin == "" {
		return false, "xray binary unavailable; skipped staged asset pre-validation", nil
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return false, "runtime config unavailable; skipped staged asset pre-validation", nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, "", fmt.Errorf("xray GeoData pre-validation failed: runtime config is not valid JSON: %w", err)
	}
	outbounds, _ := doc["outbounds"].([]any)
	tag := ""
	if len(outbounds) > 0 {
		if first, ok := outbounds[0].(map[string]any); ok {
			tag, _ = first["tag"].(string)
		}
	}
	if tag == "" {
		return false, "", fmt.Errorf("xray GeoData pre-validation failed: runtime config has no tagged outbound for GeoData validation")
	}
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]any)
	rules = append(rules, map[string]any{
		"type": "field", "ip": []any{"geoip:private"}, "domain": []any{"geosite:cn"}, "outboundTag": tag,
	})
	routing["rules"] = rules
	validationConfig, err := json.Marshal(doc)
	if err != nil {
		return false, "", fmt.Errorf("xray GeoData pre-validation failed: %w", err)
	}
	cfgOut := filepath.Join(stageDir, "validation-config.json")
	if err := os.WriteFile(cfgOut, validationConfig, 0o600); err != nil {
		return false, "", fmt.Errorf("xray GeoData pre-validation failed: %w", err)
	}
	defer os.Remove(cfgOut)
	res, err := host.Run(ctx, host.ExecSpec{
		Path:    bin,
		Args:    []string{"run", "-test", "-config", cfgOut},
		Env:     []string{"XRAY_LOCATION_ASSET=" + stageDir},
		Timeout: 60 * time.Second,
	})
	if err != nil {
		return false, "", fmt.Errorf("xray GeoData pre-validation failed: %w", err)
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		return false, "", fmt.Errorf("xray rejected staged GeoData (exit %d): %s", res.ExitCode, msg)
	}
	return true, "staged assets accepted by xray run -test", nil
}

func findXray(root string) string {
	candidates := []string{
		filepath.Join(root, "usr/local/bin/xray"),
		filepath.Join(root, "usr/bin/xray"),
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return c
		}
	}
	if root == "/" {
		if bin, err := exec.LookPath("xray"); err == nil {
			return bin
		}
	}
	return ""
}

// MigrateLegacyDir migrates a foreign /usr/local/share/xray tree into the
// managed /etc/idleleo/share/xray and leaves a compatibility symlink, matching
// the Bash old-layout migration contract. On any failure the legacy tree is
// left untouched.
func MigrateLegacyDir(root string) (string, bool, error) {
	legacyRel := "usr/local/share/xray"
	legacy := filepath.Join(root, legacyRel)
	managed := filepath.Join(root, DirRel)
	info, err := os.Lstat(legacy)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", false, nil
	}
	if !info.IsDir() {
		return "", false, fmt.Errorf("legacy GeoData path %s is not a directory; leaving it untouched", legacy)
	}
	entries, err := os.ReadDir(legacy)
	if err != nil {
		return "", false, err
	}
	for _, entry := range entries {
		ein, err := os.Lstat(filepath.Join(legacy, entry.Name()))
		if err != nil {
			return "", false, err
		}
		if !ein.Mode().IsRegular() {
			return "", false, fmt.Errorf("legacy GeoData directory contains non-regular entry %q; leaving it untouched", entry.Name())
		}
	}
	if err := os.MkdirAll(managed, 0o755); err != nil {
		return "", false, err
	}
	copied := []string{}
	cleanupCopied := func() {
		for _, base := range copied {
			_ = os.Remove(filepath.Join(managed, base))
		}
	}
	for _, entry := range entries {
		base := entry.Name()
		dst := filepath.Join(managed, base)
		if _, err := os.Lstat(dst); err == nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(legacy, base))
		if err != nil {
			cleanupCopied()
			return "", false, fmt.Errorf("legacy GeoData copy failed for %s; leaving the old directory in place: %w", base, err)
		}
		if err := writeFileAtomic(dst, data, 0o644); err != nil {
			cleanupCopied()
			return "", false, fmt.Errorf("legacy GeoData copy failed for %s; leaving the old directory in place: %w", base, err)
		}
		copied = append(copied, base)
	}
	for _, asset := range Assets {
		if st, err := os.Stat(filepath.Join(managed, asset)); err != nil || !st.Mode().IsRegular() {
			cleanupCopied()
			return "", false, fmt.Errorf("managed GeoData directory is missing %s after migration; leaving the old directory in place", asset)
		}
	}
	backup := legacy + ".legacy-migrate." + strconv.Itoa(os.Getpid())
	if err := os.Rename(legacy, backup); err != nil {
		cleanupCopied()
		return "", false, fmt.Errorf("legacy GeoData directory replace failed; leaving the old directory in place: %w", err)
	}
	if err := os.Symlink("/"+DirRel, legacy); err != nil {
		_ = os.Rename(backup, legacy)
		cleanupCopied()
		return "", false, fmt.Errorf("legacy GeoData symlink failed; restored the old directory: %w", err)
	}
	conflict := false
	if left, err := os.ReadDir(backup); err == nil {
		for _, entry := range left {
			a, errA := os.ReadFile(filepath.Join(backup, entry.Name()))
			b, errB := os.ReadFile(filepath.Join(managed, entry.Name()))
			if errA == nil && errB == nil && string(a) != string(b) {
				conflict = true
				break
			}
		}
	}
	if conflict {
		return fmt.Sprintf("migrated legacy GeoData directory to %s; conflicting legacy copies kept in %s", managed, backup), true, nil
	}
	_ = os.RemoveAll(backup)
	return fmt.Sprintf("migrated legacy GeoData directory to %s and linked %s", managed, legacy), true, nil
}
