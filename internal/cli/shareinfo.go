package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// collectShareInfo renders one config into the same share/Clash view used by
// `xray share`. Keeping the fan-out here lets the write-back path persist the
// exact links an operator sees instead of maintaining a second renderer.
func collectShareInfo(root, path string, raw []byte, shareOpts xraycfg.ShareOptions, inbound int, inboundSet bool) (xraycfg.ShareInfo, error) {
	meta, managed, stale := managedShareMetadata(root, path, raw)
	primaryInbound := xraycfg.PrimaryProxyInbound(raw)
	effectiveInbound := inbound
	if !inboundSet {
		effectiveInbound = primaryInbound
	}
	if managed {
		listenAddr := xraycfg.InboundListen(raw, effectiveInbound)
		loopback := listenAddr == "127.0.0.1" || listenAddr == "::1" || listenAddr == "localhost"
		if effectiveInbound == primaryInbound || (loopback && meta.TLS != "" && meta.TLS != "None") {
			applyShareMetadataDefaults(&shareOpts, meta)
		}
		if effectiveInbound == primaryInbound && meta.ShareLinkOnly != nil {
			shareOpts.Fingerprint = meta.ShareLinkOnly.Fingerprint
			shareOpts.SpiderX = meta.ShareLinkOnly.SpiderX
		}
	}
	info, err := xraycfg.ShareConfig(raw, shareOpts)
	if err != nil {
		return xraycfg.ShareInfo{}, err
	}
	if !inboundSet {
		indices := xraycfg.VLESSInboundIndices(raw)
		for _, idx := range indices {
			if idx == effectiveInbound {
				continue
			}
			altOpts := shareOpts
			altOpts.InboundIndex = idx
			altOpts.InboundIndexSet = true
			if managed {
				la := xraycfg.InboundListen(raw, idx)
				if (la == "127.0.0.1" || la == "::1" || la == "localhost") && meta.TLS != "" && meta.TLS != "None" {
					applyShareMetadataDefaults(&altOpts, meta)
				}
			}
			alt, altErr := xraycfg.ShareConfig(raw, altOpts)
			if altErr != nil || alt.ShareURI == "" {
				msg := "inbound not shareable"
				if altErr != nil {
					msg = altErr.Error()
				}
				info.AdditionalShares = append(info.AdditionalShares, xraycfg.AdditionalShare{Inbound: idx, Warning: msg})
				info.Warnings = append(info.Warnings, fmt.Sprintf("additional inbound %d: %s (pass --inbound %d --public-security/--public-port explicitly)", idx, msg, idx))
				continue
			}
			share := xraycfg.AdditionalShare{
				Inbound: idx, Transport: alt.Transport, ShareURI: alt.ShareURI, ClashYAML: alt.ClashYAML,
			}
			if len(alt.Warnings) > 0 {
				share.Warning = strings.Join(alt.Warnings, "; ")
				info.Warnings = append(info.Warnings, fmt.Sprintf("additional inbound %d: %s", idx, share.Warning))
			}
			info.AdditionalShares = append(info.AdditionalShares, share)
		}
	}
	if managed {
		if paths, pathErr := host.NewPaths(root); pathErr == nil {
			if identity, idErr := loadIdentityForShare(paths); idErr == nil {
				if binding, ok := identity.RealityClients[info.UUID]; ok {
					changed := false
					if binding.ShortIDs != "" {
						shareOpts.ShortID = binding.ShortIDs
						changed = true
					}
					if binding.SpiderXPath != "" {
						shareOpts.SpiderX = binding.SpiderXPath
						changed = true
					}
					if changed {
						if rebound, reboundErr := xraycfg.ShareConfig(raw, shareOpts); reboundErr == nil {
							// Re-rendering the primary link must not drop the
							// additional inbound fan-out / warnings collected above.
							keptShares := info.AdditionalShares
							keptWarnings := info.Warnings
							info = rebound
							info.AdditionalShares = keptShares
							info.Warnings = append(keptWarnings, rebound.Warnings...)
						}
					}
				}
			}
		}
	}
	if stale != "" {
		info.Warnings = append(info.Warnings, stale)
	}
	return info, nil
}

func loadIdentityForShare(paths host.Paths) (store.Identity, error) {
	return store.LoadIdentity(paths)
}

// mergeClashFragments turns per-inbound `proxies:` documents into one valid
// Clash YAML document. Node names are made unique because Clash treats proxy
// names as identifiers; the first occurrence keeps its original name so
// single-inbound output is byte-for-byte familiar.
func mergeClashFragments(info xraycfg.ShareInfo) string {
	blocks := make([]string, 0, 1+len(info.AdditionalShares))
	used := map[string]bool{}
	appendFragment := func(fragment, suffix string) {
		if strings.TrimSpace(fragment) == "" {
			return
		}
		lines := strings.Split(strings.TrimRight(fragment, "\n"), "\n")
		if len(lines) == 0 || strings.TrimSpace(lines[0]) != "proxies:" {
			return
		}
		for i := 1; i < len(lines); i++ {
			line := lines[i]
			const prefix = "  - name: "
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			name, err := strconv.Unquote(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
			if err != nil || name == "" {
				continue
			}
			unique := name
			for n := 1; used[unique]; n++ {
				if suffix != "" {
					unique = fmt.Sprintf("%s-%s-%d", name, suffix, n)
				} else {
					unique = fmt.Sprintf("%s-%d", name, n)
				}
			}
			used[unique] = true
			if unique != name {
				lines[i] = prefix + strconv.Quote(unique)
			}
			break
		}
		blocks = append(blocks, strings.Join(lines[1:], "\n"))
	}
	appendFragment(info.ClashYAML, "")
	for _, alt := range info.AdditionalShares {
		appendFragment(alt.ClashYAML, fmt.Sprintf("%s-%d", alt.Transport, alt.Inbound))
	}
	if len(blocks) == 0 {
		return "proxies: []\n"
	}
	return "proxies:\n" + strings.Join(blocks, "\n") + "\n"
}

func renderShareInfoFile(info xraycfg.ShareInfo) string {
	var b strings.Builder
	b.WriteString("# idleleo xray share info (managed; regenerate with `idleleo xray share --write-info`)\n")
	fmt.Fprintf(&b, "mode=%s\n", info.Mode)
	fmt.Fprintf(&b, "transport=%s\n", info.Transport)
	fmt.Fprintf(&b, "uuid=%s\n", info.UUID)
	fmt.Fprintf(&b, "email=%s\n", info.Email)
	fmt.Fprintf(&b, "host=%s\n", info.Host)
	fmt.Fprintf(&b, "port=%d\n", info.Port)
	if info.ShareURI != "" {
		fmt.Fprintf(&b, "share=%s\n", info.ShareURI)
	}
	for _, alt := range info.AdditionalShares {
		if alt.ShareURI != "" {
			fmt.Fprintf(&b, "share[inbound %d, transport=%s]=%s\n", alt.Inbound, alt.Transport, alt.ShareURI)
		}
	}
	for _, w := range info.Warnings {
		fmt.Fprintf(&b, "warning=%s\n", w)
	}
	fmt.Fprintf(&b, "clash_config=%s\n", "etc/idleleo/info/xray_info_clash.yaml")
	return b.String()
}

func writeSensitiveFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(path, 0o600)
}

// writeShareInfoFiles persists the Bash-compatible info and Clash files with
// 0600 permissions. It never writes private keys: UUIDs and public share
// material only. Callers decide whether a write failure is fatal.
func writeShareInfoFiles(root string, info xraycfg.ShareInfo) (string, string, error) {
	paths, err := host.NewPaths(root)
	if err != nil {
		return "", "", err
	}
	infoPath, err := paths.Join(paths.InfoFile(), true)
	if err != nil {
		return "", "", err
	}
	clashPath, err := paths.Join(paths.InfoClashFile(), true)
	if err != nil {
		return "", "", err
	}
	if err := writeSensitiveFile(clashPath, []byte(mergeClashFragments(info))); err != nil {
		return "", "", err
	}
	if err := writeSensitiveFile(infoPath, []byte(renderShareInfoFile(info))); err != nil {
		return "", "", err
	}
	return infoPath, clashPath, nil
}

// writeShareInfoFromConfig reads the config and renders defaults into the
// managed info files. A missing metadata/config is reported as an error; call
// sites that only need best-effort persistence add a warning instead.
func writeShareInfoFromConfig(root, path string, overrides xraycfg.ShareOptions) (string, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	inferred := false
	if strings.TrimSpace(overrides.Host) == "" {
		if host := fallbackShareHost(root, path, raw); host != "" {
			overrides.Host = host
			inferred = true
		}
	}
	info, err := collectShareInfo(root, path, raw, overrides, 0, false)
	if err != nil {
		return "", "", err
	}
	if inferred && strings.EqualFold(info.Mode, xraycfg.ModeReality) {
		info.Warnings = append(info.Warnings, "share host inferred from install metadata; run `idleleo xray share --host <public-ip-or-domain> --write-info` to override")
	}
	return writeShareInfoFiles(root, info)
}

// fallbackShareHost chooses the least surprising public dial address available
// without asking the operator. Install.Host is authoritative because Bash
// records the actual dial host there (local IP for Reality, domain for TLS).
// Reality serverNames/target are network camouflage, never client dial
// addresses; loopback and wildcard listeners are also skipped.
func fallbackShareHost(root, path string, raw []byte) string {
	meta, managed, _ := managedShareMetadata(root, path, raw)
	if managed && meta.Install != nil {
		if h := strings.TrimSpace(meta.Install.Host); h != "" {
			return h
		}
		if !strings.EqualFold(meta.TLS, "Reality") {
			if len(meta.Install.ServerNames) > 0 {
				if h := strings.TrimSpace(meta.Install.ServerNames[0]); h != "" {
					return h
				}
			}
			if host, _, ok := strings.Cut(meta.Install.Target, ":"); ok && host != "" {
				return host
			}
		}
	}
	// Last resort: a single concrete, non-loopback listen address on the
	// primary inbound.
	var doc struct {
		Inbounds []struct {
			Listen string `json:"listen"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(raw, &doc) == nil && len(doc.Inbounds) > 0 {
		listen := strings.TrimSpace(doc.Inbounds[0].Listen)
		if listen != "" && listen != "0.0.0.0" && listen != "::" && listen != "[::]" &&
			listen != "127.0.0.1" && listen != "::1" && listen != "localhost" {
			return listen
		}
	}
	return ""
}

// persistShareInfo best-effort wrapper: install/edit succeed even if the
// informational files cannot be created, but return a warning string so the
// operator knows the files are missing.
func persistShareInfo(root, path string, overrides xraycfg.ShareOptions) (string, string, error) {
	infoPath, clashPath, err := writeShareInfoFromConfig(root, path, overrides)
	if err != nil {
		return "", "", err
	}
	var missing []string
	for _, p := range []string{infoPath, clashPath} {
		if st, statErr := os.Stat(p); statErr != nil || st.Mode().Perm() != 0o600 {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return infoPath, clashPath, errors.New("share info files are missing or not 0600: " + strings.Join(missing, ","))
	}
	return infoPath, clashPath, nil
}

// refreshShareInfo updates the informational share files after a committed
// user mutation. The mutation has already succeeded, so a failure is returned
// as an operator-visible warning instead of turning success into a false CLI
// error; silently discarding it would leave stale credentials on disk without
// any hint that the files must be regenerated.
func refreshShareInfo(root string, paths host.Paths, configOverride string) string {
	sharePath, err := store.ResolveRuntimePath(paths, configOverride)
	if err != nil {
		return "share-info: " + err.Error()
	}
	if _, _, err := persistShareInfo(root, sharePath, xraycfg.ShareOptions{}); err != nil {
		return "share-info: " + err.Error()
	}
	return ""
}
