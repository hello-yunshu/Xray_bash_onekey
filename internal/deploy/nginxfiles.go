package deploy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// NginxFragmentFile is one include fragment managed under conf/nginx.
type NginxFragmentFile struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Content string `json:"content"`
}

// NginxFileSpec describes one list/add/remove request for the generic Nginx
// fragment manager (C08/N12/N13/M11).
type NginxFileSpec struct {
	Root                 string
	AllowContainerWrites bool
	Name                 string
	Upstream             string
	Content              string
}

var nginxFragmentSuffixes = []string{".serverNames", ".realityServers", ".wsServers", ".grpcServers", ".xhttpServers"}

var nginxServerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)

// ListNginxFiles reads every recognized fragment in the managed Nginx conf
// directory, including files created outside Idleleo.
func ListNginxFiles(root string) ([]NginxFragmentFile, error) {
	paths, err := host.NewPaths(root)
	if err != nil {
		return nil, err
	}
	dir, err := paths.Join(nginxDirRel, false)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []NginxFragmentFile{}, nil
		}
		return nil, err
	}
	out := []NginxFragmentFile{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		kind := ""
		for _, suffix := range nginxFragmentSuffixes {
			if strings.HasSuffix(e.Name(), suffix) {
				kind = suffix
				break
			}
		}
		if kind == "" {
			continue
		}
		body, readErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if readErr != nil {
			continue
		}
		out = append(out, NginxFragmentFile{Name: e.Name(), Kind: kind, Content: string(body)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// WriteNginxFragment validates a fragment with nginx -t, writes it atomically
// and reloads the managed front. Any failure restores the previous content.
func WriteNginxFragment(ctx context.Context, spec NginxFileSpec) ([]NginxFragmentFile, string, []string, error) {
	paths, err := host.NewPaths(spec.Root)
	if err != nil {
		return nil, "", nil, err
	}
	if err := requireWriteAccess(paths, spec.AllowContainerWrites); err != nil {
		return nil, "", nil, err
	}
	name := spec.Name
	kind := ""
	for _, suffix := range nginxFragmentSuffixes {
		if strings.HasSuffix(name, suffix) {
			kind = suffix
			break
		}
	}
	if kind == "" || strings.ContainsAny(name, "/\\\r\n") || strings.Contains(name, "..") {
		return nil, "", nil, fmt.Errorf("fragment name must end with one of %s and contain no path separators", strings.Join(nginxFragmentSuffixes, ", "))
	}
	base := strings.TrimSuffix(name, kind)
	if !nginxServerNamePattern.MatchString(base) {
		return nil, "", nil, fmt.Errorf("invalid nginx fragment base name %q", base)
	}
	content := spec.Content
	if kind == ".serverNames" {
		upstream := spec.Upstream
		if upstream == "" {
			upstream = "reality"
		}
		if !nginxServerNamePattern.MatchString(upstream) {
			return nil, "", nil, fmt.Errorf("invalid serverNames upstream %q", upstream)
		}
		content = base + " " + upstream + ";\n"
	} else {
		if strings.ContainsAny(content, "\r") || !strings.HasSuffix(content, "\n") {
			return nil, "", nil, fmt.Errorf("upstream fragment content must be a single newline-terminated block")
		}
		if !strings.HasPrefix(strings.TrimSpace(content), "server ") {
			return nil, "", nil, fmt.Errorf("upstream fragment content must start with 'server '")
		}
	}
	dir, err := paths.Join(nginxDirRel, false)
	if err != nil {
		return nil, "", nil, err
	}
	path := filepath.Join(dir, name)
	old, oldErr := os.ReadFile(path)
	existed := oldErr == nil
	if oldErr != nil && !os.IsNotExist(oldErr) {
		return nil, "", nil, oldErr
	}
	if err := writeFileAtomic(path, []byte(content), 0o644); err != nil {
		return nil, "", nil, err
	}
	if err := balanceNginxTest(ctx, paths.Root); err != nil {
		if existed {
			_ = writeFileAtomic(path, old, 0o644)
		} else {
			_ = os.Remove(path)
		}
		return nil, "", nil, fmt.Errorf("%w; fragment changes were rolled back", err)
	}
	rep := BalanceReport{Warnings: []string{}}
	if err := balanceReload(ctx, paths.Root, &rep); err != nil {
		if existed {
			_ = writeFileAtomic(path, old, 0o644)
		} else {
			_ = os.Remove(path)
		}
		return nil, "", nil, fmt.Errorf("%w; fragment changes were rolled back", err)
	}
	files, _ := ListNginxFiles(paths.Root)
	return files, path, rep.Warnings, nil
}

// RemoveNginxFragment deletes one fragment after proving nginx -t still passes,
// restoring the file if the test or reload fails.
func RemoveNginxFragment(ctx context.Context, spec NginxFileSpec) ([]NginxFragmentFile, string, []string, error) {
	paths, err := host.NewPaths(spec.Root)
	if err != nil {
		return nil, "", nil, err
	}
	if err := requireWriteAccess(paths, spec.AllowContainerWrites); err != nil {
		return nil, "", nil, err
	}
	name := spec.Name
	valid := false
	for _, suffix := range nginxFragmentSuffixes {
		if strings.HasSuffix(name, suffix) {
			valid = true
			break
		}
	}
	if !valid || strings.ContainsAny(name, "/\\\r\n") || strings.Contains(name, "..") {
		return nil, "", nil, fmt.Errorf("invalid nginx fragment name %q", name)
	}
	dir, err := paths.Join(nginxDirRel, false)
	if err != nil {
		return nil, "", nil, err
	}
	path := filepath.Join(dir, name)
	old, err := os.ReadFile(path)
	if err != nil {
		return nil, "", nil, err
	}
	if err := os.Remove(path); err != nil {
		return nil, "", nil, err
	}
	if err := balanceNginxTest(ctx, paths.Root); err != nil {
		_ = writeFileAtomic(path, old, 0o644)
		return nil, "", nil, fmt.Errorf("%w; the removed fragment was restored", err)
	}
	rep := BalanceReport{Warnings: []string{}}
	if err := balanceReload(ctx, paths.Root, &rep); err != nil {
		_ = writeFileAtomic(path, old, 0o644)
		return nil, "", nil, fmt.Errorf("%w; the removed fragment was restored", err)
	}
	files, _ := ListNginxFiles(paths.Root)
	return files, path, rep.Warnings, nil
}
