// Package backup creates, verifies and restores archives of the manager-owned
// state. Archives carry private keys, so creation refuses to overwrite and
// uses 0600; verification never extracts and restore refuses path escapes,
// links and device nodes.
package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

const (
	// maxArchiveBytes bounds the decompressed tar stream so a crafted archive
	// cannot exhaust memory or disk during verify.
	maxArchiveBytes int64 = 4 << 30
	// maxManifestBytes keeps a hostile manifest from being read into memory.
	maxManifestBytes int64 = 16 << 20
	// maxManagedFileBytes bounds one managed file (geodata is the largest).
	maxManagedFileBytes int64 = 1 << 30
)

const SchemaVersion = 1

// managedDirs are the trees an archive may contain and a restore may touch.
// Geodata is opt-in because it is large and reproducible. The external trees
// mirror Bash backup_directories: Nginx, systemd units/drop-ins, root crontab,
// legacy acme.sh state and helper scripts.
var managedDirs = []string{
	"etc/idleleo/conf",
	"etc/idleleo/cert",
	"etc/idleleo/v1",
	"etc/idleleo/info",
	"etc/idleleo/alerts",
	"etc/idleleo/acme",
	"etc/idleleo/schedule",
	"etc/idleleo/scripts",
	"usr/local/nginx",
	"etc/systemd/system/xray.service.d",
	"etc/systemd/system/fail2ban.service.d",
	"etc/systemd/system/logrotate.service.d",
	"root/.acme.sh",
}

// managedFiles are individual files (and the one managed symlink) included in
// the backup scope.
var managedFiles = []string{
	"usr/local/bin/xray",
	"opt/idleleo/bin/idleleo",
	"etc/systemd/system/xray.service",
	"etc/systemd/system/nginx.service",
	"etc/systemd/system/idleleo-schedule.service",
	"etc/systemd/system/idleleo-schedule.timer",
	"etc/systemd/system/idleleo-alert.service",
	"var/spool/cron/crontabs/root",
	"var/spool/cron/root",
	"usr/local/share/xray",
}

// managedSymlinks is the allowlist of paths whose symlink (not target) is
// archived. Bash keeps /usr/local/share/xray as a link to the managed share
// tree; restoring it must recreate the link rather than dereference it.
var managedSymlinks = map[string]bool{
	"usr/local/share/xray": true,
}

// pruneCandidates are script-owned files that a cross-mode restore removes
// when the archive does not contain them (Bash restore_directories behaviour).
var pruneCandidates = []string{
	"etc/idleleo/conf/nginx/00-xray.conf",
	"etc/idleleo/conf/nginx/01-xray-80.conf",
	"etc/idleleo/conf/nginx/02-xray-server.conf",
	"etc/idleleo/conf/nginx/03-isolate.conf",
	"etc/idleleo/conf/nginx/03-decoy.conf",
	"etc/idleleo/conf/nginx/relay-stream.conf",
	"etc/idleleo/conf/xray/config.json",
	"etc/idleleo/conf/xray/status_config.json",
}

// pruneTrees are script-owned configuration trees restored as an exact
// snapshot: files present on the live host but absent from the archive are
// stale generated config and are pruned (with rollback snapshots).
var pruneTrees = []string{
	"etc/idleleo/conf",
	"etc/idleleo/v1",
	"etc/idleleo/schedule",
	"etc/idleleo/scripts",
	"etc/idleleo/alerts",
	"etc/idleleo/acme",
	"usr/local/nginx/conf",
	"etc/systemd/system/xray.service.d",
	"etc/systemd/system/fail2ban.service.d",
	"etc/systemd/system/logrotate.service.d",
}

const geodataDir = "etc/idleleo/share/xray"

// Entry is one archived file or managed symlink.
type Entry struct {
	Path   string `json:"path"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Type   string `json:"type,omitempty"`
	Link   string `json:"link,omitempty"`
}

// Manifest is stored inside the archive and is the verification anchor. The
// source fields make a cold migration auditable without unpacking.
type Manifest struct {
	SchemaVersion    int      `json:"schemaVersion"`
	CreatedAt        string   `json:"createdAt"`
	IncludeGeo       bool     `json:"includeGeodata"`
	SourceArch       string   `json:"sourceArch,omitempty"`
	SourceVersion    string   `json:"sourceVersion,omitempty"`
	ManagedResources []string `json:"managedResources"`
	RestoreLimits    []string `json:"restoreLimits"`
	Entries          []Entry  `json:"entries"`
	Skipped          []string `json:"skipped,omitempty"`
}

// Change is one restore difference shown by a dry run.
type Change struct {
	Path   string `json:"path"`
	Action string `json:"action"` // add | replace | unchanged
}

// Report summarises a create or restore without exposing file contents.
type Report struct {
	SchemaVersion int      `json:"schemaVersion"`
	Archive       string   `json:"archive"`
	ArchiveSHA256 string   `json:"archiveSha256"`
	Bytes         int64    `json:"bytes"`
	Files         int      `json:"files"`
	CreatedAt     string   `json:"createdAt"`
	Restored      []string `json:"restored,omitempty"`
	Changes       []Change `json:"changes,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
	DryRun        bool     `json:"dryRun,omitempty"`
	PreBackup     string   `json:"preBackup,omitempty"`
	Sensitive     bool     `json:"sensitive"`
}

// CreateOptions narrows what a backup includes.
type CreateOptions struct {
	IncludeGeodata bool
	SourceArch     string
	SourceVersion  string
	Now            time.Time
}

var restoreLimits = []string{
	"only manager-owned state, Nginx, xray binary, systemd units/drop-ins, root crontab and legacy acme.sh trees",
	"regular files and the managed share symlink only; other symlinks, devices and path escapes are rejected",
	"the whole archive must expand to at most 4 GiB",
	"the staged xray config must pass the managed validator before any swap",
}

// Create writes a verified tar.gz and returns its digest. It refuses to
// overwrite an existing path and never follows a symlink in the tree.
//
// The archive is written to a sibling temp file, fsynced and only then linked
// into place, so a crash leaves no half-valid archive at the requested name.
func Create(ctx context.Context, root, archive string, opts CreateOptions) (Report, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	absRoot, err := ensureRoot(root)
	if err != nil {
		return Report{}, err
	}
	if archiveInsideManaged(absRoot, archive) {
		return Report{}, errors.New("backup archive must not live inside the managed trees it archives")
	}
	outDir := filepath.Dir(archive)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return Report{}, err
	}
	if _, err := os.Lstat(archive); err == nil {
		return Report{}, fmt.Errorf("backup archive: %w", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return Report{}, fmt.Errorf("backup archive: %w", err)
	}
	tmp, err := os.CreateTemp(outDir, ".idleleo-backup-*.tar.gz")
	if err != nil {
		return Report{}, fmt.Errorf("backup archive: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		tmp.Close()
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()

	var entries []Entry
	var skipped []string
	for _, rel := range append(append([]string{}, managedDirs...), maybeGeo(opts.IncludeGeodata)...) {
		dir, err := securePath(absRoot, rel, false)
		if err != nil {
			// An optional tree (notably the opt-in GeoData directory) may be
			// absent while one of its parents exists. That is not a failure:
			// there is simply nothing to archive. Symlinks and unsafe parents
			// still return a non-ENOENT error and abort the backup.
			if errors.Is(err, os.ErrNotExist) {
				skipped = append(skipped, rel+" (absent)")
				continue
			}
			return Report{}, err
		}
		fi, lerr := os.Lstat(dir)
		if errors.Is(lerr, os.ErrNotExist) {
			skipped = append(skipped, rel+" (absent)")
			continue
		}
		if lerr != nil {
			return Report{}, lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return Report{}, fmt.Errorf("managed directory %s is a symlink", rel)
		}
		if !fi.IsDir() {
			return Report{}, fmt.Errorf("managed tree %s is not a directory", rel)
		}
		err = filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if d.IsDir() {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			relPath, err := filepath.Rel(absRoot, path)
			if err != nil {
				return err
			}
			relPath = filepath.ToSlash(relPath)
			if fi.Mode()&os.ModeSymlink != 0 {
				skipped = append(skipped, relPath+" (symlink)")
				return nil
			}
			if !fi.Mode().IsRegular() {
				skipped = append(skipped, relPath+" (not a regular file)")
				return nil
			}
			entries = append(entries, Entry{Path: relPath, Mode: uint32(fi.Mode().Perm()), Size: fi.Size()})
			return nil
		})
		if err != nil {
			return Report{}, err
		}
	}
	for _, rel := range managedFiles {
		full := filepath.Join(absRoot, filepath.FromSlash(rel))
		fi, lerr := os.Lstat(full)
		if errors.Is(lerr, os.ErrNotExist) {
			skipped = append(skipped, rel+" (absent)")
			continue
		}
		if lerr != nil {
			return Report{}, lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if !managedSymlinks[rel] {
				return Report{}, fmt.Errorf("managed file %s is an unexpected symlink", rel)
			}
			target, rerr := os.Readlink(full)
			if rerr != nil {
				return Report{}, rerr
			}
			if !safeSymlinkTarget(target) {
				skipped = append(skipped, rel+" (symlink target outside managed trees)")
				continue
			}
			entries = append(entries, Entry{Path: rel, Type: "symlink", Link: target, Mode: 0o777})
			continue
		}
		if !fi.Mode().IsRegular() {
			skipped = append(skipped, rel+" (not a regular file)")
			continue
		}
		entries = append(entries, Entry{Path: rel, Mode: uint32(fi.Mode().Perm()), Size: fi.Size()})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)
	now := opts.Now
	for i := range entries {
		if entries[i].Type == "symlink" {
			sum := sha256.Sum256([]byte(entries[i].Link))
			entries[i].Size = 0
			entries[i].SHA256 = hex.EncodeToString(sum[:])
			if err := writeTarSymlink(tw, entries[i].Path, entries[i].Link, now); err != nil {
				return Report{}, err
			}
			continue
		}
		body, mode, err := readNoFollow(filepath.Join(absRoot, filepath.FromSlash(entries[i].Path)))
		if err != nil {
			return Report{}, err
		}
		entries[i].Mode = uint32(mode)
		entries[i].Size = int64(len(body))
		sum := sha256.Sum256(body)
		entries[i].SHA256 = hex.EncodeToString(sum[:])
		if err := writeTar(tw, entries[i].Path, entries[i].Mode, now, body); err != nil {
			return Report{}, err
		}
	}
	if opts.SourceArch == "" {
		opts.SourceArch = runtime.GOARCH
	}
	manifest := Manifest{
		SchemaVersion:    SchemaVersion,
		CreatedAt:        now.Format(time.RFC3339),
		IncludeGeo:       opts.IncludeGeodata,
		SourceArch:       opts.SourceArch,
		SourceVersion:    opts.SourceVersion,
		ManagedResources: append(append(append([]string{}, managedDirs...), managedFiles...), maybeGeo(opts.IncludeGeodata)...),
		RestoreLimits:    restoreLimits,
		Entries:          entries,
		Skipped:          skipped,
	}
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Report{}, err
	}
	if err := writeTar(tw, "manifest.json", 0o600, now, append(body, '\n')); err != nil {
		return Report{}, err
	}
	if err := tw.Close(); err != nil {
		return Report{}, err
	}
	if err := gz.Close(); err != nil {
		return Report{}, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return Report{}, err
	}
	if err := tmp.Sync(); err != nil {
		return Report{}, err
	}
	if err := tmp.Close(); err != nil {
		return Report{}, err
	}
	// Link is atomic and fails with EEXIST, so a concurrent create cannot both
	// believe they reserved the name.
	if err := os.Link(tmpName, archive); err != nil {
		return Report{}, fmt.Errorf("backup archive: %w", err)
	}
	if err := os.Remove(tmpName); err != nil {
		return Report{}, err
	}
	committed = true
	syncDir(outDir)
	if _, err := Verify(archive); err != nil {
		_ = os.Remove(archive)
		return Report{}, fmt.Errorf("backup verification failed: %w", err)
	}
	sum, size, err := digestFile(archive)
	if err != nil {
		return Report{}, err
	}
	return Report{
		SchemaVersion: SchemaVersion, Archive: archive, ArchiveSHA256: sum, Bytes: size,
		Files: len(entries), CreatedAt: now.Format(time.RFC3339), Sensitive: true,
	}, nil
}

func maybeGeo(include bool) []string {
	if include {
		return []string{geodataDir}
	}
	return nil
}

func writeTar(tw *tar.Writer, name string, mode uint32, now time.Time, body []byte) error {
	hdr := &tar.Header{Name: name, Mode: int64(mode), Size: int64(len(body)), ModTime: now, Typeflag: tar.TypeReg}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(body)
	return err
}

func writeTarSymlink(tw *tar.Writer, name, target string, now time.Time) error {
	hdr := &tar.Header{Name: name, Mode: 0o777, ModTime: now, Typeflag: tar.TypeSymlink, Linkname: target}
	return tw.WriteHeader(hdr)
}

// safeSymlinkTarget allows only absolute targets inside the manager-owned
// trees or relative targets without parent traversal.
func safeSymlinkTarget(target string) bool {
	if target == "" {
		return false
	}
	if strings.HasPrefix(target, "/") {
		clean := filepath.ToSlash(filepath.Clean(target))
		for _, rel := range append(append([]string{}, managedDirs...), "etc/idleleo/share/xray", "usr/local/nginx", "usr/local/bin/xray") {
			if clean == "/"+rel || strings.HasPrefix(clean, "/"+rel+"/") {
				return true
			}
		}
		// Bash may point the share link at the versioned install directory.
		return strings.HasPrefix(clean, "/usr/local/share/xray")
	}
	clean := filepath.ToSlash(filepath.Clean(target))
	return clean != ".." && !strings.HasPrefix(clean, "../") && !strings.HasPrefix(clean, "/")
}

func digestFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Verify reads the archive without extracting it, recomputes every hash and
// rejects entries that escape the managed trees. It is deliberately strict:
// the tar contents must match the manifest exactly (no extra or missing
// files), modes and sizes must agree, and trailing or multi-member gzip
// streams are refused.
func Verify(archive string) (Manifest, error) {
	f, err := os.Open(archive)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return Manifest{}, fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	// One member only. A concatenated gzip stream would let a second archive be
	// smuggled past a reader that trusts the first member.
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	seen := map[string]Entry{}
	var manifest Manifest
	var haveManifest bool
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, err
		}
		if !safeEntryName(hdr.Name) {
			return Manifest{}, fmt.Errorf("archive entry escapes the managed tree: %q", hdr.Name)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeSymlink {
			return Manifest{}, fmt.Errorf("archive entry is not a regular file or managed symlink: %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeSymlink {
			if !managedSymlinks[hdr.Name] || !safeSymlinkTarget(hdr.Linkname) {
				return Manifest{}, fmt.Errorf("archive contains a disallowed symlink: %q -> %q", hdr.Name, hdr.Linkname)
			}
			if hdr.Size != 0 {
				return Manifest{}, fmt.Errorf("symlink entry has a body: %q", hdr.Name)
			}
			if _, dup := seen[hdr.Name]; dup {
				return Manifest{}, fmt.Errorf("archive contains a duplicate entry: %s", hdr.Name)
			}
			sum := sha256.Sum256([]byte(hdr.Linkname))
			seen[hdr.Name] = Entry{Path: hdr.Name, Mode: 0o777, Size: 0, SHA256: hex.EncodeToString(sum[:]), Type: "symlink", Link: hdr.Linkname}
			continue
		}
		if hdr.Size < 0 || hdr.Size > maxManagedFileBytes {
			return Manifest{}, fmt.Errorf("archive entry has an invalid size: %q", hdr.Name)
		}
		total += hdr.Size
		if total > maxArchiveBytes {
			return Manifest{}, errors.New("archive expands beyond 4 GiB")
		}
		if hdr.Name == "manifest.json" {
			if haveManifest {
				return Manifest{}, errors.New("archive contains more than one manifest")
			}
			if hdr.Size > maxManifestBytes {
				return Manifest{}, errors.New("manifest is larger than the supported limit")
			}
			body := make([]byte, hdr.Size)
			if _, err := io.ReadFull(tr, body); err != nil {
				return Manifest{}, err
			}
			if err := json.Unmarshal(body, &manifest); err != nil {
				return Manifest{}, fmt.Errorf("manifest: %w", err)
			}
			haveManifest = true
			continue
		}
		if _, dup := seen[hdr.Name]; dup {
			return Manifest{}, fmt.Errorf("archive contains a duplicate entry: %s", hdr.Name)
		}
		h := sha256.New()
		n, err := io.Copy(h, tr)
		if err != nil {
			return Manifest{}, err
		}
		if n != hdr.Size {
			return Manifest{}, fmt.Errorf("archive entry is truncated: %s", hdr.Name)
		}
		seen[hdr.Name] = Entry{
			Path: hdr.Name, Mode: uint32(hdr.Mode) & 0o777, Size: n,
			SHA256: hex.EncodeToString(h.Sum(nil)),
		}
	}
	if !haveManifest || manifest.SchemaVersion != SchemaVersion {
		return Manifest{}, errors.New("archive has no supported manifest")
	}
	// Drain the member so the gzip footer/CRC is verified, then prove that no
	// bytes follow it.
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return Manifest{}, fmt.Errorf("archive has trailing or corrupt data: %w", err)
	}
	if br.Buffered() > 0 {
		return Manifest{}, errors.New("archive has trailing data after the gzip member")
	}
	if n, _ := f.Read(make([]byte, 1)); n != 0 {
		return Manifest{}, errors.New("archive has trailing data after the gzip member")
	}
	if len(manifest.Entries) != len(seen) {
		return Manifest{}, fmt.Errorf("archive entries (%d) do not match the manifest (%d)",
			len(seen), len(manifest.Entries))
	}
	declared := make(map[string]bool, len(manifest.Entries))
	for _, want := range manifest.Entries {
		if !safeEntryName(want.Path) || want.Path == "manifest.json" {
			return Manifest{}, fmt.Errorf("manifest declares an unsafe path: %q", want.Path)
		}
		if declared[want.Path] {
			return Manifest{}, fmt.Errorf("manifest declares a duplicate entry: %s", want.Path)
		}
		declared[want.Path] = true
		got, ok := seen[want.Path]
		if !ok {
			return Manifest{}, fmt.Errorf("archive is missing %s", want.Path)
		}
		if got.SHA256 != want.SHA256 || got.Size != want.Size {
			return Manifest{}, fmt.Errorf("archive content does not match its manifest: %s", want.Path)
		}
		if got.Mode != want.Mode&0o777 {
			return Manifest{}, fmt.Errorf("archive mode does not match its manifest: %s", want.Path)
		}
		if got.Type != want.Type || got.Link != want.Link {
			return Manifest{}, fmt.Errorf("archive type does not match its manifest: %s", want.Path)
		}
		if want.Type == "symlink" && !managedSymlinks[want.Path] {
			return Manifest{}, fmt.Errorf("manifest declares a disallowed symlink: %s", want.Path)
		}
	}
	for name := range seen {
		if !declared[name] {
			return Manifest{}, fmt.Errorf("archive contains an undeclared entry: %s", name)
		}
	}
	return manifest, nil
}

func safeEntryName(name string) bool {
	if name == "manifest.json" {
		return true
	}
	clean, err := cleanRel(name)
	if err != nil {
		return false
	}
	for _, rel := range managedDirs {
		if strings.HasPrefix(clean, rel+"/") {
			return true
		}
	}
	for _, rel := range managedFiles {
		if clean == rel {
			return true
		}
	}
	return strings.HasPrefix(clean, geodataDir+"/")
}

// RestoreOptions controls the safety net around an extraction.
type RestoreOptions struct {
	NoPreBackup    bool
	AllowCrossArch bool
	DryRun         bool
	Validate       func(ctx context.Context, configPath string) error
	// Apply runs after the files are committed but before the transaction is
	// recorded COMMITTED, so a failed service restart rolls the tree back.
	Apply func(ctx context.Context) error
	Now   time.Time
}

// Restore verifies, stages, validates and then applies files inside a durable
// transaction. A SIGKILL leaves a PREPARED/APPLYING journal that `Recover`
// converges; it never deletes a snapshot it cannot verify.
func Restore(ctx context.Context, root, archive string, opts RestoreOptions) (Report, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	manifest, err := Verify(archive)
	if err != nil {
		return Report{}, err
	}
	rep := Report{SchemaVersion: SchemaVersion, Archive: archive, Files: len(manifest.Entries), Sensitive: true, DryRun: opts.DryRun}
	if manifest.SourceArch != "" && manifest.SourceArch != runtime.GOARCH {
		if !opts.AllowCrossArch {
			return rep, fmt.Errorf("backup was created on %s, this host is %s; cross-architecture restore requires explicit --allow-cross-arch and may restore an incompatible xray binary", manifest.SourceArch, runtime.GOARCH)
		}
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("cross-architecture restore: archive=%s host=%s", manifest.SourceArch, runtime.GOARCH))
	}
	if sum, _, err := digestFile(archive); err == nil {
		rep.ArchiveSHA256 = sum
	}
	if opts.DryRun {
		for _, e := range manifest.Entries {
			dst := filepath.Join(root, filepath.FromSlash(e.Path))
			action := "add"
			fi, statErr := os.Lstat(dst)
			switch {
			case statErr == nil:
				if e.Type == "symlink" {
					if fi.Mode()&os.ModeSymlink == 0 {
						return rep, fmt.Errorf("refusing to replace non-symlink %s with a symlink", dst)
					}
					target, rerr := os.Readlink(dst)
					if rerr != nil {
						return rep, rerr
					}
					if target == e.Link {
						action = "unchanged"
					} else {
						action = "replace"
					}
					break
				}
				if !fi.Mode().IsRegular() {
					return rep, fmt.Errorf("refusing to inspect a non-regular file: %s", dst)
				}
				body, _, err := readNoFollow(dst)
				if err != nil {
					return rep, err
				}
				sum := sha256.Sum256(body)
				if hex.EncodeToString(sum[:]) == e.SHA256 {
					action = "unchanged"
				} else {
					action = "replace"
				}
			case !errors.Is(statErr, os.ErrNotExist):
				return rep, statErr
			}
			rep.Changes = append(rep.Changes, Change{Path: e.Path, Action: action})
		}
		return rep, nil
	}

	absRoot, err := ensureRoot(root)
	if err != nil {
		return rep, err
	}
	lock, err := host.AcquireUpdate(lockFileFor(absRoot))
	if err != nil {
		if errors.Is(err, host.ErrLocked) {
			return rep, errors.New("another update holds the lock; retry after it finishes")
		}
		return rep, err
	}
	defer lock.Release()

	if prev, err := loadRestoreRecord(absRoot); err == nil {
		switch prev.State {
		case RestoreStatePrepared, RestoreStateApplying, RestoreStateRecoveryNeeded:
			return rep, fmt.Errorf("an interrupted restore is %s; run `idleleo backup recover` before restoring again", prev.State)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return rep, err
	}

	if !opts.NoPreBackup {
		dir := filepath.Join(absRoot, "etc/idleleo/backup")
		base := filepath.Join(dir, "pre-restore-"+opts.Now.Format("20060102T150405Z"))
		var out Report
		var err error
		for i := 0; i < 100; i++ {
			name := base + ".tar.gz"
			if i > 0 {
				name = base + "-" + strconv.Itoa(i) + ".tar.gz"
			}
			out, err = Create(ctx, absRoot, name, CreateOptions{Now: opts.Now})
			if !errors.Is(err, os.ErrExist) {
				break
			}
		}
		if err != nil {
			return rep, fmt.Errorf("pre-restore backup failed: %w", err)
		}
		rep.PreBackup = out.Archive
	}
	if _, err := secureMkdirAll(absRoot, "var/tmp", 0o750); err != nil {
		return rep, err
	}
	stage, err := os.MkdirTemp(filepath.Join(absRoot, "var/tmp"), "restore-")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(stage)
	if err := extract(ctx, archive, stage); err != nil {
		return rep, err
	}
	configRel := "etc/idleleo/conf/xray/config.json"
	if opts.Validate != nil {
		if _, err := os.Stat(filepath.Join(stage, configRel)); err == nil {
			if err := opts.Validate(ctx, filepath.Join(stage, configRel)); err != nil {
				return rep, fmt.Errorf("staged config rejected: %w", err)
			}
		}
	}
	return restoreApply(ctx, absRoot, stage, manifest, rep, opts)
}

func extract(ctx context.Context, archive, stage string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if hdr.Name == "manifest.json" {
			continue
		}
		if !safeEntryName(hdr.Name) || (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeSymlink) {
			return fmt.Errorf("refusing archive entry %q", hdr.Name)
		}
		if seen[hdr.Name] {
			return fmt.Errorf("refusing duplicate archive entry %q", hdr.Name)
		}
		seen[hdr.Name] = true
		dst := filepath.Join(stage, filepath.FromSlash(hdr.Name))
		if hdr.Typeflag == tar.TypeSymlink {
			if !managedSymlinks[hdr.Name] || !safeSymlinkTarget(hdr.Linkname) {
				return fmt.Errorf("refusing archive symlink %q", hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, dst); err != nil {
				return err
			}
			continue
		}
		total += hdr.Size
		if total > 4<<30 {
			return errors.New("archive expands beyond 4 GiB")
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, restoreFileMode(hdr.Name, os.FileMode(hdr.Mode)))
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
}

// restoreFileMode keeps an archive's executable/read bits but never restores
// group/world write bits, and enforces 0600 on private keys and credential or
// identity-bearing configuration. This prevents a tampered or legacy archive
// from widening permissions on restore.
func restoreFileMode(name string, archived os.FileMode) os.FileMode {
	mode := archived & 0o777
	if mode == 0 {
		mode = 0o644
	}
	mode &^= 0o022
	lower := strings.ToLower(filepath.ToSlash(name))
	// The unprivileged Xray service reads /etc/idleleo/conf/xray/config.json.
	// Deployment writes it 0640 root:xray; restoring it as 0600 makes the
	// service fail with permission denied. Keep the group-read bit only when
	// the archive already carried it, and never allow group/world write or
	// world read.
	if strings.HasSuffix(lower, "/xray/config.json") && strings.Contains(lower, "/conf/") {
		kept := mode & 0o600
		if mode&0o040 != 0 {
			kept |= 0o040
		}
		return kept
	}
	sensitive := strings.HasSuffix(lower, ".key") ||
		strings.HasSuffix(lower, "/identity.json") ||
		strings.HasSuffix(lower, "/install_config.json") ||
		strings.HasSuffix(lower, "/metadata.json") ||
		strings.Contains(lower, "/acme/account") ||
		(strings.HasSuffix(lower, "/config.json") && strings.Contains(lower, "/xray/"))
	if sensitive {
		mode = 0o600
	}
	return mode
}
