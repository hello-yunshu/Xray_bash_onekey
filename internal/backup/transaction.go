package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// Restore transaction states. PREPARED and APPLYING are only observable after
// a hard kill; COMMITTED and ROLLED_BACK are terminal and safe to overwrite.
const (
	RestoreStatePrepared       = "PREPARED"
	RestoreStateApplying       = "APPLYING"
	RestoreStateCommitted      = "COMMITTED"
	RestoreStateRolledBack     = "ROLLED_BACK"
	RestoreStateRecoveryNeeded = "RECOVERY_NEEDED"
)

type restoreFile struct {
	Path      string `json:"path"`
	HadOld    bool   `json:"hadOld"`
	OldSHA256 string `json:"oldSha256,omitempty"`
	OldMode   uint32 `json:"oldMode,omitempty"`
	OldUID    int    `json:"oldUid"`
	OldGID    int    `json:"oldGid"`
	NewSHA256 string `json:"newSha256"`
	Mode      uint32 `json:"mode"`
	Snapshot  string `json:"snapshot,omitempty"`
	// Symlink entries and stale-file pruning keep the restore journal able to
	// roll back every mutation.
	Type    string `json:"type,omitempty"`
	Link    string `json:"link,omitempty"`
	OldType string `json:"oldType,omitempty"`
	OldLink string `json:"oldLink,omitempty"`
	Delete  bool   `json:"delete,omitempty"`
}

type restoreRecord struct {
	SchemaVersion int           `json:"schemaVersion"`
	ID            string        `json:"id"`
	State         string        `json:"state"`
	Root          string        `json:"root"`
	Archive       string        `json:"archive"`
	ArchiveSHA256 string        `json:"archiveSha256"`
	PreBackup     string        `json:"preBackup,omitempty"`
	StartedAt     string        `json:"startedAt"`
	UpdatedAt     string        `json:"updatedAt"`
	Reason        string        `json:"reason,omitempty"`
	Files         []restoreFile `json:"files"`
}

// RecoverReport describes how an interrupted restore was converged.
type RecoverReport struct {
	SchemaVersion int      `json:"schemaVersion"`
	State         string   `json:"state,omitempty"`
	Action        string   `json:"action"`
	Converged     bool     `json:"converged"`
	Warnings      []string `json:"warnings"`
}

// RecoverOptions controls an explicit convergence pass.
type RecoverOptions struct {
	DryRun bool
	Apply  func(context.Context) error
}

func transactionDir(root string) string {
	return filepath.Join(root, "var/lib/idleleo/transactions")
}

func restoreJournalPath(root string) string {
	return filepath.Join(transactionDir(root), "restore.json")
}

func restoreSnapshotDir(root, id string) string {
	return filepath.Join(transactionDir(root), "restore-"+id)
}

func loadRestoreRecord(root string) (restoreRecord, error) {
	body, err := os.ReadFile(restoreJournalPath(root))
	if err != nil {
		return restoreRecord{}, err
	}
	var rec restoreRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return restoreRecord{}, fmt.Errorf("restore journal is not valid JSON: %w", err)
	}
	return rec, nil
}

func saveRestoreRecord(root string, rec *restoreRecord) error {
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	body, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSync(restoreJournalPath(root), append(body, '\n'), 0o600)
}

// restoreFault injects a real SIGKILL at a named point. It is only armed for a
// disposable sandbox root so a production root can never be killed by accident.
func restoreFault(root, name string) {
	paths, err := host.NewPaths(root)
	if err != nil || paths.RequireSandbox() != nil {
		return
	}
	if os.Getenv("IDLELEO_RESTORE_FAULT") != name {
		return
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
}

// restoreApply performs the durable part of a restore. The caller has already
// verified the archive, created the pre-restore backup, staged and validated
// the payload. Any failure rolls back to the snapshot and leaves a terminal
// ROLLED_BACK record; a rollback that itself fails is RECOVERY_NEEDED and must
// be converged with Recover.
func restoreApply(ctx context.Context, root, stage string, manifest Manifest, rep Report, opts RestoreOptions) (Report, error) {
	id := fmt.Sprintf("%d-%d", opts.Now.UnixNano(), os.Getpid())
	if _, err := secureMkdirAll(root, "var/lib/idleleo/transactions", 0o700); err != nil {
		return rep, err
	}
	snapDir := restoreSnapshotDir(root, id)
	if err := os.Mkdir(snapDir, 0o700); err != nil {
		return rep, err
	}

	rec := restoreRecord{
		SchemaVersion: SchemaVersion, ID: id, State: RestoreStatePrepared,
		Root: root, Archive: rep.Archive, ArchiveSHA256: rep.ArchiveSHA256,
		PreBackup: rep.PreBackup, StartedAt: opts.Now.Format(time.RFC3339),
	}
	backed := map[string]bool{}
	snapshotIndex := 0
	for _, e := range manifest.Entries {
		backed[e.Path] = true
		var dst string
		var err error
		if e.Type == "symlink" {
			dst, err = securePathAllowLeafSymlink(root, e.Path)
		} else {
			dst, err = securePath(root, e.Path, true)
		}
		if err != nil {
			_ = os.RemoveAll(snapDir)
			return rep, err
		}
		file := restoreFile{Path: e.Path, NewSHA256: e.SHA256, Mode: e.Mode, Type: e.Type, Link: e.Link}
		fi, statErr := os.Lstat(dst)
		if e.Type == "symlink" {
			switch {
			case statErr == nil:
				if fi.Mode()&os.ModeSymlink == 0 {
					_ = os.RemoveAll(snapDir)
					return rep, fmt.Errorf("refusing to replace non-symlink with symlink: %s", dst)
				}
				old, rerr := os.Readlink(dst)
				if rerr != nil {
					_ = os.RemoveAll(snapDir)
					return rep, rerr
				}
				file.HadOld = true
				file.OldType = "symlink"
				file.OldLink = old
				file.OldMode = 0o777
			case errors.Is(statErr, os.ErrNotExist):
			default:
				_ = os.RemoveAll(snapDir)
				return rep, statErr
			}
			rec.Files = append(rec.Files, file)
			continue
		}
		switch {
		case statErr == nil:
			if !fi.Mode().IsRegular() {
				_ = os.RemoveAll(snapDir)
				return rep, fmt.Errorf("refusing to replace a non-regular file: %s", dst)
			}
			body, mode, err := readNoFollow(dst)
			if err != nil {
				_ = os.RemoveAll(snapDir)
				return rep, err
			}
			sum := sha256.Sum256(body)
			file.HadOld = true
			file.OldSHA256 = hex.EncodeToString(sum[:])
			file.OldMode = uint32(mode)
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				file.OldUID = int(st.Uid)
				file.OldGID = int(st.Gid)
			}
			file.Snapshot = fmt.Sprintf("%03d", snapshotIndex)
			snapshotIndex++
			if err := writeFileSync(filepath.Join(snapDir, file.Snapshot), body, 0o600); err != nil {
				_ = os.RemoveAll(snapDir)
				return rep, err
			}
		case errors.Is(statErr, os.ErrNotExist):
			// New file: rollback removes it.
		default:
			_ = os.RemoveAll(snapDir)
			return rep, statErr
		}
		rec.Files = append(rec.Files, file)
	}
	// Cross-mode cleanup: remove script-owned files absent from the archive,
	// recording snapshots so a failed restore can roll them back.
	pruneList := append([]string{}, pruneCandidates...)
	for _, tree := range pruneTrees {
		dir := filepath.Join(root, filepath.FromSlash(tree))
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return nil
			}
			rel = filepath.ToSlash(rel)
			if rel != "" && !backed[rel] {
				pruneList = append(pruneList, rel)
			}
			return nil
		})
	}
	seenPrune := map[string]bool{}
	for _, rel := range pruneList {
		if backed[rel] || seenPrune[rel] {
			continue
		}
		seenPrune[rel] = true
		dst, err := securePath(root, rel, true)
		if err != nil {
			_ = os.RemoveAll(snapDir)
			return rep, err
		}
		fi, statErr := os.Lstat(dst)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			_ = os.RemoveAll(snapDir)
			return rep, statErr
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		body, mode, err := readNoFollow(dst)
		if err != nil {
			_ = os.RemoveAll(snapDir)
			return rep, err
		}
		sum := sha256.Sum256(body)
		file := restoreFile{
			Path: rel, HadOld: true, Delete: true,
			OldSHA256: hex.EncodeToString(sum[:]), OldMode: uint32(mode),
			Snapshot: fmt.Sprintf("%03d", snapshotIndex),
		}
		snapshotIndex++
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			file.OldUID = int(st.Uid)
			file.OldGID = int(st.Gid)
		}
		if err := writeFileSync(filepath.Join(snapDir, file.Snapshot), body, 0o600); err != nil {
			_ = os.RemoveAll(snapDir)
			return rep, err
		}
		rec.Files = append(rec.Files, file)
	}
	if err := saveRestoreRecord(root, &rec); err != nil {
		_ = os.RemoveAll(snapDir)
		return rep, err
	}
	restoreFault(root, "after-prepare")

	rec.State = RestoreStateApplying
	if err := saveRestoreRecord(root, &rec); err != nil {
		return rep, err
	}
	configOwner := resolveRestoreXrayConfigOwner(root, stage, manifest)
	for i := range rec.Files {
		if err := ctx.Err(); err != nil {
			return restoreFailed(root, &rec, rep, err)
		}
		if err := applyRestoreFile(root, stage, &rec.Files[i], configOwner); err != nil {
			return restoreFailed(root, &rec, rep, err)
		}
		if !rec.Files[i].Delete {
			rep.Restored = append(rep.Restored, rec.Files[i].Path)
		}
		if i == 0 {
			restoreFault(root, "after-first-file")
		}
		if i == len(rec.Files)/2 {
			restoreFault(root, "after-half")
		}
	}
	restoreFault(root, "before-commit")
	if opts.Apply != nil {
		restoreFault(root, "before-service")
		if err := opts.Apply(ctx); err != nil {
			return restoreFailed(root, &rec, rep, fmt.Errorf("service apply failed: %w", err))
		}
		restoreFault(root, "after-service")
	}
	rec.State = RestoreStateCommitted
	if err := saveRestoreRecord(root, &rec); err != nil {
		return rep, err
	}
	_ = os.RemoveAll(snapDir)
	return rep, nil
}

// Rename/chmod are package seams so fault-injection tests can produce ENOSPC,
// EROFS and EACCES without a real full disk or read-only mount. Production
// behavior is always os.Rename/os.Chmod.
var (
	renameRestoreFile = os.Rename
	chmodRestoreFile  = os.Chmod
)

// applyRestoreFile applies one prepared file or symlink from the stage and
// gives the restored Xray config the owner needed by its service account.
func applyRestoreFile(root, stage string, f *restoreFile, configOwner restoreFileOwner) error {
	if _, err := secureMkdirAll(root, filepath.Dir(f.Path), 0o750); err != nil {
		return err
	}
	var dst string
	var err error
	if f.Type == "symlink" {
		dst, err = securePathAllowLeafSymlink(root, f.Path)
	} else {
		dst, err = securePath(root, f.Path, true)
	}
	if err != nil {
		return err
	}
	if f.Delete {
		if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		syncDir(filepath.Dir(dst))
		return nil
	}
	if f.Type == "symlink" {
		if !managedSymlinks[f.Path] || !safeSymlinkTarget(f.Link) {
			return fmt.Errorf("refusing to restore disallowed symlink: %s", f.Path)
		}
		if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Symlink(f.Link, dst); err != nil {
			return err
		}
		syncDir(filepath.Dir(dst))
		return nil
	}
	src := filepath.Join(stage, filepath.FromSlash(f.Path))
	if err := renameRestoreFile(src, dst); err != nil {
		return err
	}
	if err := chmodRestoreFile(dst, permissionFloor(f.Path, os.FileMode(f.Mode))); err != nil {
		return err
	}
	// Ownership comes from the target host, never from source metadata. The
	// Xray config follows the restored unit's service account so a Bash host
	// running User=nobody and a Go host running User=xray both stay readable.
	// Other managed files keep the service group.
	if os.Geteuid() == 0 {
		if f.Path == xrayConfigRel && configOwner.set {
			if err := os.Chown(dst, configOwner.uid, configOwner.gid); err != nil {
				return err
			}
		} else if gid, ok := restoreGroupID(f.Path); ok {
			if err := os.Chown(dst, -1, gid); err != nil {
				return err
			}
		}
	}
	syncDir(filepath.Dir(dst))
	return nil
}

func restoreFailed(root string, rec *restoreRecord, rep Report, cause error) (Report, error) {
	if err := rollbackRestore(root, rec); err != nil {
		rec.State = RestoreStateRecoveryNeeded
		rec.Reason = cause.Error() + "; rollback failed: " + err.Error()
		_ = saveRestoreRecord(root, rec)
		return rep, fmt.Errorf("%w (rollback failed: %v; run `idleleo backup recover`)", cause, err)
	}
	rec.State = RestoreStateRolledBack
	rec.Reason = cause.Error()
	_ = saveRestoreRecord(root, rec)
	_ = os.RemoveAll(restoreSnapshotDir(root, rec.ID))
	return rep, cause
}

func rollbackRestore(root string, rec *restoreRecord) error {
	snapDir := restoreSnapshotDir(root, rec.ID)
	for i := len(rec.Files) - 1; i >= 0; i-- {
		f := rec.Files[i]
		if f.Type == "symlink" {
			if _, err := secureMkdirAll(root, filepath.Dir(f.Path), 0o750); err != nil {
				return err
			}
			dst, err := securePathAllowLeafSymlink(root, f.Path)
			if err != nil {
				return err
			}
			if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if f.HadOld && f.OldType == "symlink" {
				if err := os.Symlink(f.OldLink, dst); err != nil {
					return err
				}
			}
			syncDir(filepath.Dir(dst))
			continue
		}
		if f.HadOld {
			body, err := os.ReadFile(filepath.Join(snapDir, f.Snapshot))
			if err != nil {
				return fmt.Errorf("snapshot for %s is missing: %w", f.Path, err)
			}
			sum := sha256.Sum256(body)
			if hex.EncodeToString(sum[:]) != f.OldSHA256 {
				return fmt.Errorf("snapshot for %s does not match the recorded digest", f.Path)
			}
			if _, err := secureMkdirAll(root, filepath.Dir(f.Path), 0o750); err != nil {
				return err
			}
			dst, err := securePath(root, f.Path, true)
			if err != nil {
				return err
			}
			if err := writeAtomicFile(dst, body, os.FileMode(f.OldMode), f.OldUID, f.OldGID); err != nil {
				return err
			}
			continue
		}
		dst, err := securePath(root, f.Path, true)
		if err != nil {
			return err
		}
		if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Recover converges an interrupted restore under the shared update lock. With
// no journal it reports action=none; it never deletes a snapshot it cannot
// verify.
func Recover(ctx context.Context, root string, opts RecoverOptions) (RecoverReport, error) {
	rep := RecoverReport{SchemaVersion: SchemaVersion, Action: "none", Converged: true, Warnings: []string{}}
	abs, err := ensureRoot(root)
	if err != nil {
		return rep, err
	}
	rec, err := loadRestoreRecord(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return rep, nil
		}
		return rep, err
	}
	rep.State = rec.State
	if opts.DryRun {
		rep.Converged = rec.State == RestoreStateCommitted || rec.State == RestoreStateRolledBack
		warnLeftoverStages(abs, &rep)
		return rep, nil
	}
	lock, err := host.AcquireUpdate(lockFileFor(abs))
	if err != nil {
		rep.Converged = false
		if errors.Is(err, host.ErrLocked) {
			rep.Warnings = append(rep.Warnings, "update lock is held by another process")
			return rep, fmt.Errorf("another update holds the lock")
		}
		return rep, err
	}
	defer lock.Release()

	// E-06: a hard kill leaves the restore extraction stage behind in
	// var/tmp/restore-*. The committed/rolled-back terminal state owns that
	// cleanup; remove any leftover stages left over from an older run.
	cleanupLeftoverStages(abs, &rep)

	switch rec.State {
	case RestoreStateCommitted, RestoreStateRolledBack:
		_ = os.RemoveAll(restoreSnapshotDir(abs, rec.ID))
		return rep, nil
	case RestoreStatePrepared:
		// No file was replaced before APPLYING was recorded.
		rec.State = RestoreStateRolledBack
		rec.Reason = "recovered before any file was replaced"
		if err := saveRestoreRecord(abs, &rec); err != nil {
			return rep, err
		}
		_ = os.RemoveAll(restoreSnapshotDir(abs, rec.ID))
		rep.Action = "rolled-back"
		return rep, nil
	case RestoreStateApplying, RestoreStateRecoveryNeeded:
		if err := rollbackRestore(abs, &rec); err != nil {
			rec.State = RestoreStateRecoveryNeeded
			rec.Reason = "recovery rollback failed: " + err.Error()
			_ = saveRestoreRecord(abs, &rec)
			rep.Converged = false
			rep.Action = "recovery-required"
			rep.Warnings = append(rep.Warnings, rec.Reason)
			return rep, err
		}
		rec.State = RestoreStateRolledBack
		rec.Reason = "recovered from an interrupted restore"
		if err := saveRestoreRecord(abs, &rec); err != nil {
			return rep, err
		}
		_ = os.RemoveAll(restoreSnapshotDir(abs, rec.ID))
		rep.Action = "rolled-back"
		if opts.Apply != nil {
			if err := opts.Apply(ctx); err != nil {
				rep.Warnings = append(rep.Warnings, "service apply failed: "+err.Error())
			}
		}
		return rep, nil
	default:
		rep.Converged = false
		rep.Warnings = append(rep.Warnings, "unknown restore journal state: "+rec.State)
		return rep, fmt.Errorf("unknown restore journal state %q", rec.State)
	}
}

// cleanupLeftoverStages removes interrupted restore extraction stages under
// var/tmp/restore-*. Only directories with the restore- prefix are touched.
func cleanupLeftoverStages(root string, rep *RecoverReport) {
	tmpDir := filepath.Join(root, "var/tmp")
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "restore-") {
			continue
		}
		p := filepath.Join(tmpDir, e.Name())
		if err := os.RemoveAll(p); err != nil {
			rep.Warnings = append(rep.Warnings, "could not remove leftover restore stage "+e.Name()+": "+err.Error())
		}
	}
}

// warnLeftoverStages lists interrupted restore stages without removing them
// (dry-run mode), so the report shows what cleanup a real recover would do.
func warnLeftoverStages(root string, rep *RecoverReport) {
	tmpDir := filepath.Join(root, "var/tmp")
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "restore-") {
			continue
		}
		rep.Warnings = append(rep.Warnings, "leftover restore stage pending cleanup: "+e.Name())
	}
}

// restoreGroupID picks the group the target host uses for this restored file.
// Certificates belong to the managed Nginx worker group when that front is
// installed, because the 0640 key mode is only safe with that exact group; all
// other managed files stay with the Xray service group.
// permissionFloor re-hardens restored files so an archive can never make
// private key material or config world-readable/writable (G13). It never adds
// permissions; it only removes bits above the per-path ceiling.
func permissionFloor(rel string, mode os.FileMode) os.FileMode {
	clean := filepath.ToSlash(filepath.Clean(rel))
	mode &= 0o777
	mode &^= 0o002 // never world-writable
	capTo := func(max os.FileMode) {
		mode &= max
	}
	switch {
	case strings.HasPrefix(clean, "etc/idleleo/cert/"):
		capTo(0o640)
	case clean == "etc/idleleo/conf/xray/config.json":
		// The Xray service runs as xray and requires group read; deployment
		// writes root:xray 0640. Never widen beyond that ceiling.
		capTo(0o640)
	case strings.HasPrefix(clean, "etc/idleleo/conf/"),
		strings.HasPrefix(clean, "etc/idleleo/v1/"),
		strings.HasPrefix(clean, "etc/idleleo/info/"),
		strings.HasPrefix(clean, "etc/idleleo/alerts/"):
		capTo(0o600)
	case strings.HasPrefix(clean, "etc/idleleo/acme/"),
		strings.HasPrefix(clean, "root/.acme.sh/"):
		capTo(0o600)
	case clean == "var/spool/cron/crontabs/root" || clean == "var/spool/cron/root":
		capTo(0o600)
	case strings.HasPrefix(clean, "etc/systemd/system/"):
		capTo(0o644)
		mode &^= 0o111
	case strings.HasPrefix(clean, "etc/idleleo/scripts/"):
		capTo(0o750)
	}
	return mode
}

const (
	xrayConfigRel     = "etc/idleleo/conf/xray/config.json"
	xrayUnitRel       = "etc/systemd/system/xray.service"
	xrayUnitDropinRel = "etc/systemd/system/xray.service.d"
)

var (
	restoreLookupUser    = user.Lookup
	restoreLookupUserID  = user.LookupId
	restoreLookupGroup   = user.LookupGroup
	restoreLookupGroupID = user.LookupGroupId
)

type restoreFileOwner struct {
	uid int
	gid int
	set bool
}

type systemdUnitIdentity struct {
	user     string
	group    string
	hasUser  bool
	hasGroup bool
}

// applySystemdUnitIdentity records the last User=/Group= assignment in a
// systemd unit or drop-in. Empty assignments reset the value, matching
// systemd's drop-in semantics.
func applySystemdUnitIdentity(text string, id *systemdUnitIdentity) {
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		switch strings.TrimSpace(key) {
		case "User":
			id.user, id.hasUser = value, true
		case "Group":
			id.group, id.hasGroup = value, true
		}
	}
}

// effectiveXrayUnitIdentity reads the xray.service and drop-ins as they will
// exist after restore. The restore stage is authoritative for files carried by
// the archive; the live unit is only a fallback when the archive omits it,
// because stale drop-ins are pruned by the same restore transaction.
func effectiveXrayUnitIdentity(root, stage string) systemdUnitIdentity {
	var id systemdUnitIdentity
	unitPath := filepath.FromSlash(xrayUnitRel)
	if body, err := os.ReadFile(filepath.Join(stage, unitPath)); err == nil {
		applySystemdUnitIdentity(string(body), &id)
	} else if body, err := os.ReadFile(filepath.Join(root, unitPath)); err == nil {
		applySystemdUnitIdentity(string(body), &id)
	}
	dropinDir := filepath.Join(stage, filepath.FromSlash(xrayUnitDropinRel))
	entries, err := os.ReadDir(dropinDir)
	if err != nil {
		return id
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".conf") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(dropinDir, name))
		if err != nil {
			continue
		}
		applySystemdUnitIdentity(string(body), &id)
	}
	return id
}

func lookupRestoreUser(name string) (uid, gid int, ok bool) {
	var u *user.User
	var err error
	if _, convErr := strconv.Atoi(name); convErr == nil {
		u, err = restoreLookupUserID(name)
	} else {
		u, err = restoreLookupUser(name)
	}
	if err != nil {
		return 0, 0, false
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, false
	}
	gid, err = strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, false
	}
	return uid, gid, true
}

func lookupRestoreGroup(name string) (int, bool) {
	var g *user.Group
	var err error
	if _, convErr := strconv.Atoi(name); convErr == nil {
		g, err = restoreLookupGroupID(name)
	} else {
		g, err = restoreLookupGroup(name)
	}
	if err != nil {
		return 0, false
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, false
	}
	return gid, true
}

// resolveRestoreXrayConfigOwner decides whether the restored runtime config
// needs its owner changed to the account in xray.service. Go installs keep
// their existing root:xray 0640 policy because the group-read bit already
// grants the service access; Bash installs that run User=nobody with a 0600
// config get owner nobody:nogroup instead of an unreadable root:root file.
func resolveRestoreXrayConfigOwner(root, stage string, manifest Manifest) restoreFileOwner {
	var mode os.FileMode
	found := false
	for _, entry := range manifest.Entries {
		if entry.Path == xrayConfigRel && entry.Type != "symlink" {
			mode = permissionFloor(entry.Path, os.FileMode(entry.Mode))
			found = true
			break
		}
	}
	if !found {
		return restoreFileOwner{}
	}
	id := effectiveXrayUnitIdentity(root, stage)
	if !id.hasUser || id.user == "" || id.user == "root" {
		return restoreFileOwner{}
	}
	uid, gid, ok := lookupRestoreUser(id.user)
	if !ok || uid == 0 {
		return restoreFileOwner{}
	}
	if id.hasGroup && id.group != "" {
		groupGID, ok := lookupRestoreGroup(id.group)
		if !ok {
			return restoreFileOwner{}
		}
		gid = groupGID
	}
	if mode&0o040 != 0 {
		if xrayGID, ok := restoreGroupID(xrayConfigRel); ok && xrayGID == gid {
			return restoreFileOwner{}
		}
	}
	return restoreFileOwner{uid: uid, gid: gid, set: true}
}

func restoreGroupID(rel string) (int, bool) {
	rel = filepath.ToSlash(rel)
	if rel == "etc/idleleo/cert" || strings.HasPrefix(rel, "etc/idleleo/cert/") {
		if g, err := restoreLookupGroup("idleleo-nginx"); err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil {
				return gid, true
			}
		}
	}
	return serviceGroupID()
}

// serviceGroupID resolves the target host's service group. A missing group is
// not an error: sandbox roots and fresh hosts simply keep the process group.
func serviceGroupID() (int, bool) {
	g, err := restoreLookupGroup("xray")
	if err != nil {
		return 0, false
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, false
	}
	return gid, true
}
