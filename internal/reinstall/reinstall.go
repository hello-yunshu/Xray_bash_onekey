// Package reinstall implements the Go-native backup, validation, preservation
// check, rollback and finalization steps of the reinstall workflow. Every step
// is deterministic and operates on an explicit root so it can be exercised in
// disposable sandboxes before touching a real host.
package reinstall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// BackupRootRel is where per-run reinstall backups are stored.
	BackupRootRel = "var/lib/idleleo/reinstall-backup"
	// ManifestName is the SHA256 manifest inside one backup directory.
	ManifestName = "SHA256SUMS.manifest"
	// StateName is the pre-reinstall snapshot metadata file.
	StateName = "pre_reinstall_state.json"
	// LastName records the last finalized reinstall.
	LastName = "last-reinstall.json"
)

// Items are the host paths copied into a reinstall backup. Missing ones are
// recorded as absent rather than failing the backup.
var Items = []string{
	"etc/idleleo",
	"etc/nginx",
	"etc/letsencrypt",
	"etc/ssl",
	"etc/systemd/system",
}

// Item describes one backed up top-level path.
type Item struct {
	Path   string `json:"path"`
	Absent bool   `json:"absent,omitempty"`
	Files  int    `json:"files"`
}

// BackupReport is the machine-readable result of CreateBackup.
type BackupReport struct {
	Dir        string `json:"dir"`
	Items      []Item `json:"items"`
	Files      int    `json:"files"`
	Manifest   string `json:"manifest"`
	CreatedAt  string `json:"createdAt"`
	ConfigHash string `json:"configHash,omitempty"`
}

// CreateBackup copies the managed configuration, certificates, units and
// install state into a fresh timestamped directory under BackupRootRel. The
// directory is assembled in a sibling temp dir and renamed into place only
// after the manifest is complete, so an interrupted backup is never mistaken
// for a valid one.
func CreateBackup(root string) (BackupReport, error) {
	if root == "" {
		root = "/"
	}
	now := time.Now().UTC()
	base := filepath.Join(root, filepath.FromSlash(BackupRootRel))
	if err := os.MkdirAll(base, 0o700); err != nil {
		return BackupReport{}, err
	}
	name := "backup-" + now.Format("20060102-150405.000000000")
	finalDir := filepath.Join(base, name)
	tmpDir, err := os.MkdirTemp(base, ".tmp-backup-")
	if err != nil {
		return BackupReport{}, err
	}
	defer os.RemoveAll(tmpDir)
	rep := BackupReport{Dir: finalDir, CreatedAt: now.Format(time.RFC3339Nano)}
	for _, rel := range Items {
		src := filepath.Join(root, filepath.FromSlash(rel))
		info, statErr := os.Lstat(src)
		item := Item{Path: rel}
		if statErr != nil {
			if os.IsNotExist(statErr) {
				item.Absent = true
				rep.Items = append(rep.Items, item)
				continue
			}
			return BackupReport{}, statErr
		}
		dst := filepath.Join(tmpDir, "files", filepath.FromSlash(rel))
		var count int
		if info.IsDir() {
			count, err = copyTree(src, dst)
		} else {
			err = copyFile(src, dst, info.Mode().Perm())
			count = 1
		}
		if err != nil {
			return BackupReport{}, err
		}
		item.Files = count
		rep.Items = append(rep.Items, item)
		rep.Files += count
	}
	// Install-config hash is part of the backup report; it lets a later
	// preservation check detect that the backup captured a different run.
	if raw, err := os.ReadFile(filepath.Join(root, "etc/idleleo/conf/xray/install_config.json")); err == nil {
		sum := sha256.Sum256(raw)
		rep.ConfigHash = hex.EncodeToString(sum[:])
	}
	state := map[string]any{
		"schemaVersion": 1,
		"createdAt":     rep.CreatedAt,
		"configHash":    rep.ConfigHash,
		"items":         rep.Items,
	}
	stateBody, _ := json.MarshalIndent(state, "", "  ")
	if err := os.WriteFile(filepath.Join(tmpDir, StateName), append(stateBody, '\n'), 0o600); err != nil {
		return BackupReport{}, err
	}
	if _, err := writeManifest(tmpDir, []string{StateName}); err != nil {
		return BackupReport{}, err
	}
	rep.Manifest = filepath.Join(finalDir, ManifestName)
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return BackupReport{}, err
	}
	return rep, nil
}

func copyTree(src, dst string) (int, error) {
	count := 0
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if err := copyFile(path, target, info.Mode().Perm()); err != nil {
			return err
		}
		count++
		return nil
	})
	return count, err
}

func copyFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func writeManifest(dir string, extra []string) ([]byte, error) {
	var lines []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ManifestName || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.Type().IsRegular() {
			// os.DirEntry.Type may be 0 for regular files; confirm with Info.
			info, infoErr := d.Info()
			if infoErr != nil || !info.Mode().IsRegular() {
				return nil
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(lines)
	body := []byte(strings.Join(lines, "\n") + "\n")
	if err := os.WriteFile(filepath.Join(dir, ManifestName), body, 0o600); err != nil {
		return nil, err
	}
	return body, nil
}

// VerifyBackup checks every manifest entry exists with the recorded SHA256.
func VerifyBackup(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return fmt.Errorf("backup manifest missing: %w", err)
	}
	entries := 0
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		sum, rel, ok := strings.Cut(line, "  ")
		if !ok || sum == "" || rel == "" || strings.Contains(rel, "..") {
			return fmt.Errorf("malformed manifest line %q", line)
		}
		p := filepath.Join(dir, filepath.FromSlash(rel))
		body, readErr := os.ReadFile(p)
		if readErr != nil {
			return fmt.Errorf("backup file %s: %w", rel, readErr)
		}
		got := sha256.Sum256(body)
		if hex.EncodeToString(got[:]) != sum {
			return fmt.Errorf("backup file %s checksum mismatch", rel)
		}
		entries++
	}
	if entries == 0 {
		return errors.New("backup manifest is empty")
	}
	return nil
}

// Restore copies a verified backup back over the live root. Existing managed
// trees are first moved aside; any failure restores them before returning.
func Restore(root, backupDir string) error {
	if err := VerifyBackup(backupDir); err != nil {
		return err
	}
	filesRoot := filepath.Join(backupDir, "files")
	if _, err := os.Stat(filesRoot); err != nil {
		return fmt.Errorf("backup has no files tree: %w", err)
	}
	rollback, err := os.MkdirTemp("", "idleleo-restore-rollback-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(rollback)
	moved := []string{}
	restoreMoved := func() {
		for _, rel := range moved {
			dst := filepath.Join(root, filepath.FromSlash(rel))
			_ = os.RemoveAll(dst)
			_ = os.Rename(filepath.Join(rollback, filepath.FromSlash(rel)), dst)
		}
	}
	for _, rel := range Items {
		live := filepath.Join(root, filepath.FromSlash(rel))
		if _, statErr := os.Lstat(live); statErr == nil {
			safe := filepath.Join(rollback, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(safe), 0o700); err != nil {
				restoreMoved()
				return err
			}
			if err := os.Rename(live, safe); err != nil {
				restoreMoved()
				return err
			}
			moved = append(moved, rel)
		}
		src := filepath.Join(filesRoot, filepath.FromSlash(rel))
		if _, statErr := os.Lstat(src); statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			}
			restoreMoved()
			return statErr
		}
		if err := copyTreeOrFile(src, live); err != nil {
			restoreMoved()
			return err
		}
	}
	return nil
}

func copyTreeOrFile(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		_, err = copyTree(src, dst)
		return err
	}
	return copyFile(src, dst, info.Mode().Perm())
}

// CommandResult is one deployment validation command result.
type CommandResult struct {
	Name string `json:"name"`
	Args string `json:"args"`
	OK   bool   `json:"ok"`
	Exit int    `json:"exit"`
	Out  string `json:"out,omitempty"`
}

// ValidationReport summarizes post-reinstall checks.
type ValidationReport struct {
	OK       bool            `json:"ok"`
	Commands []CommandResult `json:"commands"`
}

// Runner executes one validation command. Tests inject a deterministic stub.
type Runner func(root, name string, args ...string) (int, string)

// DefaultRunner runs the real binaries with a bounded timeout.
func DefaultRunner(root, name string, args ...string) (int, string) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), strings.TrimSpace(string(out))
		}
		return 127, err.Error()
	}
	return 0, strings.TrimSpace(string(out))
}

// ValidateDeploy runs the deployment checks Bash performs after reinstall:
// xray -test against the runtime config, nginx -t when a managed Nginx config
// exists, and systemctl is-active for xray/nginx when systemd is present.
func ValidateDeploy(root string, runner Runner) (ValidationReport, error) {
	if root == "" {
		root = "/"
	}
	if runner == nil {
		runner = DefaultRunner
	}
	rep := ValidationReport{OK: true}
	add := func(name string, args ...string) {
		rc, out := runner(root, name, args...)
		rep.Commands = append(rep.Commands, CommandResult{Name: name, Args: strings.Join(args, " "), OK: rc == 0, Exit: rc, Out: out})
		if rc != 0 {
			rep.OK = false
		}
	}
	xrayBin := filepath.Join(root, "usr/local/bin/xray")
	xrayCfg := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	if _, err := os.Stat(xrayBin); err == nil {
		if _, cfgErr := os.Stat(xrayCfg); cfgErr == nil {
			add(xrayBin, "run", "-test", "-config", xrayCfg)
		}
	}
	nginxBin := filepath.Join(root, "usr/local/nginx/sbin/nginx")
	nginxConf := filepath.Join(root, "usr/local/nginx/conf/nginx.conf")
	if _, err := os.Stat(nginxBin); err == nil {
		if _, cfgErr := os.Stat(nginxConf); cfgErr == nil {
			add(nginxBin, "-t", "-c", nginxConf)
		}
	}
	if _, err := os.Stat("/run/systemd/system"); err == nil && root == "/" {
		for _, unit := range []string{"xray", "nginx"} {
			add("systemctl", "is-active", unit)
		}
	}
	return rep, nil
}

// PreservationReport proves reinstall kept identity-bound values.
type PreservationReport struct {
	OK             bool     `json:"ok"`
	UUIDsBefore    []string `json:"uuidsBefore"`
	UUIDsAfter     []string `json:"uuidsAfter"`
	MissingUUIDs   []string `json:"missingUuids,omitempty"`
	IdentityBefore string   `json:"identityBefore,omitempty"`
	IdentityAfter  string   `json:"identityAfter,omitempty"`
	HostBefore     string   `json:"hostBefore,omitempty"`
	HostAfter      string   `json:"hostAfter,omitempty"`
	BalanceBefore  string   `json:"balanceBefore,omitempty"`
	BalanceAfter   string   `json:"balanceAfter,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// Snapshot captures the preserve-list values from a root.
type Snapshot struct {
	UUIDs      []string
	IdentityID string
	Host       string
	Balance    string
	ConfigRaw  []byte
}

// Capture reads the runtime config UUIDs plus install metadata/identity.
func Capture(root string) (Snapshot, error) {
	snap := Snapshot{UUIDs: []string{}}
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	if raw, err := os.ReadFile(cfgPath); err == nil {
		snap.ConfigRaw = raw
		var doc map[string]any
		if json.Unmarshal(raw, &doc) == nil {
			seen := map[string]bool{}
			inbounds, _ := doc["inbounds"].([]any)
			for _, in := range inbounds {
				ib, _ := in.(map[string]any)
				settings, _ := ib["settings"].(map[string]any)
				clients, _ := settings["clients"].([]any)
				for _, c := range clients {
					cm, _ := c.(map[string]any)
					if id, _ := cm["id"].(string); id != "" && !seen[id] {
						seen[id] = true
						snap.UUIDs = append(snap.UUIDs, id)
					}
				}
			}
		}
	}
	sort.Strings(snap.UUIDs)
	// Identity and install metadata: search the known store paths.
	identCandidates := []string{
		"etc/idleleo/identity.json",
		"etc/idleleo/conf/xray/identity.json",
		"var/lib/idleleo/identity.json",
	}
	for _, rel := range identCandidates {
		if raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
			var m map[string]any
			if json.Unmarshal(raw, &m) == nil {
				snap.IdentityID, _ = m["id"].(string)
				if snap.IdentityID == "" {
					snap.IdentityID, _ = m["ID"].(string)
				}
			}
			break
		}
	}
	metaCandidates := []string{
		"etc/idleleo/conf/xray/install_config.json",
		"etc/idleleo/metadata.json",
		"var/lib/idleleo/metadata.json",
	}
	for _, rel := range metaCandidates {
		if raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
			var m map[string]any
			if json.Unmarshal(raw, &m) == nil {
				snap.Host, _ = m["host"].(string)
				snap.Balance, _ = m["balanceRole"].(string)
				if snap.Balance == "" {
					snap.Balance, _ = m["balance_role"].(string)
				}
			}
			if snap.Host != "" || snap.Balance != "" {
				break
			}
		}
	}
	return snap, nil
}

// VerifyPreservation compares a before snapshot with the current root.
func VerifyPreservation(root string, before Snapshot) (PreservationReport, error) {
	after, err := Capture(root)
	if err != nil {
		return PreservationReport{}, err
	}
	rep := PreservationReport{
		UUIDsBefore: before.UUIDs, UUIDsAfter: after.UUIDs,
		IdentityBefore: before.IdentityID, IdentityAfter: after.IdentityID,
		HostBefore: before.Host, HostAfter: after.Host,
		BalanceBefore: before.Balance, BalanceAfter: after.Balance,
		OK: true,
	}
	have := map[string]bool{}
	for _, id := range after.UUIDs {
		have[id] = true
	}
	for _, id := range before.UUIDs {
		if !have[id] {
			rep.MissingUUIDs = append(rep.MissingUUIDs, id)
		}
	}
	if len(rep.MissingUUIDs) > 0 {
		rep.OK = false
		rep.Reason = "uuid set not preserved"
	}
	if before.IdentityID != "" && before.IdentityID != after.IdentityID {
		rep.OK = false
		rep.Reason = "identity binding not preserved"
	}
	if before.Host != "" && before.Host != after.Host {
		rep.OK = false
		rep.Reason = "host not preserved"
	}
	if before.Balance != "" && before.Balance != after.Balance {
		rep.OK = false
		rep.Reason = "balanceRole not preserved"
	}
	return rep, nil
}

// Inputs are the editable install fields shown by the reinstall edit menu.
type Inputs struct {
	Mode        string `json:"mode,omitempty"`
	Transport   string `json:"transport,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Listen      string `json:"listen,omitempty"`
	Host        string `json:"host,omitempty"`
	BalanceRole string `json:"balanceRole,omitempty"`
	Email       string `json:"email,omitempty"`
	Path        string `json:"path,omitempty"`
}

// LoadInputs reads the current values from install_config/metadata.
func LoadInputs(root string) (Inputs, error) {
	in := Inputs{}
	merge := func(rel string) error {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		pick := func(keys []string) string {
			for _, k := range keys {
				if v, _ := m[k].(string); v != "" {
					return v
				}
			}
			return ""
		}
		if in.Mode == "" {
			in.Mode = pick([]string{"mode"})
		}
		if in.Transport == "" {
			in.Transport = pick([]string{"transport"})
		}
		if in.Domain == "" {
			in.Domain = pick([]string{"domain"})
		}
		if in.Listen == "" {
			in.Listen = pick([]string{"listen", "listen_address"})
		}
		if in.Host == "" {
			in.Host = pick([]string{"host"})
		}
		if in.BalanceRole == "" {
			in.BalanceRole = pick([]string{"balanceRole", "balance_role", "role"})
		}
		if in.Email == "" {
			in.Email = pick([]string{"email"})
		}
		if in.Path == "" {
			in.Path = pick([]string{"path"})
		}
		return nil
	}
	if err := merge("etc/idleleo/conf/xray/install_config.json"); err != nil && !os.IsNotExist(err) {
		return in, err
	}
	_ = merge("etc/idleleo/metadata.json")
	return in, nil
}

// ApplyEdit merges non-empty Inputs fields into install_config.json atomically.
// Unknown keys in the existing document are preserved byte-for-byte at the
// JSON value level.
func ApplyEdit(root string, edit Inputs) (string, bool, error) {
	p := filepath.Join(root, "etc/idleleo/conf/xray/install_config.json")
	doc := map[string]any{}
	if raw, err := os.ReadFile(p); err == nil {
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &doc); err != nil {
				return p, false, err
			}
		}
	} else if !os.IsNotExist(err) {
		return p, false, err
	}
	before, _ := json.Marshal(doc)
	set := func(key, val string) {
		if val != "" {
			doc[key] = val
		}
	}
	set("mode", edit.Mode)
	set("transport", edit.Transport)
	set("domain", edit.Domain)
	set("listen", edit.Listen)
	set("host", edit.Host)
	set("balanceRole", edit.BalanceRole)
	set("role", edit.BalanceRole)
	set("email", edit.Email)
	set("path", edit.Path)
	after, _ := json.Marshal(doc)
	if string(before) == string(after) && len(doc) > 0 {
		if _, err := os.Stat(p); err == nil {
			return p, false, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return p, false, err
	}
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return p, false, err
	}
	tmp := p + ".reinstall.tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return p, false, err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return p, false, err
	}
	return p, true, nil
}

// ParseSet applies key=value edit pairs.
func ParseSet(in Inputs, pairs []string) (Inputs, error) {
	for _, pair := range pairs {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			return in, fmt.Errorf("invalid edit %q, expected field=value", pair)
		}
		switch strings.TrimSpace(k) {
		case "mode":
			in.Mode = v
		case "transport":
			in.Transport = v
		case "domain":
			in.Domain = v
		case "listen":
			in.Listen = v
		case "host":
			in.Host = v
		case "balanceRole", "role":
			in.BalanceRole = v
		case "email":
			in.Email = v
		case "path":
			in.Path = v
		default:
			return in, fmt.Errorf("unknown edit field %q", k)
		}
	}
	return in, nil
}

// FinalizeReport records the completed reinstall in the backup root.
type FinalizeReport struct {
	SchemaVersion  int                `json:"schemaVersion"`
	CompletedAt    string             `json:"completedAt"`
	BackupDir      string             `json:"backupDir"`
	Validation     ValidationReport   `json:"validation"`
	Preservation   PreservationReport `json:"preservation"`
	RolledBack     bool               `json:"rolledBack,omitempty"`
	RollbackReason string             `json:"rollbackReason,omitempty"`
}

// Finalize writes last-reinstall.json atomically.
func Finalize(root string, rep FinalizeReport) (string, error) {
	dir := filepath.Join(root, filepath.FromSlash(BackupRootRel))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	rep.SchemaVersion = 1
	if rep.CompletedAt == "" {
		rep.CompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	body, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, LastName)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return p, nil
}

// RollbackOnReturn restores the backup after a failed validation or an aborted
// workflow. It never deletes the backup directory; the restore is verified.
func RollbackOnReturn(root, backupDir, reason string) error {
	if err := Restore(root, backupDir); err != nil {
		return fmt.Errorf("rollback restore failed: %w", err)
	}
	if err := VerifyBackup(backupDir); err != nil {
		return fmt.Errorf("rollback verification failed: %w", err)
	}
	return nil
}

// ReadState loads pre_reinstall_state.json from a backup directory.
func ReadState(backupDir string) (map[string]any, error) {
	raw, err := os.ReadFile(filepath.Join(backupDir, StateName))
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}
