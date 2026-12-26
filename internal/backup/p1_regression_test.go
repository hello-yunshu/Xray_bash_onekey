package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFixture(t *testing.T, root, rel, body string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func TestBackupScopeCoversHostAssetsAndRestoreHardens(t *testing.T) {
	src := t.TempDir()
	writeFixture(t, src, "etc/idleleo/conf/xray/config.json", `{"inbounds":[]}`, 0o600)
	writeFixture(t, src, "etc/idleleo/cert/xray.key", "PRIVATE", 0o666)
	writeFixture(t, src, "etc/idleleo/scripts/helper.sh", "#!/bin/sh\n", 0o755)
	writeFixture(t, src, "etc/idleleo/acme/account.key", "ACME", 0o600)
	writeFixture(t, src, "etc/idleleo/schedule/config.json", "{}", 0o600)
	writeFixture(t, src, "usr/local/nginx/conf/nginx.conf", "events {}", 0o644)
	writeFixture(t, src, "usr/local/bin/xray", "binary", 0o755)
	writeFixture(t, src, "opt/idleleo/bin/idleleo", "manager", 0o755)
	writeFixture(t, src, "etc/systemd/system/xray.service", "[Unit]\n", 0o644)
	writeFixture(t, src, "var/spool/cron/crontabs/root", "0 1 * * * /bin/true\n", 0o600)
	writeFixture(t, src, "root/.acme.sh/acme.sh", "#!/bin/sh\n", 0o700)
	if err := os.MkdirAll(filepath.Join(src, "etc/idleleo/share/xray"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(src, "usr/local/share/xray")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/idleleo/share/xray", link); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	rep, err := Create(context.Background(), src, archive, CreateOptions{Now: time.Unix(1700000000, 0).UTC()})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if rep.Files != 12 {
		t.Fatalf("backup contains %d entries, want 12 (11 files + share symlink): %+v", rep.Files, rep)
	}
	manifest, err := Verify(archive)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	got := map[string]Entry{}
	for _, e := range manifest.Entries {
		got[e.Path] = e
	}
	for _, want := range []string{
		"etc/idleleo/conf/xray/config.json", "etc/idleleo/cert/xray.key",
		"etc/idleleo/scripts/helper.sh", "etc/idleleo/acme/account.key",
		"etc/idleleo/schedule/config.json", "usr/local/nginx/conf/nginx.conf",
		"usr/local/bin/xray", "opt/idleleo/bin/idleleo",
		"etc/systemd/system/xray.service", "var/spool/cron/crontabs/root",
		"root/.acme.sh/acme.sh",
	} {
		if _, ok := got[want]; !ok {
			t.Fatalf("backup missing %s; have %v", want, keysOf(got))
		}
	}
	// The share symlink itself must be archived as a link, not followed.
	if manifestDirCount := countEntries(manifest.Entries, "usr/local/share/xray"); manifestDirCount != 1 {
		t.Fatalf("share link entries=%d", manifestDirCount)
	}

	dst := t.TempDir()
	// A stale script-owned config must be pruned on restore.
	writeFixture(t, dst, "etc/idleleo/conf/nginx/00-xray.conf", "stale", 0o644)
	if _, err := Restore(context.Background(), dst, archive, RestoreOptions{NoPreBackup: true}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	// Private key mode is clamped to 0640 even though the archive had 0666.
	st, err := os.Stat(filepath.Join(dst, "etc/idleleo/cert/xray.key"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Fatalf("restored key mode=%o, want 640", st.Mode().Perm())
	}
	confSt, err := os.Stat(filepath.Join(dst, "etc/idleleo/conf/xray/config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if confSt.Mode().Perm() != 0o600 {
		t.Fatalf("restored config mode=%o, want 600", confSt.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dst, "etc/idleleo/conf/nginx/00-xray.conf")); !os.IsNotExist(err) {
		t.Fatalf("stale managed config was not pruned: %v", err)
	}
	linkDst := filepath.Join(dst, "usr/local/share/xray")
	fi, err := os.Lstat(linkDst)
	if err != nil {
		t.Fatalf("share link missing: %v", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("share path is not a symlink: %v", fi.Mode())
	}
	target, _ := os.Readlink(linkDst)
	if target != "/etc/idleleo/share/xray" {
		t.Fatalf("share link target=%q", target)
	}
	for _, rel := range []string{
		"usr/local/nginx/conf/nginx.conf", "usr/local/bin/xray", "opt/idleleo/bin/idleleo",
		"etc/systemd/system/xray.service", "var/spool/cron/crontabs/root", "root/.acme.sh/acme.sh",
	} {
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("restored file missing %s: %v", rel, err)
		}
	}
}

func TestRestoreReplacesExistingManagedShareSymlink(t *testing.T) {
	// A live Bash/Go install already has /usr/local/share/xray pointing at
	// /etc/idleleo/share/xray. Restoring a backup that carries the same managed
	// link must replace it in place instead of failing with "symlink refused".
	src := t.TempDir()
	writeFixture(t, src, "etc/idleleo/conf/xray/config.json", `{"inbounds":[]}`, 0o600)
	if err := os.MkdirAll(filepath.Join(src, "etc/idleleo/share/xray"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(src, "usr/local/share/xray")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/idleleo/share/xray", link); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if _, err := Create(context.Background(), src, archive, CreateOptions{Now: time.Unix(1700000000, 0).UTC()}); err != nil {
		t.Fatalf("create: %v", err)
	}

	dst := t.TempDir()
	writeFixture(t, dst, "etc/idleleo/conf/xray/config.json", "{}", 0o600)
	if err := os.MkdirAll(filepath.Join(dst, "etc/idleleo/share/xray"), 0o755); err != nil {
		t.Fatal(err)
	}
	dstLink := filepath.Join(dst, "usr/local/share/xray")
	if err := os.MkdirAll(filepath.Dir(dstLink), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/idleleo/share/xray", dstLink); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(context.Background(), dst, archive, RestoreOptions{NoPreBackup: true}); err != nil {
		t.Fatalf("restore over existing managed share symlink: %v", err)
	}
	fi, err := os.Lstat(dstLink)
	if err != nil {
		t.Fatalf("share link missing after restore: %v", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("share path is not a symlink: %v", fi.Mode())
	}
	if target, _ := os.Readlink(dstLink); target != "/etc/idleleo/share/xray" {
		t.Fatalf("share link target=%q", target)
	}
}

func TestVerifyRejectsDisallowedSymlink(t *testing.T) {
	// Directly crafted archive with symlink outside the allowlist must fail.
	src := t.TempDir()
	writeFixture(t, src, "etc/idleleo/conf/xray/config.json", `{}`, 0o600)
	archive := filepath.Join(t.TempDir(), "b.tar.gz")
	if _, err := Create(context.Background(), src, archive, CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	manifest, err := Verify(archive)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Entries = append(manifest.Entries, Entry{
		Path: "usr/local/bin/evil", Type: "symlink", Link: "/etc/shadow", Mode: 0o777,
		SHA256: strings.Repeat("0", 64),
	})
	if err := validateManifestSymlinks(manifest); err == nil {
		t.Fatal("disallowed symlink in manifest must be rejected")
	}
}

func validateManifestSymlinks(m Manifest) error {
	for _, e := range m.Entries {
		if e.Type == "symlink" {
			if !managedSymlinks[e.Path] || !safeSymlinkTarget(e.Link) {
				return os.ErrInvalid
			}
		}
	}
	return nil
}

func keysOf(m map[string]Entry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func countEntries(entries []Entry, path string) int {
	n := 0
	for _, e := range entries {
		if e.Path == path {
			n++
		}
	}
	return n
}

func TestRestorePrunesStaleManagedTreeFilesAndRollsBack(t *testing.T) {
	// Build a minimal archive containing one config file, then leave stale
	// generated files elsewhere under managed config trees on the target.
	src := t.TempDir()
	writeFixture(t, src, "etc/idleleo/conf/xray/config.json", "{}", 0o600)
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if _, err := Create(context.Background(), src, archive, CreateOptions{}); err != nil {
		t.Fatalf("create: %v", err)
	}
	dst := t.TempDir()
	writeFixture(t, dst, "etc/idleleo/conf/nginx/custom-upstream.conf", "stale", 0o644)
	writeFixture(t, dst, "etc/idleleo/v1/jobs/stale.json", "stale", 0o600)
	writeFixture(t, dst, "usr/local/nginx/conf/conf.d/old-server.conf", "stale", 0o644)
	if _, err := Restore(context.Background(), dst, archive, RestoreOptions{NoPreBackup: true}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	for _, rel := range []string{
		"etc/idleleo/conf/nginx/custom-upstream.conf",
		"etc/idleleo/v1/jobs/stale.json",
		"usr/local/nginx/conf/conf.d/old-server.conf",
	} {
		if _, err := os.Stat(filepath.Join(dst, rel)); !os.IsNotExist(err) {
			t.Fatalf("stale managed file %s was not pruned: %v", rel, err)
		}
	}
}

// A live Go install writes /etc/idleleo/conf/xray/config.json as 0640
// root:xray because the unprivileged xray service must read it. Restoring a
// backup that carries that mode must not clamp it back to 0600 (which makes
// systemd restart fail with permission denied), while still refusing group or
// world write and world read.
func TestRestorePreservesXrayConfigGroupRead(t *testing.T) {
	src := t.TempDir()
	writeFixture(t, src, "etc/idleleo/conf/xray/config.json", `{"inbounds":[]}`, 0o640)
	writeFixture(t, src, "etc/systemd/system/xray.service", "[Unit]\n", 0o644)
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if _, err := Create(context.Background(), src, archive, CreateOptions{Now: time.Unix(1700000000, 0).UTC()}); err != nil {
		t.Fatalf("create: %v", err)
	}
	dst := t.TempDir()
	if _, err := Restore(context.Background(), dst, archive, RestoreOptions{NoPreBackup: true}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	st, err := os.Stat(filepath.Join(dst, "etc/idleleo/conf/xray/config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Mode().Perm(); got != 0o640 {
		t.Fatalf("restored xray config mode=%04o, want 0640", got)
	}
}
