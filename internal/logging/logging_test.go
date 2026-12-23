package logging

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInitCreatesPrivateLogAndRecordsRedactedSafeLines(t *testing.T) {
	root := t.TempDir()
	var warn bytes.Buffer
	l := New(root, &warn)
	if err := l.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer l.Close()
	info, err := os.Stat(l.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm = %o, want 700", info.Mode().Perm())
	}
	l.Write("INFO", "user=abc uuid=11111111-2222-4333-8444-555555555555 link=vless://secret@host:443 value \x1b[31mred\x1b[0m")
	l.Write("ERROR", "token=super-secret\nsecond line")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, banned := range []string{"11111111-2222-4333-8444-555555555555", "vless://", "super-secret", "\x1b["} {
		if strings.Contains(text, banned) {
			t.Fatalf("log contains %q: %q", banned, text)
		}
	}
	if strings.Count(text, "\n") != 2 {
		t.Fatalf("expected two single-line records, got %q", text)
	}
	finfo, err := os.Stat(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	if finfo.Mode().Perm() != 0o600 {
		t.Fatalf("log perm = %o, want 600", finfo.Mode().Perm())
	}
	if warn.Len() != 0 {
		t.Fatalf("unexpected warning: %s", warn.String())
	}
}

func TestLegacyLogPermissionsAreTightenedOnInit(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "idleleo", "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "install.log")
	if err := os.WriteFile(path, []byte("legacy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o755)
	l := New(root, nil)
	if err := l.Init(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm = %o", info.Mode().Perm())
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("log perm = %o", info.Mode().Perm())
	}
}

func TestInitFailureDegradesWithWarningAndNeverFailsWrites(t *testing.T) {
	root := t.TempDir()
	// A regular file where the logs directory should live forces failure.
	if err := os.MkdirAll(filepath.Join(root, "etc", "idleleo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "idleleo", "logs"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	l := New(root, &warn)
	l.Write("INFO", "first")
	l.Write("INFO", "second")
	if warn.Len() == 0 || !strings.Contains(warn.String(), "file logging unavailable") {
		t.Fatalf("expected one fallback warning, got %q", warn.String())
	}
	if strings.Count(warn.String(), "\n") != 1 {
		t.Fatalf("warning should be emitted once, got %q", warn.String())
	}
}

func TestWriteFailureWarnsImmediately(t *testing.T) {
	root := t.TempDir()
	var warn bytes.Buffer
	l := New(root, &warn)
	if err := l.Init(); err != nil {
		t.Fatal(err)
	}
	// Replace the open file descriptor target with a directory-like failure:
	// closing stdin-like closed descriptor is simulated by closing underlying file.
	if err := l.file.Close(); err != nil {
		t.Fatal(err)
	}
	l.Write("INFO", "after-close")
	if !strings.Contains(warn.String(), "log write failed") {
		t.Fatalf("expected immediate write warning, got %q", warn.String())
	}
}

func TestCompressedRotationKeepsBoundedArchives(t *testing.T) {
	root := t.TempDir()
	var warn bytes.Buffer
	l := New(root, &warn)
	l.maxBytes = 64
	l.maxArchives = 2
	base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	step := 0
	l.TestHookSetClock(func() time.Time {
		step++
		return base.Add(time.Duration(step) * time.Second)
	})
	if err := l.Init(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 12; i++ {
		l.Write("INFO", strings.Repeat("payload-", 8))
	}
	entries, err := os.ReadDir(l.Dir())
	if err != nil {
		t.Fatal(err)
	}
	var archives []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".gz") {
			archives = append(archives, e.Name())
			info, _ := e.Info()
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("archive %s perm = %o", e.Name(), info.Mode().Perm())
			}
		}
	}
	if len(archives) != 2 {
		t.Fatalf("archives = %v, want 2", archives)
	}
	// Newest archive must be valid gzip with readable content.
	f, err := os.Open(filepath.Join(l.Dir(), archives[len(archives)-1]))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(zr); err != nil {
		t.Fatal(err)
	}
}

func TestInitRefusesSymlinkLogFile(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "idleleo", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside.log")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "install.log")); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	l := New(root, &warn)
	if err := l.Init(); err == nil {
		t.Fatal("expected symlink log file to be refused")
	}
	l.Write("INFO", "should-not-touch-target")
	raw, _ := os.ReadFile(target)
	if string(raw) != "keep" {
		t.Fatalf("symlink target modified: %q", raw)
	}
}
