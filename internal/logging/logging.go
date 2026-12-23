// Package logging provides the Go-native installer/operation file log.
//
// It mirrors the Bash manager's file logging contract: a private log directory
// (0700), append-only log file (0600), compressed rotation keeping a bounded
// number of archives, terminal-safe redacted records and fail-soft behavior
// when the log file cannot be opened or written.
package logging

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

const (
	// DefaultMaxBytes is the size threshold that triggers compressed rotation.
	DefaultMaxBytes int64 = 3 << 20
	// DefaultMaxArchives is the number of gzip archives kept on disk.
	DefaultMaxArchives = 5
)

// Logger writes sanitized, redacted operation records to a file log.
type Logger struct {
	mu          sync.Mutex
	root        string
	dir         string
	path        string
	maxBytes    int64
	maxArchives int
	now         func() time.Time
	warn        io.Writer
	file        *os.File
	disabled    bool
	warned      map[string]bool
}

// New returns a logger rooted at root ("/" for the real host or a sandbox).
func New(root string, warn io.Writer) *Logger {
	if root == "" {
		root = "/"
	}
	dir := filepath.Join(root, "etc", "idleleo", "logs")
	return &Logger{
		root:        root,
		dir:         dir,
		path:        filepath.Join(dir, "install.log"),
		maxBytes:    DefaultMaxBytes,
		maxArchives: DefaultMaxArchives,
		now:         time.Now,
		warn:        warn,
		warned:      map[string]bool{},
	}
}

// Dir reports the log directory.
func (l *Logger) Dir() string { return l.dir }

// Path reports the active log file path.
func (l *Logger) Path() string { return l.path }

func (l *Logger) warnOnce(key string, format string, args ...any) {
	if l.warn == nil || l.warned[key] {
		return
	}
	l.warned[key] = true
	fmt.Fprintf(l.warn, format+"\n", args...)
}

// Init prepares the log directory and file with owner-only permissions. A
// failure degrades to memory-only operation with a one-time stderr warning.
func (l *Logger) Init() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.initLocked()
}

func (l *Logger) initLocked() error {
	if l.file != nil {
		return nil
	}
	if err := ensureSecureDir(l.dir); err != nil {
		l.disabled = true
		l.warnOnce("init", "warning: file logging unavailable (%s); continuing without file log", host.StripTerminalEscapes(err.Error()))
		return err
	}
	// Tighten legacy permissions on every regular file in the managed log dir
	// (and stale archives) before appending.
	if entries, err := os.ReadDir(l.dir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if info.Mode().Perm()&0o077 != 0 {
				_ = os.Chmod(filepath.Join(l.dir, entry.Name()), 0o600)
			}
		}
	}
	if info, err := os.Lstat(l.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			l.disabled = true
			err := errors.New("log path is not a regular file")
			l.warnOnce("init", "warning: file logging unavailable (%s); continuing without file log", err.Error())
			return err
		}
		if info.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(l.path, 0o600)
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		l.disabled = true
		l.warnOnce("init", "warning: file logging unavailable (%s); continuing without file log", host.StripTerminalEscapes(err.Error()))
		return err
	}
	// The process umask may have allowed broader bits; enforce again.
	_ = f.Chmod(0o600)
	l.file = f
	l.disabled = false
	return nil
}

// ensureSecureDir creates dir with 0700 and refuses symlink/non-directory
// components at the final path.
func ensureSecureDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("log directory is not a real directory: %s", dir)
		}
		if info.Mode().Perm() != 0o700 {
			if err := os.Chmod(dir, 0o700); err != nil {
				return err
			}
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// Write records one operation line. It lazily initializes the file, rotates
// when the size threshold is reached and warns immediately on write failure
// without aborting the caller.
func (l *Logger) Write(level, message string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.disabled {
		return
	}
	if l.file == nil {
		if err := l.initLocked(); err != nil {
			return
		}
	}
	if info, err := l.file.Stat(); err == nil && l.maxBytes > 0 && info.Size() >= l.maxBytes {
		if err := l.rotateLocked(); err != nil {
			l.warnOnce("rotate:"+err.Error(), "warning: log rotation failed: %s", host.StripTerminalEscapes(err.Error()))
		}
	}
	msg := host.RedactDiagnostic(host.StripTerminalEscapes(message))
	msg = strings.ReplaceAll(msg, "\r", "")
	msg = strings.ReplaceAll(msg, "\n", " ")
	line := fmt.Sprintf("%s [%s] %s\n", l.now().Format("2006-01-02 15:04:05"), strings.ToUpper(level), msg)
	if _, err := l.file.WriteString(line); err != nil {
		l.warnOnce("write:"+err.Error(), "warning: file log write failed: %s", host.StripTerminalEscapes(err.Error()))
	}
}

// Close releases the log file handle.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// Rotate compresses the current log into install.log.<timestamp>.gz (0600)
// and prunes archives beyond maxArchives.
func (l *Logger) Rotate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		if err := l.initLocked(); err != nil {
			return err
		}
	}
	return l.rotateLocked()
}

func (l *Logger) rotateLocked() error {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	info, err := os.Lstat(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return l.reopenLocked()
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("log path is not a regular file")
	}
	if info.Size() > 0 {
		stamp := l.now().Format("20060102-150405")
		archive := filepath.Join(l.dir, fmt.Sprintf("install.log.%s.gz", stamp))
		for i := 1; ; i++ {
			if _, err := os.Lstat(archive); os.IsNotExist(err) {
				break
			}
			archive = filepath.Join(l.dir, fmt.Sprintf("install.log.%s-%d.gz", stamp, i))
		}
		if err := compressFile(l.path, archive); err != nil {
			_ = l.reopenLocked()
			return err
		}
		_ = os.Chmod(archive, 0o600)
		if err := os.Remove(l.path); err != nil {
			_ = l.reopenLocked()
			return err
		}
	}
	if err := l.pruneLocked(); err != nil {
		_ = l.reopenLocked()
		return err
	}
	return l.reopenLocked()
}

func (l *Logger) reopenLocked() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	l.file = f
	return nil
}

func compressFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(out)
	if _, err := io.Copy(zw, in); err != nil {
		_ = zw.Close()
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := zw.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, dst)
}

func (l *Logger) pruneLocked() error {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return err
	}
	type archiveEntry struct {
		name string
		mod  time.Time
	}
	var archives []archiveEntry
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "install.log.") || !strings.HasSuffix(name, ".gz") {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		archives = append(archives, archiveEntry{name: name, mod: info.ModTime()})
	}
	if len(archives) <= l.maxArchives {
		return nil
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].mod.Equal(archives[j].mod) {
			return archives[i].name < archives[j].name
		}
		return archives[i].mod.Before(archives[j].mod)
	})
	for _, old := range archives[:len(archives)-l.maxArchives] {
		if err := os.Remove(filepath.Join(l.dir, old.name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// TestHookSetClock replaces the clock (tests only).
func (l *Logger) TestHookSetClock(now func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now == nil {
		now = time.Now
	}
	l.now = now
}
