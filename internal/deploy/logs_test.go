package deploy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *lockedBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func stubLogrotate(t *testing.T, bin string, checkErr error) {
	t.Helper()
	oldLook, oldCheck, oldAccount := lookPathLogrotate, checkLogrotate, nginxLogAccount
	lookPathLogrotate = func() (string, error) {
		if bin == "" {
			return "", errors.New("executable file not found")
		}
		return bin, nil
	}
	checkLogrotate = func(context.Context, string, string) error { return checkErr }
	nginxLogAccount = func() (string, string) { return "idleleo-nginx", "idleleo-nginx" }
	t.Cleanup(func() {
		lookPathLogrotate, checkLogrotate, nginxLogAccount = oldLook, oldCheck, oldAccount
	})
}

func TestShowLogBoundsSnapshotAndFollowsAppends(t *testing.T) {
	root := sandbox(t)
	path := writeLog(t, root, "var/log/xray/access.log", "old-1\nold-2\nold-3\n")
	var snapshot bytes.Buffer
	if err := ShowLog(context.Background(), root, "access", 2, false, &snapshot); err != nil {
		t.Fatal(err)
	}
	if got, want := snapshot.String(), "old-2\nold-3\n"; got != want {
		t.Fatalf("snapshot=%q want %q", got, want)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var followed lockedBuffer
	done := make(chan error, 1)
	go func() { done <- ShowLog(ctx, root, "access", 1, true, &followed) }()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && !strings.Contains(followed.String(), "old-3") {
		time.Sleep(10 * time.Millisecond)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	_, err = f.WriteString("live-marker\n")
	_ = f.Close()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && !strings.Contains(followed.String(), "live-marker") {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := followed.String(); !strings.Contains(got, "old-3") || !strings.Contains(got, "live-marker") {
		t.Fatalf("follow missed records: %q", got)
	}
}

func TestShowLogSnapshotCancellationStopsLargeRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	blocking := &cancelBlockingReader{started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- writeLastLogLines(ctx, contextLogReader{ctx: ctx, r: blocking}, 20, io.Discard)
	}()
	select {
	case <-blocking.started:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("snapshot did not reach its blocking read")
	}
	cancel()
	close(blocking.release)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled read returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("snapshot read did not observe cancellation")
	}
}

// cancelBlockingReader returns one valid record and then blocks until its
// context is already cancelled. The started channel makes the test cancel at a
// deterministic point instead of racing bufio's read-ahead buffer.
type cancelBlockingReader struct {
	started chan struct{}
	release chan struct{}
	calls   int
}

func (r *cancelBlockingReader) Read(p []byte) (int, error) {
	r.calls++
	if r.calls == 1 {
		return copy(p, "first-line\n"), nil
	}
	close(r.started)
	<-r.release
	return 0, io.EOF
}

func writeLog(t *testing.T, root, rel, body string) string {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCleanLogsTruncatesOnlyRegularLogFiles(t *testing.T) {
	root := sandbox(t)
	access := writeLog(t, root, "var/log/xray/access.log", "0123456789")
	errorLog := writeLog(t, root, "var/log/xray/error.log", "12345")
	nested := writeLog(t, root, "var/log/xray/archive/old.log", "123")
	keep := writeLog(t, root, "var/log/xray/keep.txt", "keep")
	nginxLog := writeLog(t, root, filepath.Join(nginx.InstallDirRel, "logs/access.log"), "12")
	// A symlink must be skipped, exactly like Bash's `find -type f`.
	target := writeLog(t, root, "var/log/xray/real-target.txt", "untouched")
	link := filepath.Join(root, "var/log/xray/link.log")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	report, err := CleanLogs(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{access, errorLog, nested, nginxLog}
	sort.Strings(want)
	if strings.Join(report.Truncated, ",") != strings.Join(want, ",") {
		t.Fatalf("truncated = %v, want %v", report.Truncated, want)
	}
	if report.Freed != 20 {
		t.Fatalf("freed = %d, want 20", report.Freed)
	}
	for _, path := range want {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() != 0 {
			t.Fatalf("%s was not truncated (size %d)", path, info.Size())
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode changed to %v", path, info.Mode())
		}
	}
	if body, _ := os.ReadFile(keep); string(body) != "keep" {
		t.Fatalf("non-log file was modified: %q", body)
	}
	if body, _ := os.ReadFile(target); string(body) != "untouched" {
		t.Fatalf("symlink target was truncated: %q", body)
	}
}

func TestCleanLogsWithoutLogDirectoriesIsNoop(t *testing.T) {
	root := sandbox(t)
	report, err := CleanLogs(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Truncated) != 0 || len(report.Failed) != 0 || report.Freed != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestCleanLogsRefusesRealRootWithoutAck(t *testing.T) {
	if _, err := CleanLogs(context.Background(), LogsSpec{Root: "/"}); err == nil {
		t.Fatal("cleaning / without --container must be refused")
	}
}

func TestEnableLogRotationWritesBashBlockAndDropin(t *testing.T) {
	root := sandbox(t)
	stubLogrotate(t, "/usr/sbin/logrotate", nil)

	report, err := EnableLogRotation(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Enabled || report.ConfigPath == "" || report.DropinPath == "" {
		t.Fatalf("report = %+v", report)
	}
	if len(report.Warnings) != 1 || !strings.Contains(report.Warnings[0], "sandbox") {
		t.Fatalf("warnings = %v", report.Warnings)
	}
	body, err := os.ReadFile(report.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(body)
	for _, want := range []string{
		filepath.Join(root, "var/log/xray") + "/*.log",
		filepath.Join(root, nginx.InstallDirRel) + "/logs/*.log",
		"    weekly\n",
		"    rotate 3\n",
		"    compress\n",
		"    copytruncate\n",
		"    create 640 idleleo-nginx idleleo-nginx\n",
		"-s reopen -c " + filepath.Join(root, nginx.InstallDirRel) + "/conf/nginx.conf",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("logrotate config missing %q:\n%s", want, conf)
		}
	}
	info, err := os.Stat(report.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("config mode = %v, want 0644", info.Mode())
	}
	dropin, err := os.ReadFile(report.DropinPath)
	if err != nil {
		t.Fatal(err)
	}
	wantDropin := "[Service]\nReadWritePaths=-" + filepath.Join(root, nginx.InstallDirRel, "logs") + "\n"
	if string(dropin) != wantDropin {
		t.Fatalf("dropin = %q, want %q", dropin, wantDropin)
	}
}

func TestEnableLogRotationNeedsTheBinary(t *testing.T) {
	root := sandbox(t)
	stubLogrotate(t, "", nil)
	if _, err := EnableLogRotation(context.Background(), LogsSpec{Root: root}); err == nil ||
		!strings.Contains(err.Error(), "logrotate is not installed") {
		t.Fatalf("missing binary must fail with an actionable error: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, logrotateConfRel)); !os.IsNotExist(statErr) {
		t.Fatal("a failed enable must not leave a config behind")
	}
}

func TestEnableLogRotationKeepsLiveConfigWhenCheckFails(t *testing.T) {
	root := sandbox(t)
	stubLogrotate(t, "/usr/sbin/logrotate", errors.New("syntax error"))
	if _, err := EnableLogRotation(context.Background(), LogsSpec{Root: root}); err == nil {
		t.Fatal("a config rejected by logrotate --debug must fail")
	}
	if _, statErr := os.Stat(filepath.Join(root, logrotateConfRel)); !os.IsNotExist(statErr) {
		t.Fatal("the rejected config must not be installed")
	}
	entries, err := os.ReadDir(filepath.Join(root, "etc/logrotate.d"))
	if err == nil {
		for _, entry := range entries {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
	}
}

func TestRotationTimerStateIsObservedAfterEnableAndDisable(t *testing.T) {
	root := sandbox(t)
	stubLogrotate(t, "/usr/sbin/logrotate", nil)
	oldCmd, oldQuery, oldManaged := serviceCommand, serviceQuery, serviceManaged
	t.Cleanup(func() {
		serviceCommand, serviceQuery, serviceManaged = oldCmd, oldQuery, oldManaged
	})
	serviceManaged = func(string) bool { return true }
	serviceCommand = func(context.Context, ...string) error { return nil }
	state := "active"
	serviceQuery = func(_ context.Context, args ...string) string {
		if len(args) >= 2 && args[0] == "is-active" && args[1] == logrotateTimer {
			return state
		}
		return "unknown"
	}
	enabled, err := EnableLogRotation(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !enabled.TimerActive || !enabled.TimerStateKnown {
		t.Fatalf("active enable report = %+v", enabled)
	}
	state = "inactive"
	disabled, err := DisableLogRotation(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if disabled.TimerActive || !disabled.TimerStateKnown {
		t.Fatalf("inactive disable report = %+v", disabled)
	}
	state = "unknown"
	unknown, err := DisableLogRotation(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if unknown.TimerActive || unknown.TimerStateKnown {
		t.Fatalf("unknown timer must not be reported as confirmed kept: %+v", unknown)
	}
}

func TestEnableRotationFailureKeepsObservedTimerReport(t *testing.T) {
	root := sandbox(t)
	stubLogrotate(t, "/usr/sbin/logrotate", errors.New("syntax error"))
	stubService(t,
		func(context.Context, ...string) error { return nil },
		func(context.Context, ...string) string { return "active" },
	)

	report, err := EnableLogRotation(context.Background(), LogsSpec{Root: root})
	if err == nil {
		t.Fatal("invalid logrotate config must fail")
	}
	if report.Enabled {
		t.Fatalf("failed enable cannot claim completion: %+v", report)
	}
	if !report.TimerStateKnown || !report.TimerActive {
		t.Fatalf("post-failure timer observation was lost: %+v", report)
	}
}

func TestDisableRotationFailureKeepsRemovedFilesAndTimerState(t *testing.T) {
	root := sandbox(t)
	stubLogrotate(t, "/usr/sbin/logrotate", nil)
	enabled, err := EnableLogRotation(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(enabled.DropinPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(enabled.DropinPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(enabled.DropinPath, "keep"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	stubService(t,
		func(context.Context, ...string) error { return nil },
		func(context.Context, ...string) string { return "inactive" },
	)

	report, err := DisableLogRotation(context.Background(), LogsSpec{Root: root})
	if err == nil {
		t.Fatal("removing a non-empty directory in place of the drop-in must fail")
	}
	if !report.Partial || len(report.Removed) != 1 || report.Removed[0] != enabled.ConfigPath {
		t.Fatalf("partial removal facts were lost: %+v", report)
	}
	if !report.TimerStateKnown || report.TimerActive {
		t.Fatalf("timer observation was lost: %+v", report)
	}
}

func TestDisableLogRotationRemovesOnlyManagedFiles(t *testing.T) {
	root := sandbox(t)
	stubLogrotate(t, "/usr/sbin/logrotate", nil)
	report, err := EnableLogRotation(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	other := writeLog(t, root, "etc/logrotate.d/nginx", "keep me")

	removed, err := DisableLogRotation(context.Background(), LogsSpec{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(removed.Removed) != 2 {
		t.Fatalf("removed = %v, want both managed files", removed.Removed)
	}
	for _, path := range []string{report.ConfigPath, report.DropinPath} {
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("%s survived disable", path)
		}
	}
	if body, _ := os.ReadFile(other); string(body) != "keep me" {
		t.Fatal("disable must not touch other logrotate files")
	}
}
