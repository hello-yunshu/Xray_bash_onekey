package legacybridge

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRestoreCronPreservesOriginalRowOrder(t *testing.T) {
	root := t.TempDir()
	snapDir := filepath.Join(root, snapshotRel)
	if err := os.MkdirAll(snapDir, 0o750); err != nil {
		t.Fatal(err)
	}

	original := strings.Join([]string{
		"17 3 * * * /bin/true third-party-a",
		"* * * * * /etc/idleleo/scripts/auto_update.sh project-a",
		"30 4 1 * * /etc/idleleo/scripts/geo_update.sh project-b",
		"0 4 * * * /bin/true third-party-b",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(snapDir, "cron.original"), []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	projectLines := strings.Join([]string{
		"* * * * * /etc/idleleo/scripts/auto_update.sh project-a",
		"30 4 1 * * /etc/idleleo/scripts/geo_update.sh project-b",
	}, "\n")
	if err := os.WriteFile(filepath.Join(snapDir, "cron.project.lines"), []byte(projectLines), 0o640); err != nil {
		t.Fatal(err)
	}

	// The live crontab is what Go activation left behind: third-party lines are
	// intact, the managed project lines were replaced.
	live := strings.Join([]string{
		"17 3 * * * /bin/true third-party-a",
		"0 4 * * * /bin/true third-party-b",
		"*/5 * * * * /etc/idleleo/bin/idleleo schedule refresh",
	}, "\n") + "\n"
	cronPath := mustResolve(root, crontabRel)
	if err := os.MkdirAll(filepath.Dir(cronPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cronPath, []byte(live), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := restoreCron(root); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cronPath)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimRight(string(body), "\n"), "\n")
	want := []string{
		"17 3 * * * /bin/true third-party-a",
		"* * * * * /etc/idleleo/scripts/auto_update.sh project-a",
		"30 4 1 * * /etc/idleleo/scripts/geo_update.sh project-b",
		"0 4 * * * /bin/true third-party-b",
		"*/5 * * * * /etc/idleleo/bin/idleleo schedule refresh",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("restored cron order = %v, want %v", got, want)
	}
}

func TestRestoreCronAppendsPostSnapshotThirdPartyLines(t *testing.T) {
	root := t.TempDir()
	snapDir := filepath.Join(root, snapshotRel)
	if err := os.MkdirAll(snapDir, 0o750); err != nil {
		t.Fatal(err)
	}
	original := "17 3 * * * /bin/true third-party-a\n"
	if err := os.WriteFile(filepath.Join(snapDir, "cron.original"), []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "cron.project.lines"), nil, 0o640); err != nil {
		t.Fatal(err)
	}
	live := strings.Join([]string{
		"17 3 * * * /bin/true third-party-a",
		"*/2 * * * * /bin/true added-after-snapshot",
	}, "\n") + "\n"
	cronPath := mustResolve(root, crontabRel)
	if err := os.MkdirAll(filepath.Dir(cronPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cronPath, []byte(live), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreCron(root); err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(cronPath)
	got := strings.Split(strings.TrimRight(string(body), "\n"), "\n")
	if len(got) != 2 {
		t.Fatalf("expected original line plus appended new line, got %v", got)
	}
	if got[0] != "17 3 * * * /bin/true third-party-a" {
		t.Fatalf("original slot wrong: %v", got)
	}
	if got[1] != "*/2 * * * * /bin/true added-after-snapshot" {
		t.Fatalf("post-snapshot line not appended: %v", got)
	}
}
