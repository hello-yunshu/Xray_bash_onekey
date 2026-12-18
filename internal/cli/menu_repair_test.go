package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/repair"
)

func TestMenuRepairReportHidesRemainingRawDetails(t *testing.T) {
	report := repair.Report{SchemaVersion: 1, DryRun: true, Actions: []string{"would create etc/idleleo/backup"}, Remaining: []string{"private /host/path: permission denied"}, Healthy: false}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		rows := menuRepairSummaryRows(lang, report)
		text := menuRowsText(rows)
		if !strings.Contains(text, i18n.T(lang, "menu.repair.preview.changes", 1)) {
			t.Errorf("%s missing preview state: %q", lang, text)
		}
		if strings.Contains(text, "/host/path") || strings.Contains(text, "permission denied") {
			t.Errorf("%s leaked raw remaining detail: %q", lang, text)
		}
	}
}

func TestMenuRepairSixLanguageSummaryFits40Columns(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		report := repair.Report{SchemaVersion: 1, DryRun: true, Actions: []string{"would create etc/idleleo/backup"}, Remaining: []string{"raw /private/path"}}
		page := menuPage{Title: i18n.T(lang, "menu.action.repairPreview"), Breadcrumb: i18n.T(lang, "menu.group.migrationRepair"), Summary: menuRepairSummaryRows(lang, report)}
		var out bytes.Buffer
		info := renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 23}, page)
		if info.NeedsScroll {
			t.Errorf("%s repair summary needs scroll at 40x24: %+v", lang, info)
		}
		details := menuRepairDetailRows(lang, report)
		text := menuRowsText(details)
		if !strings.Contains(text, i18n.T(lang, "menu.repair.action.directories", 1)) {
			t.Errorf("%s missing localized action category: %q", lang, text)
		}
	}
}

func TestMenuRepairCleanAndUnhealthyResultsStayDistinct(t *testing.T) {
	clean := repair.Report{SchemaVersion: 1, DryRun: true, Healthy: true}
	text := menuRowsText(menuRepairResultRows("en", clean))
	if !strings.Contains(text, i18n.T("en", "menu.repair.preview.clean")) {
		t.Fatalf("clean preview missing: %q", text)
	}
	unresolved := repair.Report{SchemaVersion: 1, Actions: []string{"create etc/idleleo/backup"}, Remaining: []string{"raw private error"}, Healthy: false}
	text = menuRowsText(menuRepairResultRows("en", unresolved))
	if !strings.Contains(text, i18n.T("en", "menu.repair.result.unresolved")) || strings.Contains(text, "private error") {
		t.Fatalf("unresolved result misleading or leaked raw detail: %q", text)
	}
}

func TestMenuRepairMainRouteDoesNotPrintRawActionLines(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n4\n2\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("repair route rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if strings.Contains(out.String(), "action: would ") || !strings.Contains(out.String(), "Planned repair actions:") {
		t.Fatalf("6/4/2 did not open structured repair preview: %q", out.String())
	}
}

func TestMenuRepairCancelLeavesModeAndConfirmUsesCore(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	dir := filepath.Join(root, "etc/idleleo/backup")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	input := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	menuMaintenanceRepairTask(context.Background(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &errOut, TTY: true}, config{root: root, lang: "en"}, false)
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("cancel changed backup mode: %v %v", fi, err)
	}

	input = strings.NewReader("1\n1\n0\n")
	out.Reset()
	menuMaintenanceRepairTask(context.Background(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &errOut, TTY: true}, config{root: root, lang: "en"}, false)
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("confirmed repair left backup mode %04o, want 0700; out=%q", fi.Mode().Perm(), out.String())
	}
}

func TestMenuRepairStaleLockActionIsExplicitAndConfirmed(t *testing.T) {
	stale := repair.Report{SchemaVersion: 1, Remaining: []string{"stale update lock; rerun with --fix-lock to remove it"}}
	held := repair.Report{SchemaVersion: 1, Remaining: []string{"an update lock is held; rerun after it finishes"}}
	if !menuRepairHasStaleLock(stale) || menuRepairHasStaleLock(held) {
		t.Fatal("stale vs actively held lock classification is wrong")
	}
	hasL := func(report repair.Report) bool {
		for _, option := range menuRepairPreviewOptions(report) {
			if option.Key == "L" {
				return true
			}
		}
		return false
	}
	if !hasL(stale) || hasL(held) {
		t.Fatalf("L option visibility wrong: stale=%v held=%v", hasL(stale), hasL(held))
	}
	old := menuMaintenanceRepairDispatch
	t.Cleanup(func() { menuMaintenanceRepairDispatch = old })
	var calls [][]string
	menuMaintenanceRepairDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls = append(calls, append([]string(nil), args...))
		raw, _ := json.Marshal(repair.Report{SchemaVersion: 1, Healthy: true, Actions: []string{"remove stale update lock"}})
		return 0, raw, nil
	}
	for _, tc := range []struct {
		name string
		in   string
		want int
	}{
		{name: "default no", in: "0\n", want: 0},
		{name: "confirmed", in: "1\n0\n", want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			in := strings.NewReader(tc.in)
			var out bytes.Buffer
			menuMaintenanceFixStaleLock(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			if len(calls) != tc.want {
				t.Fatalf("calls=%d want %d output=%s", len(calls), tc.want, out.String())
			}
			if tc.want == 1 && (len(calls[0]) < 2 || calls[0][0] != "--json" || calls[0][1] != "--fix-lock") {
				t.Fatalf("fix-lock args=%q", calls[0])
			}
		})
	}
}

func TestMenuRepairApplyRequiresOneConfirmationAndUsesExistingCore(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var calls [][]string
	old := menuMaintenanceRepairDispatch
	t.Cleanup(func() { menuMaintenanceRepairDispatch = old })
	menuMaintenanceRepairDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls = append(calls, append([]string{}, args...))
		report := repair.Report{SchemaVersion: 1, DryRun: len(args) > 0 && args[0] == "--dry-run", Healthy: true}
		if report.DryRun {
			report.Actions = []string{"would create etc/idleleo/backup"}
		} else {
			report.Actions = []string{"create etc/idleleo/backup"}
		}
		raw, _ := json.Marshal(report)
		return 0, raw, nil
	}
	for _, tc := range []struct {
		name  string
		input string
		want  int
	}{
		{name: "cancel", input: "0\n", want: 1},
		{name: "confirm", input: "1\n1\n0\n", want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			in := strings.NewReader(tc.input)
			scanner := bufio.NewScanner(in)
			var out, errOut bytes.Buffer
			menuMaintenanceRepairTask(context.Background(), scanner, Options{In: in, Out: &out, Err: &errOut, TTY: true}, config{root: root, lang: "en"}, false)
			if len(calls) != tc.want {
				t.Fatalf("dispatch calls=%d want %d: %#v out=%q", len(calls), tc.want, calls, out.String())
			}
			for _, args := range calls[1:] {
				if containsArg(args, "--dry-run") {
					t.Fatalf("apply used dry-run args: %v", args)
				}
			}
		})
	}
}
