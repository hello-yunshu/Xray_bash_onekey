package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/doctor"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuDoctorOverallNeverTurnsUnknownOrSkippedIntoHealthy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report doctor.Report
		key    string
		tone   menuTone
	}{
		{"all pass", doctor.Report{Summary: doctor.Summary{OK: 3}}, "menu.doctor.overallHealthy", menuToneHealthy},
		{"skip only", doctor.Report{Summary: doctor.Summary{OK: 1, Skip: 2}}, "menu.doctor.overallPartial", menuToneWarning},
		{"warn", doctor.Report{Summary: doctor.Summary{OK: 1, Warn: 1, Skip: 4}}, "menu.doctor.overallWarning", menuToneWarning},
		{"unknown", doctor.Report{Summary: doctor.Summary{OK: 1, Unknown: 1, Warn: 1}}, "menu.doctor.overallUnknown", menuToneWarning},
		{"fail wins", doctor.Report{Summary: doctor.Summary{OK: 1, Fail: 1, Unknown: 1, Warn: 1}}, "menu.doctor.overallFailed", menuToneError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, tone := menuDoctorOverall(tc.report)
			if key != tc.key || tone != tc.tone {
				t.Fatalf("overall = %s/%d, want %s/%d", key, tone, tc.key, tc.tone)
			}
		})
	}
}

func TestMenuDoctorSummaryPrioritizesIssuesAndBoundsFirstScreen(t *testing.T) {
	report := doctor.Report{
		Checks: []doctor.Check{
			{ID: "layout", Status: doctor.StatusFail, Message: "managed layout is missing", Suggestion: "run idleleo repair --dry-run to preview the reversible fix"},
			{ID: "backup", Status: doctor.StatusWarn, Message: "no backup is available", Suggestion: "run idleleo backup create"},
			{ID: "geodata", Status: doctor.StatusWarn, Message: "geo assets are missing"},
			{ID: "lock", Status: doctor.StatusWarn, Message: "an update lock is currently held"},
			{ID: "certificate", Status: doctor.StatusSkip, Message: "no managed certificate to check"},
		},
		Summary:       doctor.Summary{Fail: 1, Warn: 3, Skip: 1},
		EvidenceLevel: doctor.EvidenceFileAndService,
	}
	cfg := config{lang: "zh"}
	page := menuDoctorSummaryPage(cfg, report, menuTerminalCaps{Columns: 80, Rows: 40})
	flat := menuComparableText(strings.Join(func() []string {
		var out []string
		for _, row := range page.Summary {
			out = append(out, row.Text)
		}
		return out
	}(), "\n"))
	for _, want := range []string{
		i18n.T("zh", "menu.doctor.overallFailed"),
		i18n.T("zh", "menu.doctor.area.layout"),
		i18n.T("zh", "menu.doctor.area.backup"),
		i18n.T("zh", "menu.doctor.area.geodata"),
		i18n.T("zh", "menu.doctor.moreIssues", 1),
		i18n.T("zh", "menu.doctor.nextStep", i18n.T("zh", "menu.doctor.repairPath")),
	} {
		if !strings.Contains(flat, menuComparableText(want)) {
			t.Errorf("summary missing %q:\n%s", want, flat)
		}
	}
	if strings.Contains(flat, i18n.T("zh", "menu.doctor.area.lock")) {
		t.Fatalf("summary showed more than three issue cards: %s", flat)
	}
	rendered := renderMenuPageForTest(t, page, "zh")
	for _, want := range []string{i18n.T("zh", "menu.doctor.allChecks"), i18n.T("zh", "menu.doctor.recheck")} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered result actions missing %q:\n%s", want, rendered)
		}
	}
}

func TestMenuDoctorCompactSummaryKeepsTitleAndActionsVisible(t *testing.T) {
	report := doctor.Report{
		Checks: []doctor.Check{
			{ID: "layout", Status: doctor.StatusFail, Message: "managed layout is missing", Suggestion: "run idleleo repair --dry-run to preview the reversible fix"},
			{ID: "metadata", Status: doctor.StatusFail, Message: "manager metadata is not readable"},
			{ID: "runtime-config", Status: doctor.StatusFail, Message: "runtime config is missing"},
			{ID: "backup", Status: doctor.StatusWarn, Message: "no backup is available"},
		},
		Summary:       doctor.Summary{Fail: 3, Warn: 1},
		EvidenceLevel: doctor.EvidenceFileAndService,
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		page := menuDoctorSummaryPage(config{lang: lang}, report, menuTerminalCaps{Columns: 40, Rows: 24})
		page = menuResultPage(config{lang: lang}, page, []menuResultOption{
			{Key: "1", LabelKey: "menu.doctor.allChecks"},
			{Key: "2", LabelKey: "menu.doctor.recheck"},
			{Key: "B", LabelKey: "menu.doctor.createBackup"},
		})
		page.Footer = []menuRow{{Text: "0  " + i18n.T(lang, "menu.back")}}
		rows := pageRowsForCaps(page, menuTerminalCaps{Columns: 40, Rows: 23}, false)
		if len(rows) > 23 {
			t.Errorf("%s compact doctor summary needs %d rows, want <=23", lang, len(rows))
		}
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 23}, page)
		text := menuComparableText(out.String())
		for _, want := range []string{
			i18n.T(lang, "menu.doctor.title"),
			i18n.T(lang, "menu.doctor.overallFailed"),
			i18n.T(lang, "menu.doctor.area.layout"),
			i18n.T(lang, "menu.doctor.allChecks"),
			i18n.T(lang, "menu.doctor.recheck"),
		} {
			if !strings.Contains(text, menuComparableText(want)) {
				t.Errorf("%s compact summary missing %q:\n%s", lang, want, out.String())
			}
		}
	}
}

func TestMenuDoctorCheckIndexPrioritizesFailuresAndKeepsEveryCheckReachable(t *testing.T) {
	checks := make([]doctor.Check, 0, 9)
	for i := 0; i < 5; i++ {
		checks = append(checks, doctor.Check{ID: "disk", Status: doctor.StatusOK, Message: "ok"})
	}
	checks = append(checks,
		doctor.Check{ID: "client-probe", Status: doctor.StatusFail, Message: "client failed"},
		doctor.Check{ID: "backup", Status: doctor.StatusWarn, Message: "no backup"},
		doctor.Check{ID: "certificate", Status: doctor.StatusSkip, Message: "not applicable"},
		doctor.Check{ID: "nginx", Status: doctor.StatusUnknown, Message: "unknown"},
	)
	report := doctor.Report{Checks: checks}
	ordered := menuDoctorOrderedChecks(report)
	if ordered[0].ID != "client-probe" || ordered[1].ID != "nginx" || ordered[2].ID != "backup" {
		t.Fatalf("issues were not ranked fail/unknown/warn first: %+v", ordered[:3])
	}
	page, actions, pages := menuDoctorChecksPage(config{lang: "en"}, report, ordered, 0, menuTerminalCaps{Columns: 80, Rows: 24})
	if pages != 2 || len(page.Summary) > 8 {
		t.Fatalf("index pages=%d summary rows=%d, want 2 compact pages", pages, len(page.Summary))
	}
	if len(actions) == 0 {
		t.Fatal("check index has no actions")
	}
	var rendered bytes.Buffer
	renderTerminalMenuPage(&rendered, menuTerminalCaps{Columns: 80, Rows: 24}, menuResultPage(config{lang: "en"}, page, actions))
	text := menuComparableText(rendered.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.doctor.area.client-probe"))) ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.maintenance.archive.nextPage"))) {
		t.Fatalf("first index page lacks failure or pagination: %s", rendered.String())
	}
	if strings.Count(text, i18n.T("en", "menu.doctor.allTitle")) > 1 {
		t.Fatalf("numbered rows were duplicated by an extra open-details action: %s", rendered.String())
	}
}

func TestMenuDoctorCheckDetailAndLimitationsKeepFullEvidence(t *testing.T) {
	check := doctor.Check{
		ID: "client-probe", Status: doctor.StatusFail,
		Message:    "a real client could not complete the request",
		Detail:     "Xray 26.11.9\nReading config\nFailed to start: invalid privateKey at line 42",
		Cause:      "the tunnel, the credential or the origin is not usable",
		Suggestion: "inspect the detail; this check never writes",
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		detail := menuDoctorCheckDetailPage(config{lang: lang}, check, doctor.EvidenceFileAndService)
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 100, Rows: 60}, detail)
		text := menuComparableText(out.String())
		for _, want := range []string{
			i18n.T(lang, "menu.doctor.status.fail"),
			i18n.T(lang, "menu.doctor.area.client-probe"),
			"Failed to start: invalid privateKey at line 42",
			"the tunnel, the credential or the origin is not usable",
			i18n.T(lang, "cli.doctor.suggestion.inspectDetail"),
			"client-probe",
		} {
			if !strings.Contains(text, menuComparableText(want)) {
				t.Errorf("%s check detail missing %q:\n%s", lang, want, out.String())
			}
		}
		if strings.Contains(out.String(), "menu.doctor.") {
			t.Errorf("%s detail leaked a catalog key: %s", lang, out.String())
		}
	}

	report := doctor.Report{Limitations: []string{"a TCP connect or TLS handshake through a Reality inbound is not a user session; only --client-probe proves one"}}
	page := menuPage{Summary: []menuRow{{Text: i18n.T("zh", "menu.doctor.limitation", localizedDoctorLimitation("zh", report.Limitations[0]))}}}
	var out bytes.Buffer
	renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 100, Rows: 40}, page)
	if !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("zh", "cli.doctor.limitation.realityProbe"))) {
		t.Fatalf("limitations help lost the original report limitation: %s", out.String())
	}
}

func TestMenuDoctorCheckTaskPaginationOpensCorrectCheckAndHelp(t *testing.T) {
	checks := make([]doctor.Check, 0, 11)
	for i := 0; i < 8; i++ {
		checks = append(checks, doctor.Check{ID: "disk", Status: doctor.StatusFail, Message: "ordered failure"})
	}
	checks = append(checks, doctor.Check{ID: "client-probe", Status: doctor.StatusFail, Message: "ninth ordered failure", Detail: "unique-tail-error"})
	checks = append(checks, doctor.Check{ID: "backup", Status: doctor.StatusOK, Message: "ok"})
	checks = append(checks, doctor.Check{ID: "lock", Status: doctor.StatusOK, Message: "ok"})
	report := doctor.Report{Checks: checks, Limitations: []string{"only --client-probe proves a user session"}}
	input := strings.NewReader("N\n1\n0\n?\n0\n0\n")
	scanner := bufio.NewScanner(input)
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	t.Setenv("COLUMNS", "80")
	t.Setenv("LINES", "40")
	menuDoctorChecksTask(t.Context(), scanner, opts, config{lang: "en"}, report)
	text := menuComparableText(out.String())
	if !strings.Contains(text, "unique-tail-error") {
		t.Fatalf("page 2 item 1 did not open the failed absolute check:\n%s", out.String())
	}
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.doctor.limitations"))) {
		t.Fatalf("help limitations page did not open:\n%s", out.String())
	}
}

func TestMenuDoctorTaskUsesRealReportAndReturnsFromAllChecks(t *testing.T) {
	root := t.TempDir()
	t.Setenv("LINES", "40")
	t.Setenv("COLUMNS", "100")
	input := strings.NewReader("1\n0\n2\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: false}
	menuDoctorTask(t.Context(), bufio.NewScanner(input), opts, config{root: root, lang: "zh"})
	text := menuComparableText(out.String())
	for _, want := range []string{
		i18n.T("zh", "menu.doctor.title"),
		i18n.T("zh", "menu.doctor.overallFailed"),
		i18n.T("zh", "menu.doctor.allChecks"),
		i18n.T("zh", "menu.doctor.area.layout"),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Errorf("real doctor menu missing %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(text, "summary: pass=") || strings.Contains(text, "[FAIL] layout") {
		t.Fatalf("menu leaked the raw CLI doctor report instead of the structured page: %s", out.String())
	}
}

func TestMenuDoctorBackupActionCancelWritesNothing(t *testing.T) {
	root := t.TempDir()
	backupDir := filepath.Join(root, "etc/idleleo/backup")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	input := strings.NewReader("B\n0\n0\n")
	var out, errOut bytes.Buffer
	menuDoctorTask(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &errOut}, config{root: root, lang: "zh"})
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("cancelled backup created files: %v", entries)
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("zh", "menu.confirm.backup"))) {
		t.Fatalf("B did not open the existing backup confirmation:\n%s", out.String())
	}
}

func TestMenuBackupCancelKeepsTaskTitleAndWaitsForReturn(t *testing.T) {
	root := t.TempDir()
	backupDir := filepath.Join(root, "etc/idleleo/backup")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	input, writer := io.Pipe()
	scanner := bufio.NewScanner(input)
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	done := make(chan struct{})
	go func() {
		menuBackupCreate(t.Context(), scanner, opts, config{root: root, lang: "zh"})
		close(done)
	}()
	if _, err := fmt.Fprintln(writer, "0"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		t.Fatal("backup cancel returned without waiting for the explicit cancellation page return")
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := fmt.Fprintln(writer, "0"); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("backup cancellation page did not return after 0")
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("cancel wrote backup files: entries=%v err=%v", entries, err)
	}
	text := menuComparableText(out.String())
	for _, want := range []string{
		i18n.T("zh", "menu.action.backupCreate"),
		i18n.T("zh", "menu.confirm.backup"),
		i18n.T("zh", "menu.cancelled"),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("backup cancel frame missing %q:\n%s", want, out.String())
		}
	}
}

func TestMenuDoctorBackFromAllChecksReusesReportAndRecheckRefreshes(t *testing.T) {
	original := menuDoctorLoadReport
	t.Cleanup(func() { menuDoctorLoadReport = original })
	loads := 0
	menuDoctorLoadReport = func(context.Context, Options, config) (doctor.Report, error) {
		loads++
		return doctor.Report{Checks: []doctor.Check{{
			ID: "layout", Status: doctor.StatusFail, Message: "managed layout is missing",
		}}, Summary: doctor.Summary{Fail: 1}, EvidenceLevel: doctor.EvidenceFileAndService}, nil
	}
	input := strings.NewReader("1\n0\n2\n0\n")
	var out, errOut bytes.Buffer
	menuDoctorTask(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &errOut}, config{lang: "zh"})
	if loads != 2 {
		t.Fatalf("doctor report loads=%d, want initial+explicit recheck=2", loads)
	}
	text := menuComparableText(out.String())
	if count := strings.Count(text, menuComparableText(i18n.T("zh", "menu.doctor.allTitle"))); count == 0 {
		t.Fatalf("all-checks page was not rendered:\n%s", out.String())
	}
}

func TestMenuHomeDOpensStructuredDoctorPage(t *testing.T) {
	root := t.TempDir()
	t.Setenv("LINES", "40")
	t.Setenv("COLUMNS", "100")
	input := strings.NewReader("d\n0\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	code := menu(t.Context(), opts, config{root: root, lang: "zh"})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%s", code, errOut.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("zh", "menu.doctor.overallFailed"))) {
		t.Fatalf("home D did not open structured doctor summary:\n%s", out.String())
	}
	if strings.Contains(text, "summary: pass=") {
		t.Fatalf("home D still printed the raw CLI report:\n%s", out.String())
	}
}

func TestMenuDoctorExpandedMessageCoverageAndServiceFormat(t *testing.T) {
	for _, identity := range []doctorMessageIdentity{
		{id: "geodata", message: "geo assets are missing"},
		{id: "lock", message: "an update lock is currently held"},
		{id: "services", message: "unit state is unavailable"},
		{id: "permissions", message: "private key is world-accessible"},
	} {
		if _, ok := doctorCheckMessageKeys[identity]; !ok {
			t.Fatalf("missing stable message mapping: %+v", identity)
		}
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if got := localizedDoctorCheckMessage(lang, identity.id, identity.message); got == identity.message && lang != "en" {
				t.Errorf("%s dynamic message remained English: %+v", lang, identity)
			}
		}
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		got := localizedDoctorCheckMessage(lang, "services", "xray unit is not active")
		if got == "xray unit is not active" && lang != "en" {
			t.Errorf("%s inactive-unit message was not formatted/localized: %q", lang, got)
		}
		if strings.Contains(got, "%!") || !strings.Contains(got, "xray") {
			t.Errorf("%s inactive-unit format lost unit or fmt contract: %q", lang, got)
		}
	}
}

func TestMenuDoctorCatalogAndAreaCoverage(t *testing.T) {
	ids := []string{"root", "layout", "metadata", "runtime-config", "validator", "permissions",
		"service-access", "certificate", "nginx", "connectivity", "services", "backup", "disk",
		"lock", "geodata", "client-probe", "relay-config", "relay-probe"}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, id := range ids {
			key := "menu.doctor.area." + id
			if got := i18n.T(lang, key); got == key || strings.TrimSpace(got) == "" {
				t.Errorf("%s missing area translation %s", lang, key)
			}
		}
		for _, status := range []string{"ok", "warn", "fail", "unknown", "skip"} {
			key := "menu.doctor.status." + status
			if got := i18n.T(lang, key); got == key {
				t.Errorf("%s missing status translation %s", lang, key)
			}
		}
	}
}

func renderMenuPageForTest(t *testing.T, page menuPage, lang string) string {
	t.Helper()
	page = menuResultPage(config{lang: lang}, page, []menuResultOption{
		{Key: "1", LabelKey: "menu.doctor.allChecks"},
		{Key: "2", LabelKey: "menu.doctor.recheck"},
	})
	var out bytes.Buffer
	renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 80, Rows: 40}, page)
	return out.String()
}
