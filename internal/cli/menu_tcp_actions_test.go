package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/tcpcfg"
)

type fakeMenuTCPActions struct {
	plan        tcpcfg.Plan
	planErr     error
	result      tcpcfg.Result
	applyErr    error
	rollbackErr error
	plans       int
	applies     int
	rollbacks   int
	profile     string
}

func (f *fakeMenuTCPActions) Plan(profile string) (tcpcfg.Plan, error) {
	f.plans++
	f.profile = profile
	return f.plan, f.planErr
}

func (f *fakeMenuTCPActions) Apply(profile string) (tcpcfg.Result, error) {
	f.applies++
	f.profile = profile
	return f.result, f.applyErr
}

func (f *fakeMenuTCPActions) Rollback() (tcpcfg.Result, error) {
	f.rollbacks++
	return f.result, f.rollbackErr
}

func testMenuTCPPlan() tcpcfg.Plan {
	return tcpcfg.Plan{
		Profile:           tcpcfg.ProfileBBRFQ,
		Supported:         true,
		KernelSupportsBBR: true,
		Keys: []tcpcfg.KeyChange{
			{Key: menuTCPQDiscKey, Old: "fq", New: "fq"},
			{Key: menuTCPCongestionKey, Old: "cubic", New: "bbr"},
		},
		FilePath:   "/private/host/etc/sysctl.d/90-idleleo-tcp.conf",
		StatePath:  "/private/host/var/lib/idleleo/tcp/state.json",
		FileAction: "update",
		Noop:       false,
		Impact:     []string{"writes only /private/host/etc/sysctl.d/90-idleleo-tcp.conf"},
	}
}

func runMenuTCPActionForTest(t *testing.T, input string, selected menuChoice, fake *fakeMenuTCPActions) (string, string, bool) {
	t.Helper()
	oldFactory := menuTCPActionManager
	menuTCPActionManager = func(config) (menuTCPActionService, error) { return fake, nil }
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() {
		menuTCPActionManager = oldFactory
		menuSessionLang = oldLang
	})
	cfg := config{root: t.TempDir(), lang: "en"}
	var out, errOut bytes.Buffer
	opts := Options{In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true}
	handled := runMenuTCPStatusTask(context.Background(), bufio.NewScanner(strings.NewReader(input)), opts, cfg, selected)
	return out.String(), errOut.String(), handled
}

func TestMenuTCPPreviewShowsChangesWithoutRawPathsOrWrite(t *testing.T) {
	fake := &fakeMenuTCPActions{plan: testMenuTCPPlan()}
	out, errOut, handled := runMenuTCPActionForTest(t, "0\n", menuChoice{ID: "tcp-plan", key: "menu.action.tcpPlan", cmd: "tcp plan", mode: "tcp-plan"}, fake)
	if !handled {
		t.Fatal("tcp plan route was not handled by the product page")
	}
	if fake.plans != 1 || fake.applies != 0 || fake.rollbacks != 0 {
		t.Fatalf("plan/apply/rollback calls = %d/%d/%d", fake.plans, fake.applies, fake.rollbacks)
	}
	if errOut != "" {
		t.Fatalf("unexpected stderr: %q", errOut)
	}
	for _, want := range []string{i18n.T("en", "menu.action.tcpPlan"), "cubic", "bbr", "fq"} {
		if !strings.Contains(out, want) {
			t.Errorf("preview omitted %q: %q", want, out)
		}
	}
	for _, leaked := range []string{"/private/host", "90-idleleo-tcp.conf", "state.json", "profile: bbr-fq", "menu.tcp."} {
		if strings.Contains(out, leaked) {
			t.Errorf("preview exposed raw field/path or unresolved key %q", leaked)
		}
	}
}

func TestMenuTCPPreviewRecheckCallsPlanAgain(t *testing.T) {
	fake := &fakeMenuTCPActions{plan: testMenuTCPPlan()}
	runMenuTCPActionForTest(t, "r\n0\n", menuChoice{ID: "tcp-plan", key: "menu.action.tcpPlan", cmd: "tcp plan", mode: "tcp-plan"}, fake)
	if fake.plans != 2 || fake.applies != 0 {
		t.Fatalf("recheck plans=%d applies=%d, want 2/0", fake.plans, fake.applies)
	}
}

func TestMenuTCPPreviewBlockedDoesNotOfferOrExecuteApply(t *testing.T) {
	plan := testMenuTCPPlan()
	plan.Conflicts = []string{"/private/host/99-operator.conf sets a value"}
	fake := &fakeMenuTCPActions{plan: plan}
	out, _, handled := runMenuTCPActionForTest(t, "A\n0\n", menuChoice{ID: "tcp-plan", key: "menu.action.tcpPlan", cmd: "tcp plan", mode: "tcp-plan"}, fake)
	if !handled {
		t.Fatal("blocked preview route was not handled")
	}
	if fake.applies != 0 {
		t.Fatal("blocked plan executed Apply")
	}
	if !strings.Contains(menuComparableText(out), menuComparableText(i18n.T("en", "menu.tcp.plan.blocked"))) || strings.Contains(out, "/private/host") {
		t.Fatalf("blocked state or redaction missing: %q", out)
	}
}

func TestMenuTCPApplyEntryWithBlockedPlanDoesNotConfirmOrApply(t *testing.T) {
	plan := testMenuTCPPlan()
	plan.KernelSupportsBBR = false
	fake := &fakeMenuTCPActions{plan: plan}
	out, _, _ := runMenuTCPActionForTest(t, "1\n0\n", menuChoice{ID: "tcp-apply", key: "menu.action.tcpApply", cmd: "tcp apply", mode: "tcp-confirm"}, fake)
	if fake.applies != 0 {
		t.Fatal("direct apply entry executed despite blocked plan")
	}
	if strings.Contains(menuComparableText(out), menuComparableText(i18n.T("en", "menu.tcp.plan.confirmImpact"))) {
		t.Fatalf("blocked direct apply still showed the confirmation: %q", out)
	}
}

func TestMenuTCPSixLanguagePagesFit40x24(t *testing.T) {
	selected := menuChoice{ID: "tcp-apply", key: "menu.action.tcpApply", cmd: "tcp apply", mode: "tcp-confirm"}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		cfg := config{lang: lang}
		plan := testMenuTCPPlan()
		rows := []menuRow{{Text: i18n.T(lang, "menu.tcp.plan.confirmImpact"), Wrap: true, Card: true}}
		rows = append(rows, menuTCPPlanRows(lang, plan, false)...)
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.confirm.defaultNo"), Wrap: true, Card: true})
		page := menuMaintenanceConfirmPage(cfg, selected.key, rows)
		page.Prompt = i18n.T(lang, "menu.confirm.heading")
		caps := menuTerminalCaps{Columns: 40, Rows: 24}
		if got := len(pageRowsForCaps(page, caps, false)); got > 24 {
			t.Errorf("%s confirmation needs %d rows at 40x24", lang, got)
		}
	}
}

func TestMenuTCPRecoveryResultPaginatesAt40x24(t *testing.T) {
	selected := menuChoice{ID: "tcp-rollback", key: "menu.action.tcpRollback", cmd: "tcp rollback", mode: "tcp-confirm"}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		page := menuPage{
			Title:      i18n.T(lang, selected.key),
			Breadcrumb: i18n.T(lang, "menu.ia.tcp"),
			Summary:    []menuRow{{Text: i18n.T(lang, "menu.tcp.result.recovery"), Tone: menuToneError, Wrap: true, Card: true}},
		}
		caps := menuTerminalCaps{Columns: 40, Rows: 23}
		build := func(summary []menuRow, index, count int) menuPage {
			p := page
			p.Summary = menuResultWithPageStatus(lang, summary, index, count)
			p.Footer = menuResultPagerFooter(lang, "menu.back", index, count, caps)
			p.Prompt = i18n.T(lang, "menu.prompt")
			return p
		}
		pages := menuPaginateResultRowsWithOptions(page.Summary, caps, build, true)
		if len(pages) == 0 {
			t.Fatalf("%s produced no result pages", lang)
		}
		for i, rows := range pages {
			if got := len(pageRowsForCaps(build(rows, i, len(pages)), caps, false)); got > caps.Rows {
				t.Errorf("%s page %d needs %d rows, limit %d", lang, i+1, got, caps.Rows)
			}
		}
	}
}

func TestMenuTCPApplyCancelAndConfirmUseTransactionService(t *testing.T) {
	selected := menuChoice{ID: "tcp-apply", key: "menu.action.tcpApply", cmd: "tcp apply", mode: "tcp-confirm"}
	fake := &fakeMenuTCPActions{plan: testMenuTCPPlan()}
	out, _, handled := runMenuTCPActionForTest(t, "0\n", selected, fake)
	if !handled || fake.plans != 1 || fake.applies != 0 {
		t.Fatalf("cancel handled=%v plans=%d applies=%d", handled, fake.plans, fake.applies)
	}
	if !strings.Contains(out, i18n.T("en", "menu.cancelled")) {
		t.Fatalf("cancel state missing: %q", out)
	}

	fake = &fakeMenuTCPActions{plan: testMenuTCPPlan(), result: tcpcfg.Result{Changed: true, Applied: []tcpcfg.KeyChange{{Key: menuTCPCongestionKey, Old: "cubic", New: "bbr"}}}}
	out, _, handled = runMenuTCPActionForTest(t, "1\n0\n", selected, fake)
	if !handled || fake.applies != 1 || fake.profile != tcpcfg.ProfileBBRFQ {
		t.Fatalf("confirmed apply handled=%v applies=%d profile=%q", handled, fake.applies, fake.profile)
	}
	if !strings.Contains(out, i18n.T("en", "menu.tcp.result.applied")) || strings.Contains(out, "message: profile applied") {
		t.Fatalf("committed result was not productized: %q", out)
	}
}

func TestMenuTCPApplyDriftDoesNotClaimNoChangesOrLeakPath(t *testing.T) {
	fake := &fakeMenuTCPActions{
		plan:     testMenuTCPPlan(),
		result:   tcpcfg.Result{StatePath: "/private/host/state.json"},
		applyErr: store.New(store.KindDrift, "refusing /private/host file changed", nil),
	}
	out, _, _ := runMenuTCPActionForTest(t, "1\n0\n", menuChoice{ID: "tcp-apply", key: "menu.action.tcpApply", cmd: "tcp apply", mode: "tcp-confirm"}, fake)
	if !strings.Contains(menuComparableText(out), menuComparableText(i18n.T("en", "menu.tcp.result.drift"))) {
		t.Fatalf("drift guidance missing: %q", out)
	}
	for _, forbidden := range []string{"/private/host", "no changes were made", "menu.backup.result.failed"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("unsafe/misleading drift output contains %q: %q", forbidden, out)
		}
	}
}

func TestMenuTCPpostJournalPermissionFailureUsesRecoveryState(t *testing.T) {
	fake := &fakeMenuTCPActions{
		plan:     testMenuTCPPlan(),
		result:   tcpcfg.Result{RecoveryUnverified: true},
		applyErr: store.New(store.KindPermission, "permission denied after journal write", nil),
	}
	out, _, _ := runMenuTCPActionForTest(t, "1\n0\n", menuChoice{ID: "tcp-apply", key: "menu.action.tcpApply", cmd: "tcp apply", mode: "tcp-confirm"}, fake)
	if !strings.Contains(menuComparableText(out), menuComparableText(i18n.T("en", "menu.tcp.result.recovery"))) {
		t.Fatalf("post-journal permission failure hid recovery warning: %q", out)
	}
	if strings.Contains(menuComparableText(out), menuComparableText(i18n.T("en", "menu.tcp.result.permission"))) {
		t.Fatalf("post-journal failure was reduced to preflight permission guidance: %q", out)
	}
}

func TestMenuTCPRollbackWithoutJournalIsNoopAndFailureIsNotSuccess(t *testing.T) {
	selected := menuChoice{ID: "tcp-rollback", key: "menu.action.tcpRollback", cmd: "tcp rollback", mode: "tcp-confirm"}
	fake := &fakeMenuTCPActions{result: tcpcfg.Result{Noop: true}}
	out, _, _ := runMenuTCPActionForTest(t, "1\n0\n", selected, fake)
	if fake.rollbacks != 1 || !strings.Contains(menuComparableText(out), menuComparableText(i18n.T("en", "menu.tcp.result.rollbackNone"))) {
		t.Fatalf("empty rollback was not truthful: calls=%d out=%q", fake.rollbacks, out)
	}

	fake = &fakeMenuTCPActions{result: tcpcfg.Result{}, rollbackErr: errors.New("/private/host rollback failed")}
	out, _, _ = runMenuTCPActionForTest(t, "1\n0\n", selected, fake)
	if !strings.Contains(menuComparableText(out), menuComparableText(i18n.T("en", "menu.tcp.result.recovery"))) || strings.Contains(out, "/private/host") {
		t.Fatalf("failed rollback leaked path or omitted recovery state: %q", out)
	}
}
func TestMenuTCPStatusPlanActionUsesExistingPlanFlow(t *testing.T) {
	oldStatus := menuTCPStatus
	oldFactory := menuTCPActionManager
	t.Cleanup(func() {
		menuTCPStatus = oldStatus
		menuTCPActionManager = oldFactory
	})
	menuTCPStatus = func(config) (tcpcfg.Status, error) {
		return tcpcfg.Status{Supported: true, Current: map[string]string{}}, nil
	}
	fake := &fakeMenuTCPActions{plan: testMenuTCPPlan()}
	menuTCPActionManager = func(config) (menuTCPActionService, error) { return fake, nil }
	in := strings.NewReader("P\n0\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	selected := menuChoice{ID: "tcp-status", key: "menu.action.tcpStatus", cmd: "tcp status", mode: "tcp-status"}
	runMenuTCPStatusTask(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, selected)
	if fake.plans != 1 || fake.applies != 0 || fake.rollbacks != 0 {
		t.Fatalf("plan/apply/rollback=%d/%d/%d, want 1/0/0", fake.plans, fake.applies, fake.rollbacks)
	}
	if strings.Contains(out.String(), "menu.action.tcpPlan") {
		t.Fatalf("unresolved action label: %s", out.String())
	}
}
