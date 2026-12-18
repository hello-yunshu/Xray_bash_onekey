package cli

import (
	"bufio"

	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/doctor"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// TestMenuConfigEditShowsFieldContextAndCancelBeforeDispatch covers the
// "common transport and domain editing" entry: the task must name the object it
// will edit, offer only the fields the topology uses, and let a cancel leave the
// sandbox byte-identical.
func TestMenuConfigEditShowsFieldContextAndCancelBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		language string
		choice   string
	}{
		{language: "en", choice: "5"}, // 1 Nodes and sharing -> 5 transport/domain
		{language: "zh", choice: "5"},
	} {
		root := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"xhttp","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
		before := snapshot(t, root)
		var out, errOut bytes.Buffer
		input := "1\n" + tc.choice + "\n1\n0\n0\n"
		code := Run(context.Background(), []string{"--root", root, "--lang", tc.language}, Options{
			In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 {
			t.Fatalf("%s: menu rc=%d stderr=%q", tc.language, code, errOut.String())
		}
		text := menuComparableText(out.String())
		for _, want := range []string{
			i18n.T(tc.language, "menu.action.editConfig"),
			i18n.T(tc.language, "menu.edit.impact"),
			i18n.T(tc.language, "menu.edit.field.serverName"),
		} {
			if !strings.Contains(text, menuComparableText(want)) {
				t.Errorf("%s: config edit task omitted %q: %q", tc.language, want, out.String())
			}
		}
		// A Reality node has no X.509 domain to edit; the domain entry is the
		// camouflage SNI, so the TLS domain prompt must never be offered. The
		// label alone is not enough to test this: the localised SNI label can
		// legitimately contain the word "domain".
		reality := menuDailyData{
			Transport: menuDataValue[string]{State: menuDataKnown, Value: "xhttp"},
			TLS:       menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
		}
		var sawServerName bool
		for _, offered := range menuConfigEditFields(reality) {
			if offered.Flag == "--domain" || offered.Prompt == "menu.edit.domainPrompt" {
				t.Errorf("%s: Reality topology offered the plain TLS domain field: %#v", tc.language, offered)
			}
			if offered.Key == "domain" {
				sawServerName = offered.Flag == "--server-names" && offered.LabelKey == "menu.edit.field.serverName"
			}
		}
		if !sawServerName {
			t.Errorf("%s: Reality topology did not offer the camouflage SNI field", tc.language)
		}
		if !strings.Contains(text, menuComparableText(i18n.T(tc.language, "menu.cancelled"))) {
			t.Errorf("%s: cancel did not report that nothing was written: %q", tc.language, out.String())
		}
		if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
			t.Fatalf("%s: cancelled transport/domain edit wrote to the sandbox", tc.language)
		}
	}
}

func TestMenuConfigEditHidesUnsupportedBalanceTransports(t *testing.T) {
	for _, role := range []string{"primary", "secondary"} {
		data := menuDailyData{
			TLS:         menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
			Transport:   menuDataValue[string]{State: menuDataKnown, Value: "raw"},
			BalanceRole: role,
		}
		fields := menuConfigEditFields(data)
		if len(fields) != 1 || fields[0].Key != "domain" || fields[0].Flag != "--server-names" {
			t.Fatalf("%s balance must offer only Reality SNI editing, got %#v", role, fields)
		}
	}

	ordinary := menuDailyData{
		TLS:       menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
		Transport: menuDataValue[string]{State: menuDataKnown, Value: "xhttp"},
	}
	keys := map[string]bool{}
	for _, field := range menuConfigEditFields(ordinary) {
		keys[field.Key] = true
	}
	for _, want := range []string{"transport", "domain", "xhttp-path"} {
		if !keys[want] {
			t.Fatalf("ordinary Reality lost supported field %q: %#v", want, keys)
		}
	}
}

func TestMenuConfigEditGRPCServiceFieldAndArgs(t *testing.T) {
	for _, tc := range []struct {
		transport string
		want      bool
	}{
		{transport: "grpc", want: true},
		{transport: "multi", want: false},
		{transport: "ws", want: false},
		{transport: "xhttp", want: false},
	} {
		data := menuDailyData{Transport: menuDataValue[string]{State: menuDataKnown, Value: tc.transport}}
		found := false
		for _, field := range menuConfigEditFields(data) {
			if field.Key == "grpc-service" {
				found = true
				if field.Flag != "--grpc-service-name" || field.Prompt != "menu.edit.grpcServicePrompt" {
					t.Fatalf("%s field=%#v", tc.transport, field)
				}
				if got := menuConfigEditValidate(field, "en")("idleleo-grpc.internal"); got != "" {
					t.Fatalf("valid service rejected: %s", got)
				}
				for _, invalid := range []string{"", "a/b", "two words", "a?token=x", "a,b", strings.Repeat("a", 129)} {
					if got := menuConfigEditValidate(field, "en")(invalid); got == "" {
						t.Errorf("invalid service %q accepted", invalid)
					}
				}
				args := menuConfigEditArgs(config{}, field, "team.grpc-v1", true)
				if len(args) < 4 || args[0] != "config" || args[1] != "edit" || args[2] != "--grpc-service-name" || args[3] != "team.grpc-v1" {
					t.Fatalf("dry-run args=%q", args)
				}
			}
		}
		if found != tc.want {
			t.Errorf("transport %s grpc field found=%v want %v", tc.transport, found, tc.want)
		}
	}
}

// TestMenuConfigEditRejectsInvalidValueLocally keeps the validation in the menu
// layer: an unusable transport name must retry in place instead of dispatching a
// command that can only fail.
func TestMenuConfigEditRejectsInvalidValueLocally(t *testing.T) {
	root := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"xhttp","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("1\n5\n1\nnot-a-transport\nws\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), i18n.T("en", "menu.edit.transportInvalid")) {
		t.Fatalf("invalid transport was not rejected with the local message: stderr=%q", errOut.String())
	}
	if strings.Count(out.String(), i18n.T("en", "menu.edit.transportPrompt")) < 2 {
		t.Fatalf("invalid transport did not retry the same field: %q", out.String())
	}
}

// TestMenuMigrationLadderGatesStepsByJournalState asserts the ladder only offers
// the step the journal allows. A managed install without a staged plan cannot
// validate, activate or roll back.
func TestMenuMigrationLadderGatesStepsByJournalState(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n4\n1\n2\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	text := menuComparableText(out.String())
	for _, step := range []string{"menu.migrate.step.validate", "menu.migrate.step.activate", "menu.migrate.step.rollback"} {
		if !strings.Contains(text, menuComparableText(i18n.T("en", step))) {
			t.Fatalf("migration ladder omitted %q: %q", step, out.String())
		}
	}
	if got := strings.Count(text, menuComparableText(i18n.T("en", "menu.notApplicable"))); got < 3 {
		t.Fatalf("ladder offered steps that need a staged plan, blocked=%d: %q", got, out.String())
	}
	if !strings.Contains(errOut.String(), i18n.T("en", "menu.notApplicable")) {
		t.Fatalf("selecting a blocked step did not refuse it: stderr=%q", errOut.String())
	}
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.migrate.step.status"))) {
		t.Fatalf("read-only migration state is always reachable: %q", out.String())
	}
}

// TestMenuCertRenewPageSeparatesDueFromRenewal makes sure the renewal entry
// never presents a check as a completed renewal.
func TestMenuCertRenewPageSeparatesDueFromRenewal(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, key := range []string{
			"menu.certRenew.result.notDue",
			"menu.certRenew.result.dryRunNotRenewal",
			"menu.certRenew.result.ok",
			"menu.certRenew.result.skipped",
		} {
			if got := i18n.T(language, key); got == "" || got == key {
				t.Fatalf("%s: %s is not localized", language, key)
			}
		}
		due := i18n.T(language, "menu.certRenew.state.due", 3)
		if strings.Contains(due, "%!") || !strings.Contains(due, "3") {
			t.Fatalf("%s: renewal window message has a format mismatch: %q", language, due)
		}
	}
}

func TestMenuCertRenewResultRebuildsLanguageAfterDetails(t *testing.T) {
	oldDispatch := menuCertRenewDispatch
	oldLang := menuSessionLang
	t.Cleanup(func() { menuCertRenewDispatch = oldDispatch; menuSessionLang = oldLang })
	menuSessionLang = ""
	menuCertRenewDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		return 0, []byte(`{"results":[{"job":"cert-renew","result":"skipped","detail":"not due"}]}`), nil
	}
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	reader := strings.NewReader("1\n2\nl\n2\n0\n0\n")
	var out bytes.Buffer
	opts := Options{In: reader, Out: &out, Err: &out, TTY: true}
	menuCertRenewTask(context.Background(), bufio.NewScanner(reader), opts, config{root: root, lang: "zh"}, menuDailyData{})
	titleIndex := strings.LastIndex(out.String(), i18n.T("en", "menu.certRenew.title"))
	if titleIndex < 0 {
		t.Fatalf("no English result after details: %q", out.String())
	}
	returned := out.String()[titleIndex:]
	comparable := menuComparableText(returned)
	if !strings.Contains(comparable, menuComparableText(i18n.T("en", "menu.certRenew.result.skipped", "not due"))) {
		t.Fatalf("result after returning from details did not rebuild in English: %q", returned)
	}
	if strings.Contains(comparable, menuComparableText(i18n.T("zh", "menu.certRenew.result.skipped", "not due"))) {
		t.Fatalf("Chinese result row survived the English rebuild: %q", returned)
	}
}

// TestMenuMigrationRecoveryPrefersInstalledEntry keeps the ladder honest about
// the independent recovery binary: without it activation can only fail, so the
// lookup must find the installed copy inside a sandbox root.
func TestMenuMigrationRecoveryPrefersInstalledEntry(t *testing.T) {
	root := menuInstalledTestRoot(t)
	writeMenuDailyFixture(t, root, "opt/idleleo/recovery/idleleo-recover", []byte("#!/bin/sh\nexit 0\n"), 0o755)
	want := filepath.Join(root, "opt/idleleo/recovery/idleleo-recover")
	if got := menuMigrationRecovery(config{root: root}); got != want {
		t.Fatalf("recovery lookup = %q, want %q", got, want)
	}
	if got := menuMigrationRecovery(config{root: t.TempDir()}); got != "" {
		t.Fatalf("a root without a recovery entry must report none, got %q", got)
	}
}

// menuLegacyFixture seeds a Bash-managed root: the legacy config, the legacy
// script, the entry symlink and a runtime config the audit can classify. No
// manager metadata exists, so the menu shows the legacy home page.
func menuLegacyFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeMenuDailyFixture(t, root, "etc/idleleo/conf/install_config.json",
		[]byte(`{"tls":"Reality","port":443,"shell_version":"3.3.6","net":"raw","serverNames":"www.microsoft.com"}`), 0o600)
	writeMenuDailyFixture(t, root, "etc/idleleo/install.sh", []byte("#!/bin/bash\necho legacy\n"), 0o755)
	writeMenuDailyFixture(t, root, "etc/idleleo/conf/xray/config.json",
		[]byte(`{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-3333-4444-555555555555","email":"legacy-user"}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverNames":["www.microsoft.com"],"privateKey":"priv","shortIds":["abababab"]}}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`), 0o600)
	if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/idleleo/install.sh", filepath.Join(root, "usr/bin/idleleo")); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestMenuMigrationPrepareRefusesWithoutRecoveryEntry asserts the refusal is
// local, explicit and write-free: no journal, no snapshot, no metadata change.
func TestMenuMigrationPrepareRefusesWithoutRecoveryEntry(t *testing.T) {
	root := menuLegacyFixture(t)
	before := snapshot(t, root)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("m\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	text := menuComparableText(out.String())
	want := menuComparableText(i18n.T("en", "menu.migrate.prepare.noRecovery", menuInstalledRecoveryPath(config{root: root})))
	if !strings.Contains(text, want) {
		t.Fatalf("prepare did not name the missing recovery entry: %q", out.String())
	}
	if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused prepare wrote to the sandbox")
	}
}

// TestMenuHomeShowsStagedMigrationAsDualEntry makes the home page say that two
// entries exist while a prepared transaction has not been activated yet.
func TestMenuHomeShowsStagedMigrationAsDualEntry(t *testing.T) {
	root := menuInstalledTestRoot(t)
	journal := `{"schemaVersion":1,"state":"PREPARED","root":"/"}`
	writeMenuDailyFixture(t, root, "var/lib/idleleo/bridge/journal.json", []byte(journal), 0o600)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.home.dualEntryHint"))) {
		t.Fatalf("home did not flag the dual entry: %q", out.String())
	}
	if !strings.Contains(text, "PREPARED") {
		t.Fatalf("home did not name the staged bridge state: %q", out.String())
	}
}

// TestMenuHomeQuietAfterCommittedMigration keeps the banner off a settled host.
func TestMenuHomeQuietAfterCommittedMigration(t *testing.T) {
	root := menuInstalledTestRoot(t)
	journal := `{"schemaVersion":1,"state":"COMMITTED","root":"/"}`
	writeMenuDailyFixture(t, root, "var/lib/idleleo/bridge/journal.json", []byte(journal), 0o600)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	if strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.home.dualEntryHint"))) {
		t.Fatalf("a committed migration must not show the dual-entry banner: %q", out.String())
	}
}

// TestMenuMigrationRollbackExportsMetadataFirst proves the hand-back writes the
// metadata snapshot it is required to compare against, so the menu never trips
// the "--export is required" refusal.
func TestMenuMigrationRollbackExportsMetadataFirst(t *testing.T) {
	root := menuInstalledTestRoot(t)
	journal := `{"schemaVersion":1,"state":"COMMITTED","root":"/"}`
	writeMenuDailyFixture(t, root, "var/lib/idleleo/bridge/journal.json", []byte(journal), 0o600)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n4\n1\n4\n1\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	exportPath := menuMigrationExportPath(config{root: root})
	if fi, err := os.Stat(exportPath); err != nil || fi.Size() == 0 {
		t.Fatalf("rollback did not write %s: %v", exportPath, err)
	}
	if strings.Contains(out.String(), "--export is required") {
		t.Fatalf("rollback reached deactivate without an export document: %q", out.String())
	}
}

func TestMenuConfigEditResultSeparatesOutcomeFromValidation(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			cfg := config{lang: lang}
			field := menuConfigEditField{LabelKey: "menu.edit.field.grpcService"}
			page, _ := menuConfigEditResultPage(context.Background(), cfg, field, "team.grpc-v1", menuConfigEditReport{Changed: []string{"grpc-service-name"}}, true)
			text := menuRowsText(page.Summary)
			if !strings.Contains(text, i18n.T(lang, "menu.port.result.partialTitle")) {
				t.Fatalf("unverified result lacks partial outcome: %s", text)
			}
			for _, row := range page.Summary {
				if row.Text == i18n.T(lang, "menu.edit.result.committed") ||
					row.Text == "✓ "+i18n.T(lang, "menu.result.verify.config") {
					t.Fatalf("result repeats a standalone committed title/checklist row: %s", text)
				}
			}
			if !strings.Contains(text, i18n.T(lang, "menu.port.result.validated")) ||
				!strings.Contains(text, i18n.T(lang, "menu.result.verify.client")) {
				t.Fatalf("result lacks distinct validation/client rows: %s", text)
			}

			page, _ = menuConfigEditResultPage(context.Background(), cfg, field, "team.grpc-v1", menuConfigEditReport{RealityProbe: "ok: verified"}, true)
			text = menuRowsText(page.Summary)
			if !strings.Contains(text, i18n.T(lang, "menu.edit.result.completed")) {
				t.Fatalf("verified result lacks stable completion title: %s", text)
			}
			if strings.Contains(text, i18n.T(lang, "menu.port.result.partialTitle")) {
				t.Fatalf("verified result retains contradictory partial title: %s", text)
			}
			clientRows := 0
			for _, row := range page.Summary {
				if row.Text == "✓ "+i18n.T(lang, "menu.result.verify.client.ok") {
					clientRows++
				}
				if row.Text == i18n.T(lang, "menu.edit.result.clientOKTitle") {
					t.Fatalf("client conclusion duplicated in title: %s", text)
				}
			}
			if clientRows != 1 {
				t.Fatalf("verified result must have exactly one client-ok check row, got %d: %s", clientRows, text)
			}
		})
	}
}

func TestMenuConfigEditResultFitsNarrowLayoutInSixLanguages(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			cfg := config{lang: lang}
			field := menuConfigEditField{LabelKey: "menu.edit.field.grpcService"}
			for _, probe := range []string{"", "ok: verified"} {
				page, options := menuConfigEditResultPage(context.Background(), cfg, field, "team.grpc-v1", menuConfigEditReport{RealityProbe: probe}, true)
				page = menuResultPage(cfg, page, options)
				var out bytes.Buffer
				info := renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 23}, page)
				if info.NeedsScroll {
					t.Fatalf("result needs scrolling at 40x24: %+v", info)
				}
				text := menuComparableText(out.String())
				if strings.Contains(text, "menu.") {
					t.Fatalf("unresolved i18n key in result: %s", out.String())
				}
			}
		})
	}
}

func TestMenuConfigEditDoesNotClaimRestoreFromOldLinkProbe(t *testing.T) {
	cfg := config{lang: "en"}
	page, options := menuConfigEditResultPage(context.Background(), cfg,
		menuConfigEditField{LabelKey: "menu.transport"}, "ws",
		menuConfigEditReport{
			failureDetail:        "rollback failed",
			RealityRollbackProbe: "ok: old link still responds",
		}, false)
	for _, row := range page.Summary {
		if strings.Contains(row.Text, i18n.T(cfg.lang, "menu.edit.result.rolledBack")) ||
			strings.Contains(row.Text, i18n.T(cfg.lang, "menu.edit.result.uncommitted")) {
			t.Fatalf("incomplete restore was represented as safe: %q", row.Text)
		}
	}
	if len(options) != 1 || options[0].Key != "2" {
		t.Fatalf("expected diagnostic details only, got %+v", options)
	}
}

func TestMenuTaskCancelledDropsPreviewActionsAndDuplicatePrompt(t *testing.T) {
	input := strings.NewReader("0\n")
	var output bytes.Buffer
	opts := Options{In: input, Out: &output, Err: &output}
	menuRenderTaskCancelled(context.Background(), bufio.NewScanner(input), opts, config{lang: "en"}, func(config) menuPage {
		return menuPage{
			Title: "Change public entry port",
			Sections: []menuSection{{Rows: []menuRow{
				{Text: "1  Confirm change"},
			}}},
			Prompt: "Confirm",
		}
	}, "menu.result.return.nodes")

	if strings.Contains(output.String(), "Confirm") || strings.Count(output.String(), i18n.T("en", "menu.prompt")) != 1 {
		t.Fatalf("cancelled result retained preview actions or duplicated its prompt: %q", output.String())
	}
	if strings.Count(output.String(), i18n.T("en", "menu.cancelled")) != 1 || strings.Contains(output.String(), i18n.T("en", "menu.result.cancelBody")) {
		t.Fatalf("cancelled result repeated the unchanged-state message: %q", output.String())
	}
}

func TestMenuInputCancelKeepsTaskContextAndOneResultMessage(t *testing.T) {
	input := strings.NewReader("0\n")
	var output bytes.Buffer
	value, ok := menuReadInputPage(context.Background(), bufio.NewScanner(input), Options{In: input, Out: &output, Err: &output}, config{lang: "en"}, func(config) menuInputPage {
		return menuInputPage{Title: "Users", Breadcrumb: "Add a user", Prompt: "Enter the user name"}
	})
	if ok || value != "" {
		t.Fatalf("cancel continued into the mutation: value=%q ok=%v", value, ok)
	}
	text := menuComparableText(output.String())
	for _, want := range []string{"Users", "Add a user", i18n.T("en", "menu.cancelled")} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Errorf("cancel result lost %q context: %q", want, output.String())
		}
	}
	if strings.Contains(text, menuComparableText(i18n.T("en", "menu.result.cancelBody"))) {
		t.Fatalf("cancel result repeated the unchanged-state detail: %q", output.String())
	}
}

func TestPublicPortRollbackUnverifiedOffersDiagnosticsNotRetry(t *testing.T) {
	cfg := config{lang: "en"}
	result := menuPortResult{
		oldPort: "8443", newPort: "18443", state: "ROLLED_BACK",
		rollback: "requested", rollbackOK: false,
	}
	page, options, action := menuPublicPortResultPage(context.Background(), cfg, result)
	if !menuPublicPortRecoveryUnverified(result) {
		t.Fatal("ROLLED_BACK without verified probe must remain recovery-unverified")
	}
	if action != "doctor" {
		t.Fatalf("action=%s, want doctor before retry", action)
	}
	seenDoctor := false
	for _, option := range options {
		switch option.Key {
		case "D":
			seenDoctor = true
		case "1":
			t.Fatalf("unverified rollback offered retry: %+v", options)
		}
	}
	if !seenDoctor {
		t.Fatalf("diagnostic action missing: %+v", options)
	}
	var rendered bytes.Buffer
	renderTerminalMenuPage(&rendered, menuTerminalCaps{Columns: 80, Rows: 24}, menuResultPage(cfg, page, options))
	text := menuComparableText(rendered.String())
	for _, want := range []string{
		i18n.T("en", "menu.port.result.rollbackUnknown"),
		i18n.T("en", "menu.port.result.recoveryPending"),
		i18n.T("en", "menu.port.result.runDiagnostics"),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Errorf("unverified rollback page missing %q:\n%s", want, rendered.String())
		}
	}
}

func TestPublicPortBusyPreviewUsesLocalizedReasonAndUncommittedState(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			result := menuNewPortResult(config{lang: lang}, "8443", "18443", "FAILED · port 18443 is already in use", nil, []byte("port 18443 is already in use\n"))
			menuMarkPortBusy(&result, errors.New("port 18443 is already in use on 0.0.0.0"), 18443)
			page, options, action := menuPublicPortResultPage(context.Background(), config{lang: lang}, result)
			if action != "retry" {
				t.Fatalf("action=%q, want another port after a refused preview", action)
			}
			var out bytes.Buffer
			renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 80, Rows: 24}, menuResultPage(config{lang: lang}, page, options))
			text := menuComparableText(out.String())
			for _, want := range []string{
				i18n.T(lang, "menu.install.portBusy", 18443),
				i18n.T(lang, "menu.port.result.uncommitted"),
			} {
				if !strings.Contains(text, menuComparableText(want)) {
					t.Errorf("busy result missing %q:\n%s", want, out.String())
				}
			}
		})
	}
}

func TestAddUserAdvancedUUIDReturnsWithoutTransactionUnlessConfirmed(t *testing.T) {
	data := menuDailyData{Inbounds: menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{Index: 0, Tag: "VLESS-ws-in", Port: "18109"}}}}
	newOpts := func(input string) (Options, *bytes.Buffer, *bytes.Buffer) {
		var out, errOut bytes.Buffer
		return Options{In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true}, &out, &errOut
	}
	t.Run("advanced cancel returns to confirmation then cancels", func(t *testing.T) {
		opts, out, _ := newOpts("r50-temp\na\n0\n0\n0\n")
		cmd, args, ok := menuUserChange(t.Context(), bufio.NewScanner(opts.In), opts, config{lang: "zh", root: t.TempDir()}, data, "add-user", 0, "")
		if ok || cmd != "" || args != nil {
			t.Fatalf("advanced/back/cancel must not produce a transaction: cmd=%q args=%v ok=%v", cmd, args, ok)
		}
		text := menuComparableText(out.String())
		if !strings.Contains(text, menuComparableText(i18n.T("zh", "menu.addUser.advanced"))) {
			t.Fatalf("advanced entry was not rendered:\n%s", out.String())
		}
	})
	t.Run("custom uuid staged and returned only after final confirmation", func(t *testing.T) {
		const uuid = "11111111-2222-3333-4444-555555555555"
		opts, _, _ := newOpts("r50-temp\na\n11111111222233334444555555555555\n1\n")
		cmd, args, ok := menuUserChange(t.Context(), bufio.NewScanner(opts.In), opts, config{lang: "zh", root: t.TempDir()}, data, "add-user", 0, "")
		if !ok || cmd != "xray" || len(args) < 2 || args[0] != "user" || args[1] != "add" {
			t.Fatalf("confirmed add command = %q %v, ok=%v", cmd, args, ok)
		}
		found := false
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--uuid" && args[i+1] == uuid {
				found = true
			}
		}
		if !found {
			t.Fatalf("bare UUID was not canonicalized into final args: %v", args)
		}
	})
	t.Run("revisit shows staged state without printing uuid", func(t *testing.T) {
		const uuid = "11111111-2222-3333-4444-555555555555"
		opts, out, _ := newOpts("r50-temp\na\n" + uuid + "\na\n0\n0\n0\n")
		if _, _, ok := menuUserChange(t.Context(), bufio.NewScanner(opts.In), opts, config{lang: "zh", root: t.TempDir()}, data, "add-user", 0, ""); ok {
			t.Fatal("cancel path produced a transaction")
		}
		text := menuComparableText(out.String())
		if !strings.Contains(text, menuComparableText(i18n.T("zh", "menu.addUser.uuidStaged"))) {
			t.Fatalf("revisited advanced page did not disclose staged UUID state:\n%s", out.String())
		}
		if strings.Contains(out.String(), uuid) {
			t.Fatal("advanced page disclosed the staged UUID value")
		}
	})
	t.Run("blank on revisit clears staged uuid before confirmation", func(t *testing.T) {
		const uuid = "11111111-2222-3333-4444-555555555555"
		opts, _, _ := newOpts("r50-temp\na\n" + uuid + "\na\n\n1\n")
		_, args, ok := menuUserChange(t.Context(), bufio.NewScanner(opts.In), opts, config{lang: "zh", root: t.TempDir()}, data, "add-user", 0, "")
		if !ok {
			t.Fatal("confirmation after blank UUID did not continue")
		}
		for i, arg := range args {
			if arg == "--uuid" {
				t.Fatalf("blank advanced input left staged UUID in args: %v (next=%v)", args, args[i+1])
			}
		}
	})
}

func TestPublicPortPartialCompact40x24KeepsStateAndFits(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			cfg := config{lang: lang}
			result := menuPortResult{oldPort: "18087", newPort: "18088", state: "COMMITTED", committed: true}
			page, options, _ := menuPublicPortResultPageWidth(context.Background(), cfg, result, 40)
			page.Footer = menuShortcutRows(lang, menuTerminalCaps{Columns: 40, Rows: 24}, "0", "menu.port.result.return")
			var out bytes.Buffer
			info := renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 24}, menuResultPage(cfg, page, options))
			if info.NeedsScroll {
				t.Fatalf("%s: compact partial page needs scrolling: %+v", lang, info)
			}
			text := menuComparableText(out.String())
			if strings.Contains(text, "menu.") {
				t.Fatalf("%s: unresolved i18n key in compact page:\n%s", lang, out.String())
			}
			for _, want := range []string{
				i18n.T(lang, "menu.port.breadcrumb"),
				i18n.T(lang, "menu.port.result.partialTitle.compact"),
				i18n.T(lang, "menu.result.verify.client"),
				i18n.T(lang, "menu.port.result.partialNext.compact"),
			} {
				if !strings.Contains(text, menuComparableText(want)) {
					t.Errorf("%s: missing compact row %q:\n%s", lang, want, out.String())
				}
			}
		})
	}
}

func TestPublicPortResultStatesPaginateWithin40x24InSixLanguages(t *testing.T) {
	cases := []struct {
		name   string
		result menuPortResult
	}{
		{name: "ok", result: menuPortResult{oldPort: "8443", newPort: "18445", state: "COMMITTED", committed: true, clientOK: true}},
		{name: "partial", result: menuPortResult{oldPort: "18087", newPort: "18088", state: "COMMITTED", committed: true}},
		{name: "rolled-back", result: menuPortResult{
			oldPort: "8443", newPort: "18445", state: "ROLLED_BACK", failurePoint: "reality-handshake",
			probe: "failed: timeout", rollback: "ok: old client responds", rollbackOK: true,
		}},
	}
	for _, tc := range cases {
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			t.Run(tc.name+"/"+lang, func(t *testing.T) {
				cfg := config{lang: lang}
				page, options, _ := menuPublicPortResultPageWidth(context.Background(), cfg, tc.result, 40)
				page = menuResultPage(cfg, page, options)
				caps := menuTerminalCaps{Columns: 40, Rows: 23}
				build := func(summary []menuRow, index, count int) menuPage {
					p := page
					p.Summary = menuResultWithPageStatus(lang, summary, index, count)
					p.Footer = menuResultPagerFooter(lang, "menu.port.result.return", index, count, caps)
					p.Prompt = i18n.T(lang, "menu.prompt")
					if count > 1 {
						p.OverflowNotice = ""
					}
					return p
				}
				pages := menuPaginateResultRowsWithOptions(page.Summary, caps, build, true)
				if len(pages) == 0 {
					t.Fatal("no result pages")
				}
				for i, rows := range pages {
					p := build(rows, i, len(pages))
					rendered := pageRowsForCaps(p, caps, false)
					if len(rendered) > caps.Rows {
						t.Fatalf("page %d/%d has %d rows > %d", i+1, len(pages), len(rendered), caps.Rows)
					}
					for _, row := range rendered {
						if width := displayColumns(row.Text); width > caps.Columns {
							t.Fatalf("page %d has %d-column row: %q", i+1, width, row.Text)
						}
					}
				}
				if len(options) == 0 {
					t.Fatal("follow-up actions disappeared")
				}
				for _, option := range options {
					if option.Key == "" || i18n.T(lang, option.LabelKey) == option.LabelKey {
						t.Fatalf("unresolved option: %+v", option)
					}
				}
			})
		}
	}
}

func TestPublicPortClientSuccessDoesNotHideUnconfirmedService(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		cfg := config{lang: lang, root: t.TempDir()}
		result := menuPortResult{oldPort: "8443", newPort: "18443", state: "COMMITTED", committed: true, clientOK: true}
		page, options, _ := menuPublicPortResultPage(context.Background(), cfg, result)
		hasDiagnostics := false
		for _, option := range options {
			if option.Key == "D" && option.Action == "doctor" {
				hasDiagnostics = true
			}
		}
		if !hasDiagnostics {
			t.Fatalf("%s: client-ok page with unknown service lacks direct diagnostics: %+v", lang, options)
		}
		text := menuRowsText(page.Summary)
		if strings.Contains(text, i18n.T(lang, "menu.port.result.okTitle")) {
			t.Fatalf("%s: headline claims complete success while service is unconfirmed: %q", lang, text)
		}
		if !strings.Contains(text, i18n.T(lang, "menu.port.result.okClientTitle")) {
			t.Fatalf("%s: verified client outcome title missing: %q", lang, text)
		}
		if !strings.Contains(text, i18n.T(lang, "menu.result.verify.service.unknown")) {
			t.Fatalf("%s: unconfirmed service evidence was hidden: %q", lang, text)
		}
	}
}

func TestPortServiceVerificationMatchesRelevantTopology(t *testing.T) {
	active := menuDataValue[string]{State: menuDataKnown, Value: "active"}
	inactive := menuDataValue[string]{State: menuDataKnown, Value: "inactive"}
	notApplicable := menuDataValue[string]{State: menuDataNotApplicable}
	for _, tc := range []struct {
		name string
		data menuDailyData
		want bool
	}{
		{name: "direct xray active and nginx N/A", data: menuDailyData{XrayService: active, NginxService: notApplicable}, want: true},
		{name: "direct xray inactive cannot be hidden by active nginx", data: menuDailyData{XrayService: inactive, NginxService: active}, want: false},
		{name: "managed nginx both active", data: menuDailyData{XrayService: active, NginxService: active}, want: true},
		{name: "managed nginx inactive", data: menuDailyData{XrayService: active, NginxService: inactive}, want: false},
		{name: "nginx unknown prevents all-service success", data: menuDailyData{XrayService: active, NginxService: menuDataValue[string]{State: menuDataUnknown}}, want: false},
		{name: "sandbox unknown", data: menuDailyData{}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, got := menuServiceReadinessFromData(config{lang: "en"}, tc.data)
			if got != tc.want {
				t.Fatalf("service verified=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestPublicPortResultAlwaysKeepsExecutionDetailsAndExplicitReturn(t *testing.T) {
	cfg := config{lang: "en", root: t.TempDir()}
	for _, result := range []menuPortResult{
		{oldPort: "8443", newPort: "18443", state: "COMMITTED", committed: true, clientOK: true},
		{oldPort: "8443", newPort: "18443", state: "COMMITTED", committed: true},
		{oldPort: "8443", newPort: "18443", state: "ROLLED_BACK", rollbackOK: true, failurePoint: "preflight"},
	} {
		_, options, _ := menuPublicPortResultPage(context.Background(), cfg, result)
		foundDetails := false
		for _, option := range options {
			if option.Key == "2" && option.Action == "details" {
				foundDetails = true
			}
		}
		if !foundDetails {
			t.Fatalf("result %s/%+v lost executable Details action: %+v", result.state, result, options)
		}
		input := strings.NewReader("0\n")
		var out, errOut bytes.Buffer
		menuShowPublicPortResult(context.Background(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &errOut, TTY: true}, cfg, result)
		text := menuComparableText(out.String())
		for _, want := range []string{"0  " + i18n.T("en", "menu.port.result.return"), i18n.T("en", "menu.prompt")} {
			if !strings.Contains(text, menuComparableText(want)) {
				t.Fatalf("result %s missing %q:\n%s", result.state, want, out.String())
			}
		}
	}
}

func TestPublicPortDetailsAreCompleteWithoutDuplicatingSummary(t *testing.T) {
	t.Run("plain stderr has one port summary", func(t *testing.T) {
		result := menuNewPortResult(config{lang: "en"}, "8443", "18443", "FAILED", nil, []byte("validator permission denied"))
		rows := menuPortResultDetailRows("en", &result)
		joined := menuRowsText(rows)
		if got := strings.Count(joined, "8443 → 18443"); got != 1 {
			t.Fatalf("port arrow count=%d, want 1: %q", got, joined)
		}
		if !strings.Contains(joined, i18n.T("en", "menu.userChange.transaction", "FAILED")) {
			t.Fatalf("detail omits transaction state: %q", joined)
		}
		if !strings.Contains(joined, "validator permission denied") {
			t.Fatalf("stderr evidence missing: %q", joined)
		}
	})
	t.Run("no change has explicit state and reachable details", func(t *testing.T) {
		result := menuPortResult{oldPort: "8443", newPort: "18443", state: "NO_CHANGE"}
		_, options, _ := menuPublicPortResultPage(context.Background(), config{lang: "en"}, result)
		found := false
		for _, option := range options {
			if option.Key == "2" && option.Action == "details" {
				found = true
			}
		}
		if !found {
			t.Fatalf("NO_CHANGE details action missing: %+v", options)
		}
		rows := menuPortResultDetailRows("en", &result)
		if !strings.Contains(menuRowsText(rows), i18n.T("en", "menu.result.noChange")) {
			t.Fatalf("NO_CHANGE detail omits unchanged outcome: %+v", rows)
		}
		input := strings.NewReader("2\n0\n0\n")
		var out, errOut bytes.Buffer
		menuPublicPortTaskLoop(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &errOut, TTY: true}, config{lang: "en", root: t.TempDir()}, menuDailyData{}, func(context.Context, *bufio.Scanner, Options, config, menuDailyData) (menuPortResult, bool) {
			return result, true
		})
		text := menuComparableText(out.String())
		for _, want := range []string{i18n.T("en", "menu.result.details"), i18n.T("en", "menu.result.noChange"), "8443 → 18443"} {
			if !strings.Contains(text, menuComparableText(want)) {
				t.Fatalf("NO_CHANGE 2→details flow omitted %q:\n%s", want, out.String())
			}
		}
	})
}

func TestPublicPortVerifiedRollbackDoesNotClaimNothingWasCommitted(t *testing.T) {
	for _, lang := range []string{"en", "zh"} {
		result := menuPortResult{
			oldPort: "8443", newPort: "18444", state: "ROLLED_BACK",
			probe:    "failed: injected client connection failure",
			rollback: "ok: old link still completes a vless+reality handshake+request", rollbackOK: true,
			detail: []menuRow{{Text: "realityRollbackProbe: ok"}},
		}
		page, _, _ := menuPublicPortResultPage(context.Background(), config{lang: lang}, result)
		for _, row := range page.Summary {
			if strings.Contains(row.Text, i18n.T(lang, "menu.port.result.uncommitted")) {
				t.Fatalf("%s: a transaction that wrote and then rolled back must not claim nothing was committed: %+v", lang, page.Summary)
			}
		}
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 80, Rows: 40}, page)
		text := menuComparableText(out.String())
		for _, want := range []string{
			i18n.T(lang, "menu.port.result.rollbackVerified"),
			fmt.Sprintf(i18n.T(lang, "menu.port.result.reason"), i18n.T(lang, "menu.port.result.probeFailed")),
		} {
			if !strings.Contains(text, menuComparableText(want)) {
				t.Fatalf("%s: rollback result missing %q:\n%s", lang, want, out.String())
			}
		}
	}
}

func TestPublicPortUnknownOutcomeDoesNotClaimUnchangedOrRetry(t *testing.T) {
	for _, state := range []string{"UNKNOWN", ""} {
		t.Run(state, func(t *testing.T) {
			cfg := config{lang: "en"}
			result := menuPortResult{oldPort: "8443", newPort: "18443", state: state}
			page, options, action := menuPublicPortResultPage(context.Background(), cfg, result)
			if action != "doctor" {
				t.Fatalf("action=%q, want diagnostics before any retry", action)
			}
			seenDoctor := false
			for _, option := range options {
				switch option.Key {
				case "D":
					seenDoctor = true
				case "1":
					t.Fatalf("unknown transaction outcome offered retry: %+v", options)
				}
			}
			if !seenDoctor {
				t.Fatalf("diagnostic action missing: %+v", options)
			}
			for _, row := range page.Summary {
				if strings.Contains(row.Text, i18n.T("en", "menu.port.result.uncommitted")) {
					t.Fatalf("unknown outcome asserted that the previous port remains effective: %+v", page.Summary)
				}
			}
			var rendered bytes.Buffer
			renderTerminalMenuPage(&rendered, menuTerminalCaps{Columns: 80, Rows: 24}, menuResultPage(cfg, page, options))
			text := menuComparableText(rendered.String())
			for _, want := range []string{
				i18n.T("en", "menu.port.result.unknownTitle"),
				i18n.T("en", "menu.port.result.unknownBody"),
				i18n.T("en", "menu.port.result.runDiagnostics"),
			} {
				if !strings.Contains(text, menuComparableText(want)) {
					t.Errorf("unknown outcome page missing %q:\n%s", want, rendered.String())
				}
			}
		})
	}
}

func TestPublicPortDoctorReturnKeepsRecoveryResult(t *testing.T) {
	original := menuDoctorLoadReport
	t.Cleanup(func() { menuDoctorLoadReport = original })
	menuDoctorLoadReport = func(context.Context, Options, config) (doctor.Report, error) {
		return doctor.Report{Checks: []doctor.Check{{ID: "services", Status: doctor.StatusWarn, Message: "unit state is unavailable"}}}, nil
	}
	result := menuPortResult{oldPort: "8443", newPort: "18443", state: "ROLLED_BACK", rollbackOK: false}
	input := strings.NewReader("D\n0\n0\n")
	scanner := bufio.NewScanner(input)
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	cfg := config{lang: "en"}
	attempts := 0
	menuPublicPortTaskLoop(t.Context(), scanner, opts, cfg, menuDailyData{}, func(context.Context, *bufio.Scanner, Options, config, menuDailyData) (menuPortResult, bool) {
		attempts++
		return result, true
	})
	if attempts != 1 {
		t.Fatalf("attempt count=%d; returning from diagnostics must not rerun the transaction", attempts)
	}
	text := menuComparableText(out.String())
	if count := strings.Count(text, menuComparableText(i18n.T("en", "menu.port.result.recoveryPending"))); count < 2 {
		t.Fatalf("recovery result was not repainted after doctor return (count=%d):\n%s", count, out.String())
	}
}

func TestPublicPortFailedApplyCannotRenderCommitted(t *testing.T) {
	raw := []byte(`{"changed":["public-port"],"newSha256":"pending","realityRollbackProbe":"ok: old client responds"}`)
	state := menuPortTransactionOutcome(1, raw, nil)
	if state != "RECOVERY_REQUIRED" || menuPortTransactionOutcome(0, raw, nil) != "COMMITTED" {
		t.Fatalf("apply outcome did not respect command success: %s", state)
	}
	cfg := config{lang: "en"}
	result := menuNewPortResult(cfg, "443", "8443", state, raw, nil)
	page, options, action := menuPublicPortResultPage(context.Background(), cfg, result)
	if result.committed || action != "doctor" {
		t.Fatalf("unexpected recovery status: committed=%v action=%s", result.committed, action)
	}
	for _, option := range options {
		if option.Key == "1" {
			t.Fatal("recovery offered an immediate retry")
		}
	}
	for _, row := range page.Summary {
		if strings.Contains(row.Text, i18n.T("en", "menu.port.result.rollbackVerified")) {
			t.Fatalf("old-link evidence was mistaken for full rollback: %q", row.Text)
		}
	}
	var rendered bytes.Buffer
	renderTerminalMenuPage(&rendered, menuTerminalCaps{Columns: 80, Rows: 24}, page)
	if !strings.Contains(menuComparableText(rendered.String()), menuComparableText(i18n.T("en", "menu.port.result.recoveryPending"))) {
		t.Fatalf("recovery-required result did not state that recovery must happen before continuing: %+v", page.Summary)
	}
}
