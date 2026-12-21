package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuIAGroupReferencesResolve(t *testing.T) {
	for id, definition := range menuIADefinitions {
		if len(definition.Groups) > 0 {
			if definition.Parent != "" {
				t.Errorf("group page %s unexpectedly has a parent", id)
			}
			for _, group := range definition.Groups {
				if _, ok := menuActions[group.Target]; !ok {
					t.Errorf("%s group %s targets missing page %s", id, group.Key, group.Target)
				}
				if group.LabelKey == "" || i18n.T("en", group.LabelKey) == group.LabelKey {
					t.Errorf("%s group %s has no localized label", id, group.Key)
				}
			}
			continue
		}
		if definition.Parent == "" {
			t.Errorf("task page %s has no parent", id)
			continue
		}
		if _, ok := menuActions[definition.Parent]; !ok {
			t.Errorf("%s parent %s is missing", id, definition.Parent)
		}
		for _, section := range definition.Sections {
			if i18n.T("en", section.TitleKey) == section.TitleKey {
				t.Errorf("%s section title %s is missing", id, section.TitleKey)
			}
		}
	}
}

func TestMenuIABreadcrumbsUseProductAndParentTaskHierarchy(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, id := range []string{"3", "4", "5"} {
			got := menuIABreadcrumb(lang, id)
			if !strings.HasPrefix(got, "Idleleo / ") || strings.Contains(got, "Menu ›") || strings.Contains(got, "菜单 ›") {
				t.Errorf("%s %s top-level breadcrumb = %q", lang, id, got)
			}
		}
		for _, id := range []string{"3-all", "4-cert", "5-all"} {
			got := menuIABreadcrumb(lang, id)
			if !strings.Contains(got, " / ") || strings.HasPrefix(got, "Idleleo /") || strings.Count(got, " › ") != 0 {
				t.Errorf("%s %s child breadcrumb = %q, want parent / current task", lang, id, got)
			}
		}
	}
}

func TestMenuIALegacyNumericShortcutStillSelectsOriginalAction(t *testing.T) {
	// 3/12 is the pre-IA balance list route and 5/5 is log snapshot. Direct
	// numeric entry on the compact group page remains an explicit shortcut.
	for _, tc := range []struct {
		page, choice, wantCmd string
	}{
		{page: "3", choice: "12", wantCmd: "xray balance list"},
		{page: "4", choice: "6", wantCmd: "schedule run --jobs cert-renew"},
		{page: "5", choice: "5", wantCmd: "xray logs show"},
	} {
		action, ok := menuIALegacyChoice(tc.page, tc.choice)
		if !ok {
			t.Fatalf("%s/%s was not accepted as legacy shortcut", tc.page, tc.choice)
		}
		if got := action.cmd; got != tc.wantCmd {
			t.Fatalf("%s/%s maps to %q, want %q", tc.page, tc.choice, got, tc.wantCmd)
		}
	}
}

func TestMenuIAAllTasksPreservesLegacyNumericOrder(t *testing.T) {
	for index, want := range menuLegacyRouteOrder["5"] {
		if index >= len(menuActions["5-all"]) {
			t.Fatalf("5-all has only %d actions, missing legacy %s", len(menuActions["5-all"]), want)
		}
		if got := menuRouteID(menuActions["5-all"][index]); got != want {
			t.Errorf("5-all/%d = %s, want legacy route %s", index+1, got, want)
		}
		if got := menuRouteID(menuActions["5"][index]); got != want {
			t.Errorf("5/%d = %s, want legacy route %s", index+1, got, want)
		}
	}
	last := menuActions["5-all"][len(menuLegacyRouteOrder["5"]):]
	wantAppended := []string{"logs-clean", "service-reload", "service-logs", "logs-rotate", "traffic-iftop"}
	if len(last) != len(wantAppended) {
		t.Fatalf("appended routes=%d, want %d: %#v", len(last), len(wantAppended), last)
	}
	for i, want := range wantAppended {
		if got := menuRouteID(last[i]); got != want {
			t.Errorf("appended route %d = %s, want %s", i, got, want)
		}
	}
}

func TestMenuIAAllTasksLetterAndLanguageKeyDoNotConflict(t *testing.T) {
	for page, want := range map[string]string{"4": "4-all", "5": "5-logs"} {
		if target, ok := menuIAHandleChoice(page, "t"); !ok || target != want {
			t.Fatalf("%s/T should open %s, got %q %v", page, want, target, ok)
		}
		if _, ok := menuIAHandleChoice(page, "l"); ok {
			t.Fatalf("%s/L must remain the global language key, not a group shortcut", page)
		}
	}
	for page, definition := range menuIADefinitions {
		for _, group := range definition.Groups {
			if strings.EqualFold(group.Key, "L") {
				t.Errorf("%s group %s shadows the global L language key", page, group.Key)
			}
		}
	}
	if _, ok := menuIAHandleChoice("4-cert", "l"); ok {
		t.Fatal("task page L must remain the global language key")
	}
	if target, ok := menuIAHandleChoice("3", "b"); !ok || target != "3-balance" {
		t.Fatalf("3/B should open balancing, got %q %v", target, ok)
	}
}

func TestMenuIAMainLoopAllTasksAndLegacyNumber(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("4\nt\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("4/T menu rc=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.ia.allTasks")) || strings.Contains(out.String(), i18n.T("en", "menu.language.current")) {
		t.Fatalf("4/T did not open all-tasks page: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("3\n12\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("3/12 menu rc=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.upstream.prompt")) {
		t.Fatalf("3/12 did not preserve the legacy balance-list route: %q", out.String())
	}
}

func TestMenuIAGroupIncludesRelayAndStableRoutes(t *testing.T) {
	for _, id := range []string{"3-guard", "3-firewall", "3-tcp", "3-balance", "4-cert", "4-automation", "5-services", "5-logs", "5-diagnostics"} {
		if len(menuActions[id]) == 0 {
			t.Errorf("%s has no actions", id)
		}
	}
	found := false
	for _, action := range menuActions["3-balance"] {
		if action.mode == "relay-edit" {
			found = true
		}
	}
	if !found {
		t.Fatal("relay edit was dropped from the balance/relay group")
	}
}

func TestMenuIANewActionsHaveSixLanguageText(t *testing.T) {
	keys := []string{
		"menu.users.action.qr", "menu.action.relayEdit", "menu.action.backupRecover",
		"menu.action.blockApply", "menu.action.balanceAdd", "menu.action.scheduleInstall",
		"menu.maintenance.archive.chooseHint", "menu.relay.edit.review",
	}
	for _, key := range keys {
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if got := i18n.T(lang, key); got == key || strings.TrimSpace(got) == "" {
				t.Errorf("%s/%s missing translation", lang, key)
			}
		}
	}
}

func TestMenuRelayEditRequiresKnownRelaySnapshot(t *testing.T) {
	data := emptyMenuDailyData()
	if menuActionState(data, menuChoice{mode: "relay-edit"}) == menuDataKnown {
		t.Fatal("relay edit must not be available without a known role")
	}
	data.Role = menuDataValue[string]{State: menuDataKnown, Value: "node"}
	if state := menuActionState(data, menuChoice{mode: "relay-edit"}); state != menuDataNotApplicable {
		t.Fatalf("node relay edit state=%s, want not-applicable", state)
	}
	data.Role.Value = "relay"
	if state := menuActionState(data, menuChoice{mode: "relay-edit"}); state != menuDataKnown {
		t.Fatalf("relay edit state=%s, want known", state)
	}
}
