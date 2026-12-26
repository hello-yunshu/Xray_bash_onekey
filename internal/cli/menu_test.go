package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/doctor"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestMenuLanguagesAndStableNavigation(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var out, errOut bytes.Buffer
		input := "7\n1\n0\n0\n"
		code := Run(context.Background(), []string{"--root", menuInstalledTestRoot(t), "--lang", language}, Options{
			In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 {
			t.Fatalf("%s menu exit=%d stderr=%q", language, code, errOut.String())
		}
		if !strings.Contains(out.String(), "1  ") || !strings.Contains(out.String(), nativeLanguageName(language)) {
			t.Errorf("%s menu did not render localized navigation and language names: %q", language, out.String())
		}
		if errOut.Len() != 0 {
			t.Errorf("%s menu stderr=%q", language, errOut.String())
		}
	}
}

func TestMenuHomeTitleDoesNotDuplicateProductName(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, titleKey := range []string{"menu.home.title.new", "menu.home.title.legacy"} {
			got := menuHomeLabel(language, titleKey)
			if strings.Count(got, "Idleleo") > 1 {
				t.Errorf("%s %s title repeats product name: %q", language, titleKey, got)
			}
		}
	}
}

func TestMenuNavigationTerminatesPromptWithoutTerminalEcho(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", menuInstalledTestRoot(t), "--lang", "en"}, Options{
		In: strings.NewReader("4\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "  Choose an action › \n  Idleleo / Certificates") {
		t.Fatalf("page heading was not separated from the input prompt: %q", out.String())
	}
}

func TestMenuZeroShortcutMatchesHomeAndSubmenuNavigation(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", menuInstalledTestRoot(t), "--lang", "en"}, Options{
		In: strings.NewReader("6\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu navigation rc=%d stderr=%q", code, errOut.String())
	}
	back := strings.Index(out.String(), "0  Back")
	exit := strings.LastIndex(out.String(), "0  Exit")
	if back < 0 || exit <= back {
		t.Fatalf("home and nested pages must label 0 as Exit and Back respectively: %q", out.String())
	}
}

func TestMenuSubmenuChoicesAreLocalizedAcrossSixLanguages(t *testing.T) {
	for _, tc := range []struct {
		category string
		entry    string
		sequence string
		wantKey  string
	}{
		{category: "network", entry: "balance", sequence: "3\n12\n1\n0\n0\n", wantKey: "menu.upstream.reality"},
		{category: "diagnostics", entry: "logs", sequence: "5\n5\n1\n0\n0\n", wantKey: "menu.logs.access"},
		{category: "maintenance", entry: "backupRestore", sequence: "6\n3\n3\n0\n0\n0\n", wantKey: "menu.restore.archivePrompt"},
	} {
		for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			var out, errOut bytes.Buffer
			root := menuInstalledTestRoot(t)
			code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
				In: strings.NewReader(tc.sequence), Out: &out, Err: &errOut, TTY: true,
			})
			if code != 0 {
				t.Fatalf("%s %s menu exit=%d stderr=%q", language, tc.entry, code, errOut.String())
			}
			want := i18n.T(language, tc.wantKey)
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s %s submenu omitted localized label %q: %q", language, tc.entry, want, out.String())
			}
			if language != "en" && strings.Contains(out.String(), "Choose a ") {
				t.Errorf("%s %s submenu leaked English prompt: %q", language, tc.entry, out.String())
			}
		}
	}
}

func TestMaintenanceMenuSeparatesUpdateStatusCheckAndApplyRoutes(t *testing.T) {
	want := map[string]string{
		"update status": "update-status",
		"update check":  "update-check",
		"update apply":  "update-apply",
	}
	for _, action := range menuActions["6-updates"] {
		if mode, ok := want[action.cmd]; ok {
			delete(want, action.cmd)
			if action.mode != mode {
				t.Errorf("%q route mode=%q, want %q", action.cmd, action.mode, mode)
			}
		}
	}
	for command := range want {
		t.Errorf("maintenance menu is missing %q route", command)
	}
}

func TestMaintenanceMenuHasFiveTaskGroupsAndPreservesExistingRoutes(t *testing.T) {
	wantGroups := []string{
		"menu.group.updates",
		"menu.group.componentsGeoData",
		"menu.group.backupRestore",
		"menu.group.migrationRepair",
		"menu.group.uninstall",
	}
	groups := menuActions["6"]
	if len(groups) != len(wantGroups) {
		t.Fatalf("maintenance top-level has %d entries, want %d: %#v", len(groups), len(wantGroups), groups)
	}
	for i, key := range wantGroups {
		if groups[i].key != key {
			t.Errorf("maintenance entry %d key=%q, want %q", i+1, groups[i].key, key)
		}
	}
	// Component updates and GeoData updates are separate tasks, each with its own
	// reachable entry and result page; the migration group exposes one ladder
	// page plus the read-only repair preview and legacy audit.
	wantRoutes := map[string]map[string]string{
		"6-updates":    {"update status": "update-status", "update check": "update-check", "update apply": "update-apply", "update apply --script": "update-script", "schedule install --auto-update": "schedule-auto-update", "update configure": "update-channel-configure"},
		"6-components": {"": "component-channel-configure", "update xray": "component-xray", "update nginx": "component-nginx", "schedule run --jobs geodata-refresh": "geodata-update", "schedule status": "geodata-status", "schedule install": "geodata-schedule-install", "schedule remove": "geodata-schedule-remove"},
		"6-backups":    {"backup create": "backup-create", "backup verify": "backup-verify", "backup restore": "backup-restore", "backup recover": "backup-recover"},
		"6-migration":  {"repair --dry-run": "repair-preview", "bridge audit": "bridge-audit", "": "migration"},
	}
	for page, want := range wantRoutes {
		if len(menuActions[page]) != len(want) {
			t.Errorf("%s has %d routes, want %d", page, len(menuActions[page]), len(want))
		}
		for _, action := range menuActions[page] {
			mode, ok := want[action.cmd]
			if !ok || action.mode != mode {
				t.Errorf("%s route %q mode=%q, expected mode %q", page, action.cmd, action.mode, mode)
			}
			delete(want, action.cmd)
		}
		for command := range want {
			t.Errorf("%s is missing existing core route %q", page, command)
		}
	}
	if groups[4].cmd != "xray uninstall" || groups[4].mode != "uninstall" {
		t.Fatalf("uninstall route changed command/mode: %#v", groups[4])
	}
}

func TestMenuComponentChannelCanBeConfiguredWithDefaultNoConfirmation(t *testing.T) {
	root := menuInstalledTestRoot(t)
	manifestURL := "https://updates.example.test/private/manifest.json"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n2\n1\n" + manifestURL + "\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("default-No component channel setup rc=%d stderr=%q", code, errOut.String())
	}
	path := filepath.Join(root, "etc/idleleo/component-update/channel.json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("default-No channel setup wrote a file: stat err=%v", err)
	}
}

func TestMenuComponentChannelRetriesInvalidURLLocally(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In:  strings.NewReader("6\n2\n1\nhttp://updates.example.test/manifest.json\nhttps://updates.example.test/manifest.json\n0\n0\n0\n"),
		Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("invalid-URL retry rc=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), i18n.T("en", "menu.component.channel.invalid")) {
		t.Fatalf("invalid HTTPS URL was not rejected locally: %q", errOut.String())
	}
	if _, err := os.Stat(filepath.Join(root, "etc/idleleo/component-update/channel.json")); !os.IsNotExist(err) {
		t.Fatalf("invalid URL plus default-No confirmation wrote channel state: stat err=%v", err)
	}
}

func TestMenuComponentChannelConfigurationUsesCoreAndDoesNotEchoFullURL(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	manifestURL := "https://updates.example.test/private/manifest.json?token=fixture-secret"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n2\n1\n" + manifestURL + "\n1\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("component channel setup rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	body, err := os.ReadFile(filepath.Join(root, "etc/idleleo/component-update/channel.json"))
	if err != nil {
		t.Fatalf("channel was not written through the core: %v", err)
	}
	var saved struct {
		SchemaVersion int    `json:"schemaVersion"`
		ManifestURL   string `json:"manifestUrl"`
	}
	if err := json.Unmarshal(body, &saved); err != nil || saved.SchemaVersion != 1 || saved.ManifestURL != manifestURL {
		t.Fatalf("saved channel differs from confirmed input: report=%+v err=%v", saved, err)
	}
	if strings.Contains(out.String(), manifestURL) || strings.Contains(out.String(), "fixture-secret") {
		t.Fatalf("menu echoed the full operator-supplied URL: %q", out.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.component.channel.saved")) {
		t.Fatalf("saved result page missing: %q", out.String())
	}
}

func TestMenuReleaseChannelConfigurationUsesCoreAndDefaultNo(t *testing.T) {
	for _, tc := range []struct {
		name      string
		confirm   string
		wantSaved bool
	}{
		{name: "default no writes nothing", confirm: "0\n", wantSaved: false},
		{name: "explicit yes saves through core", confirm: "1\n", wantSaved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := menuInstalledTestRoot(t)
			markSandbox(t, root)
			manifestURL := "https://releases.example.test/manager/manifest.json?token=fixture-secret"
			input := "6\n1\n6\n" + manifestURL + "\n" + tc.confirm + "0\n0\n0\n"
			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
				In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
			})
			if code != 0 {
				t.Fatalf("update channel rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
			}
			path := filepath.Join(root, release.ChannelRel)
			body, err := os.ReadFile(path)
			if tc.wantSaved {
				if err != nil {
					t.Fatalf("channel was not written through core: %v", err)
				}
				var saved release.Channel
				if err := json.Unmarshal(body, &saved); err != nil || saved.ManifestURL != manifestURL || saved.InstallPath != release.DefaultInstallRel {
					t.Fatalf("saved channel=%+v err=%v", saved, err)
				}
				if !strings.Contains(out.String(), i18n.T("en", "menu.update.channel.saved")) {
					t.Fatalf("saved result missing: %q", out.String())
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("default-No wrote channel state: err=%v", err)
			}
			if strings.Contains(out.String(), manifestURL) || strings.Contains(out.String(), "fixture-secret") {
				t.Fatalf("full manifest URL leaked into menu output")
			}
		})
	}
}

func TestMenuUpdateStatusCanConfigureMissingChannelWithoutCLI(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	manifestURL := "https://releases.example.test/manager/manifest.json"
	input := "6\n1\n1\nc\n" + manifestURL + "\n1\n0\n0\n0\n"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("status C configure rc=%d stderr=%q", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(root, release.ChannelRel)); err != nil {
		t.Fatalf("C shortcut did not save through core: %v", err)
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.channel.saved"))) {
		t.Fatalf("saved result not shown after C shortcut: %q", out.String())
	}
	if got := strings.Count(out.String(), "C  "+i18n.T("en", "menu.action.updateChannelConfigure")); got != 1 {
		t.Fatalf("missing-channel status lost its C shortcut: %q", out.String())
	}
}

func TestMenuUpdateStatusMissingChannelHasOneBackFooter(t *testing.T) {
	page := menuUpdateStatusMissingChannelPage("en")
	if len(page.Footer) != 1 || !strings.Contains(page.Footer[0].Text, i18n.T("en", "menu.back")) {
		t.Fatalf("missing-channel footer=%#v, want one Back row", page.Footer)
	}
	for _, row := range page.Summary {
		if strings.Contains(row.Text, i18n.T("en", "menu.back")) {
			t.Fatalf("status body duplicated shared Back footer: %#v", row)
		}
	}
	var out bytes.Buffer
	menuRenderUpdateResultPage(Options{In: strings.NewReader(""), Out: &out, TTY: true}, config{lang: "en"}, page)
	if got := strings.Count(stripTerminalControls(out.String()), "0  "+i18n.T("en", "menu.back")); got != 1 {
		t.Fatalf("rendered missing-channel page has %d Back rows, want 1:\n%s", got, out.String())
	}
}

func TestMenuPortTransportLabelIncludesRealityWithoutNoneNoise(t *testing.T) {
	data := emptyMenuDailyData()
	data.TLS = menuDataValue[string]{State: menuDataKnown, Value: "Reality"}
	if got := menuPortTransportLabel(config{lang: "en"}, data, "raw"); got != "Reality + raw" {
		t.Fatalf("Reality label=%q", got)
	}
	data.TLS = menuDataValue[string]{State: menuDataKnown, Value: "None"}
	if got := menuPortTransportLabel(config{lang: "en"}, data, "ws"); got != "ws" {
		t.Fatalf("none/ws label=%q, want ws without None", got)
	}
}

func TestMaintenanceCategoryShowsReadOnlyStatusCardAndTaskSeparation(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("maintenance page rc=%d stderr=%q", code, errOut.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.maintenance.status.unconfigured"))) {
		t.Fatalf("maintenance page omitted truthful manager update status: %q", out.String())
	}
	for _, key := range []string{"menu.maintenance.updatesGroup", "menu.group.componentsGeoData", "menu.group.backupRestore", "menu.group.migrationRepair", "menu.group.uninstall"} {
		if !strings.Contains(text, menuComparableText(i18n.T("en", key))) {
			t.Errorf("maintenance page omitted task group %s: %q", key, out.String())
		}
	}
	for _, actionKey := range []string{"menu.action.updateStatus", "menu.action.updates", "menu.action.updateApply"} {
		row := "1  " + i18n.T("en", actionKey)
		if strings.Contains(text, menuComparableText(row)) {
			t.Fatalf("maintenance parent exposes independent update route %q instead of the group: %q", row, out.String())
		}
	}
}

func TestMaintenanceNestedBackReturnsToMaintenanceParent(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", menuInstalledTestRoot(t), "--lang", "en"}, Options{
		In: strings.NewReader("6\n2\n0\n1\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("nested maintenance navigation rc=%d stderr=%q", code, errOut.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.action.updateStatus"))) {
		t.Fatalf("back from Components & GeoData did not return to Maintenance; update group remained unreachable: %q", out.String())
	}
}

func TestMaintenanceComponentsRouteShowsNotInstalledWithoutRunningGeodataJob(t *testing.T) {
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n2\n5\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("components status route rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.geodata.schedule.notInstalled"))) {
		t.Fatalf("missing not-installed schedule state: %q", out.String())
	}
	if strings.Contains(out.String(), "geodata-refresh") || strings.Contains(out.String(), "job=") {
		t.Fatalf("status route exposed job internals or ran a GeoData job: %q", out.String())
	}
	if got := strings.Count(out.String(), "0  Back"); got != 4 {
		t.Fatalf("status result should render one return prompt before returning to its parent menu; got %d Back labels: %q", got, out.String())
	}
}

func TestUpdateCheckSummaryFormatsCurrentAndLatestVersions(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		got := fmt.Sprintf(i18n.T(language, "menu.update.check.summary"), "1.2.3", "1.3.0")
		if strings.Contains(got, "%!") || !strings.Contains(got, "1.2.3") || !strings.Contains(got, "1.3.0") {
			t.Errorf("%s update check summary has a format mismatch: %q", language, got)
		}
	}
}

func TestMenuLocalConfigActionsAreDisabledWithoutLocalXray(t *testing.T) {
	for _, tc := range []struct {
		name string
		root func(*testing.T) string
	}{
		{name: "not installed", root: func(*testing.T) string { return t.TempDir() }},
	} {
		for _, actionIndex := range []int{1, 3} { // show and config inspect
			t.Run(fmt.Sprintf("%s/action-%d", tc.name, actionIndex), func(t *testing.T) {
				root := tc.root(t)
				var out, errOut bytes.Buffer
				input := fmt.Sprintf("1\n%d\n0\n0\n", actionIndex)
				code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
					In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
				})
				if code != 0 {
					t.Fatalf("menu exit=%d stderr=%q output=%q", code, errOut.String(), out.String())
				}
				if !strings.Contains(menuComparableText(errOut.String()), menuComparableText(i18n.T("en", "menu.notApplicable"))) {
					t.Fatalf("local-config action was not blocked as not applicable: stderr=%q output=%q", errOut.String(), out.String())
				}
				if tc.name == "not installed" && (strings.Contains(out.String(), "Nodes and sharing") || strings.Contains(out.String(), "1  Nodes")) {
					t.Fatalf("an uninstalled root exposed installed-only node actions: %q", out.String())
				}
				if strings.Contains(errOut.String(), "exit code") {
					t.Fatalf("disabled route reached command dispatch: stderr=%q", errOut.String())
				}
			})
		}
	}
}

func TestRelayCompactMenuKeepsLocalActionsOutAndRoutesDedicatedEntries(t *testing.T) {
	root := menuDailyRelayFixture(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("relay menu exit=%d stderr=%q", code, errOut.String())
	}
	text := out.String()
	if !strings.Contains(text, i18n.T("en", "menu.home.relayLocalNA")) {
		t.Errorf("relay home lacks the one explicit local-user applicability note: %q", text)
	}
	for _, want := range []string{
		"1  " + i18n.T("en", "menu.relay.menu.info"),
		"2  " + i18n.T("en", "menu.action.relayEdit"),
		"3  " + i18n.T("en", "menu.action.services"),
		"4  " + i18n.T("en", "menu.action.updates"),
		"5  " + i18n.T("en", "menu.relay.menu.test"),
		"6  " + i18n.T("en", "menu.action.serviceLogs"),
		"7  " + i18n.T("en", "menu.action.language"),
		"8  " + i18n.T("en", "menu.action.uninstall"),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("relay compact menu is missing %q: %q", want, text)
		}
	}
	if strings.Contains(text, i18n.T("en", "menu.category.2")) || strings.Contains(text, i18n.T("en", "menu.category.1")) {
		t.Errorf("relay home still shows general category IA: %q", text)
	}
	if !strings.Contains(text, CurrentVersion()) {
		t.Errorf("relay home version should be inline with its title: %q", text)
	}
	if !strings.Contains(text, i18n.T("en", "menu.relay.menu.info")) {
		t.Errorf("relay info entry did not render: %q", text)
	}
	// A numeric choice that belongs to the general seven-category menu (for
	// example 9) must be rejected instead of running local-node actions.
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("9\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("relay invalid choice exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Errorf("relay menu accepted a non-relay numeric action: stderr=%q", errOut.String())
	}
}

func TestMenuLocalConfigActionsRemainAvailableForInstalledNode(t *testing.T) {
	root := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"main","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	data := readMenuDailyData(context.Background(), root, "en")
	for _, actionIndex := range []int{0, 2} { // show and config inspect
		action := menuActions["1"][actionIndex]
		if !menuActionApplicable(data, action) {
			t.Errorf("installed node action %q incorrectly blocked: state=%q", action.cmd, menuActionState(data, action))
		}
	}
}

func TestMenuUnknownStateNeverMarksInstallationBoundActionsAvailable(t *testing.T) {
	data := emptyMenuDailyData()
	for _, action := range []menuChoice{
		menuActionByCmd(t, "3", "xray guard show"),
		menuActionByCmd(t, "3", "xray balance list"),
		menuActionByCmd(t, "6-backups", "backup create"),
		menuActionByCmd(t, "6", "xray uninstall"),
	} {
		if menuActionApplicable(data, action) {
			t.Errorf("unknown install state incorrectly enabled %q", action.cmd)
		}
		if got := menuActionState(data, action); got != menuDataUnknown {
			t.Errorf("unknown install state for %q = %q, want unknown", action.cmd, got)
		}
	}
	for _, action := range []menuChoice{
		menuActionByCmd(t, "5", "doctor"),
		menuActionByCmd(t, "6-updates", "update status"),
		menuActionByCmd(t, "6-updates", "update check"),
		menuActionByCmd(t, "6-components", "schedule status"),
		menuActionByCmd(t, "6-migration", "repair --dry-run"),
		menuActionByCmd(t, "6-updates", "update apply"),
		menuActionByCmd(t, "6-backups", "backup restore"),
		menuActionByCmd(t, "3", "net firewall status"),
		menuActionByCmd(t, "3", "tcp status"),
		menuActionByCmd(t, "3", "fail2ban status"),
		menuActionByCmd(t, "4", "xray cert status"),
		menuActionByCmd(t, "4", "xray cert clear"),
	} {
		if !menuActionApplicable(data, action) {
			t.Errorf("read-only diagnostic %q should remain reachable with unknown install state", action.cmd)
		}
	}
}

func TestMenuInstallationBoundActionsDisabledWhenNotInstalled(t *testing.T) {
	data := emptyMenuDailyData()
	markNotInstalled(&data)
	for _, action := range []menuChoice{
		menuActionByCmd(t, "3", "xray guard show"),
		menuActionByCmd(t, "3", "xray balance list"),
		menuActionByCmd(t, "6-backups", "backup create"),
		menuActionByCmd(t, "6", "xray uninstall"),
	} {
		if menuActionApplicable(data, action) {
			t.Errorf("not-installed state incorrectly enabled %q", action.cmd)
		}
		if got := menuActionState(data, action); got != menuDataNotInstalled {
			t.Errorf("not-installed state for %q = %q, want not-installed", action.cmd, got)
		}
	}
	for _, action := range []menuChoice{
		menuActionByCmd(t, "5", "doctor"),
		menuActionByCmd(t, "6-updates", "update status"),
		menuActionByCmd(t, "6-updates", "update check"),
		menuActionByCmd(t, "3", "net firewall status"),
		menuActionByCmd(t, "3", "tcp status"),
		menuActionByCmd(t, "3", "fail2ban status"),
		menuActionByCmd(t, "4", "xray cert status"),
		menuActionByCmd(t, "4", "xray cert clear"),
		menuActionByCmd(t, "6-updates", "update apply"),
		menuActionByCmd(t, "6-backups", "backup restore"),
	} {
		if !menuActionApplicable(data, action) {
			t.Errorf("read-only diagnostic %q should remain reachable before install", action.cmd)
		}
	}
}

func TestMenuLocalXrayActionsDisabledForRelayRole(t *testing.T) {
	data := menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataKnown, Value: true},
		Role:         menuDataValue[string]{State: menuDataKnown, Value: "relay"},
		Inbounds:     menuDataValue[[]menuDailyInbound]{State: menuDataNotApplicable},
	}
	for _, action := range []menuChoice{
		menuActionByCmd(t, "3", "xray guard show"),
		menuActionByCmd(t, "3", "xray balance list"),
	} {
		if menuActionApplicable(data, action) {
			t.Errorf("relay role incorrectly enabled local-Xray action %q", action.cmd)
		}
		if got := menuActionState(data, action); got != menuDataNotApplicable {
			t.Errorf("relay state for %q = %q, want not-applicable", action.cmd, got)
		}
	}
}

func TestMenuComponentUpdateUsesItsOwnSignedChannel(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	managerRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { managerRequests++ }))
	defer server.Close()
	managerURL := server.URL + "/go-manager-release.json"
	if _, err := release.Configure(context.Background(), root, managerURL, "opt/idleleo/bin/idleleo"); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n2\n2\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("component update menu rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.component.manifestMissing"))) ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.component.channel.setupHint"))) ||
		strings.Contains(text, menuComparableText("idleleo update component configure --manifest-url URL")) {
		t.Fatalf("menu did not explain the in-menu signed channel setup: %q", out.String())
	}
	if strings.Contains(out.String()+errOut.String(), managerURL) {
		t.Fatalf("menu leaked or reused the Go manager channel URL: %q", out.String())
	}
	if managerRequests != 0 {
		t.Fatalf("read-only channel lookup made %d requests to the Go manager endpoint", managerRequests)
	}
}

func TestMenuComponentPreflightStableDetailsAreLocalized(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		serviceSource := "preflight never replaces the artifact or restarts a service; run `idleleo update xray` to activate"
		got := menuComponentPreflightDetail(lang, "xray", serviceSource)
		want := i18n.T(lang, "menu.component.preflight.serviceStarts", "xray")
		if got != want || !strings.Contains(got, "idleleo update xray") {
			t.Errorf("%s service detail=%q, want %q with command", lang, got, want)
		}
		clientSource := "requires an activated service and a real client; check after activation with `idleleo doctor --deep`"
		got = menuComponentPreflightDetail(lang, "xray", clientSource)
		want = i18n.T(lang, "menu.component.preflight.clientConnects")
		if got != want || !strings.Contains(got, "idleleo doctor --deep") {
			t.Errorf("%s client detail=%q, want %q with command", lang, got, want)
		}
		configSource := "candidate loaded the installed config"
		got = menuComponentPreflightDetail(lang, "xray", configSource)
		want = i18n.T(lang, "menu.component.preflight.configLoaded")
		if got != want || got == configSource && lang != "en" {
			t.Errorf("%s config-loaded detail=%q, want %q", lang, got, want)
		}
		unknown := "future stable diagnostic"
		if got := menuComponentPreflightDetail(lang, "xray", unknown); got != unknown {
			t.Errorf("%s unknown detail was rewritten: %q", lang, got)
		}
	}
}

func TestMenuUpdateStatusReportsUnconfiguredWithoutDetails(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", menuInstalledTestRoot(t), "--lang", "en"}, Options{
		In: strings.NewReader("6\n1\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("update status menu rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.update.status.notConfigured"))) {
		t.Fatalf("missing safe not-configured status and next step: %q", out.String())
	}
	if strings.Contains(out.String(), "manifestUrl") || strings.Contains(out.String(), "installPath") || strings.Contains(out.String(), "currentSha256") {
		t.Fatalf("update status leaked internal report fields: %q", out.String())
	}
}

func TestMenuUpdateStatusRedactsReleaseConfigurationDetails(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	statusRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		statusRequests++
	}))
	defer server.Close()
	manifestURL := server.URL + "/private/manifest-secret.json"
	installPath := "opt/private/idleleo-secret"
	if _, err := release.Configure(context.Background(), root, manifestURL, installPath); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n1\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("update status menu rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.update.status.configured"))) ||
		!strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.unknown"))) {
		t.Fatalf("status omitted configured channel or unknown current version: %q", out.String())
	}
	for _, secret := range []string{manifestURL, server.URL, "private", "go", "manifestUrl", "installPath", "currentSha256"} {
		if strings.Contains(out.String()+errOut.String(), secret) {
			t.Errorf("status leaked %q: output=%q stderr=%q", secret, out.String(), errOut.String())
		}
	}
	if statusRequests != 0 {
		t.Fatalf("read-only update status performed %d network requests", statusRequests)
	}
}

func TestMenuUpdateCheckUsesCoreAndRedactsManifestFailure(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"invalid":true}`))
	}))
	defer server.Close()
	manifestURL := server.URL + "/private-manifest-secret.json"
	if _, err := release.Configure(context.Background(), root, manifestURL, "opt/private/idleleo-secret"); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n1\n2\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("update check menu rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.error"))) ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.check.manifestUnverified"))) {
		t.Fatalf("update check failure did not show a localized reason and next step: %q", out.String())
	}
	if strings.Contains(out.String()+errOut.String(), server.URL) || strings.Contains(out.String()+errOut.String(), "private-manifest-secret") {
		t.Fatalf("update check leaked manifest details: output=%q stderr=%q", out.String(), errOut.String())
	}
}

func TestMenuUpdateApplyDefaultsToCancelAfterVerifiedPrecheck(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	server, requests := menuSignedReleaseServer(t, "0.9.0")
	defer server.Close()
	if _, err := release.Configure(context.Background(), root, server.URL+"/manifest.json", "opt/idleleo/bin/idleleo"); err != nil {
		t.Fatal(err)
	}
	installPath := filepath.Join(root, "opt/idleleo/bin/idleleo")
	if err := os.MkdirAll(filepath.Dir(installPath), 0o755); err != nil {
		t.Fatal(err)
	}
	oldBinary := []byte("existing test manager binary\n")
	if err := os.WriteFile(installPath, oldBinary, 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n1\n3\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("update apply cancellation rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.apply.confirm"))) ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.confirm.defaultNo"))) ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.apply.cancelled"))) ||
		!strings.Contains(text, "0.9.0") ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.check.verified"))) {
		t.Fatalf("update apply was not an explicit default-No confirmation: %q", out.String())
	}
	if requests.manifests != 1 || requests.assets != 1 {
		t.Fatalf("cancel should perform only pre-check; requests=%+v", requests)
	}
	got, err := os.ReadFile(installPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, oldBinary) {
		t.Fatalf("cancelled update changed manager binary: %q", got)
	}
}

func TestMenuUpdateApplyStopsWhenReleaseIsAlreadyCurrent(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	server, requests := menuSignedReleaseServer(t, "1.2.3")
	defer server.Close()
	if _, err := release.Configure(context.Background(), root, server.URL+"/manifest.json", "opt/idleleo/bin/idleleo"); err != nil {
		t.Fatal(err)
	}
	state, err := json.Marshal(release.State{
		SchemaVersion: 1, Version: "1.2.3", SHA256: strings.Repeat("a", 64), AppliedAt: "2026-11-30T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, release.StateRel, state, 0o600)

	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n1\n3\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("up-to-date apply route rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.check.upToDate"))) ||
		!strings.Contains(text, "1.2.3") || strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.apply.confirm"))) {
		t.Fatalf("up-to-date release did not stop before confirmation: %q", out.String())
	}
	if requests.manifests != 1 || requests.assets != 1 {
		t.Fatalf("up-to-date result should only perform pre-check; requests=%+v", requests)
	}
}

func TestMenuUpdateApplyStopsOnFailedPrecheck(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	manifestRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		manifestRequests++
		_, _ = w.Write([]byte(`{"invalid":true}`))
	}))
	defer server.Close()
	if _, err := release.Configure(context.Background(), root, server.URL+"/private-manifest.json", "opt/idleleo/bin/idleleo"); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n1\n3\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("failed update precheck rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	text := out.String() + errOut.String()
	if !strings.Contains(menuComparableText(text), menuComparableText(i18n.T("en", "menu.update.error"))) ||
		strings.Contains(menuComparableText(text), menuComparableText(i18n.T("en", "menu.update.apply.confirm"))) ||
		strings.Contains(text, server.URL) {
		t.Fatalf("failed precheck must show only a safe error and must not confirm/apply: %q", text)
	}
	if manifestRequests != 1 {
		t.Fatalf("failed precheck fetched manifest %d times, want exactly once and no apply", manifestRequests)
	}
}

func TestMenuUpdateApplyRequiresConfirmationAndCallsSharedCore(t *testing.T) {
	root := menuInstalledTestRoot(t)
	markSandbox(t, root)
	server, requests := menuSignedReleaseServer(t, "0.9.0")
	defer server.Close()
	if _, err := release.Configure(context.Background(), root, server.URL+"/manifest.json", "opt/idleleo/bin/idleleo"); err != nil {
		t.Fatal(err)
	}
	installPath := filepath.Join(root, "opt/idleleo/bin/idleleo")
	if err := os.MkdirAll(filepath.Dir(installPath), 0o755); err != nil {
		t.Fatal(err)
	}
	oldBinary := []byte("existing test manager binary\n")
	if err := os.WriteFile(installPath, oldBinary, 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("6\n1\n3\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("update apply core route rc=%d stderr=%q output=%q", code, errOut.String(), out.String())
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.apply.confirm"))) ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.update.error"))) ||
		strings.Contains(out.String(), server.URL) {
		t.Fatalf("confirmed core apply did not retain safe result: %q", out.String())
	}
	if requests.manifests != 2 || requests.assets != 2 {
		t.Fatalf("apply must re-fetch and re-verify after pre-check; requests=%+v", requests)
	}
	got, err := os.ReadFile(installPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, oldBinary) {
		t.Fatalf("invalid ELF fixture unexpectedly replaced manager binary: %q", got)
	}
}

type menuReleaseRequestCounts struct {
	manifests int
	assets    int
}

func menuSignedReleaseServer(t *testing.T, version string) (*httptest.Server, *menuReleaseRequestCounts) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(t.TempDir(), "release-public.pem")
	if err := os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDLELEO_RELEASE_PUBKEY_FILE", publicPath)

	asset := []byte("menu release asset fixture")
	assetHash := sha256.Sum256(asset)
	manifest := release.Manifest{
		SchemaVersion: 1,
		Channel:       release.ChannelName,
		Version:       version,
		Assets: map[string]release.Asset{
			release.Platform(): {
				Name: "asset", SHA256: hex.EncodeToString(assetHash[:]), Size: int64(len(asset)),
			},
		},
	}
	unsigned, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := release.CanonicalManifest(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Signature = "ed25519:" + base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	counts := &menuReleaseRequestCounts{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			counts.manifests++
			_, _ = w.Write(manifestBytes)
		case "/asset":
			counts.assets++
			_, _ = w.Write(asset)
		default:
			http.NotFound(w, r)
		}
	}))
	return server, counts
}

func TestUninstalledMenuRecommendsAndRunsReadOnlyLegacyAudit(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var out, errOut bytes.Buffer
		root := t.TempDir()
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("m\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 {
			t.Fatalf("%s migration audit menu exit=%d stderr=%q", language, code, errOut.String())
		}
		normalized := strings.Join(strings.Fields(out.String()), " ")
		for _, key := range []string{"menu.home.doctor", "menu.home.migrationAudit"} {
			shortcut := strings.Join(strings.Fields(i18n.T(language, key)), " ")
			if !strings.Contains(normalized, shortcut) {
				t.Errorf("%s uninstalled home omitted safe next-step %q: %q", language, key, out.String())
			}
		}
		auditAction := strings.Join(strings.Fields(i18n.T(language, "menu.home.migrationAudit")), " ")
		auditTitle := strings.Join(strings.Fields(i18n.T(language, "menu.bridge.title")), " ")
		auditVerdict := strings.Join(strings.Fields(i18n.T(language, "menu.bridge.verdict.blocked")), " ")
		if !strings.Contains(normalized, auditAction) || !strings.Contains(normalized, auditTitle) || !strings.Contains(normalized, auditVerdict) {
			t.Errorf("%s did not reach the real structured read-only legacy audit: %q", language, out.String())
		}
		if strings.Contains(out.String(), "verdict:") || strings.Contains(out.String(), "finding[") {
			t.Errorf("%s home migration shortcut printed raw audit fields: %q", language, out.String())
		}
		if errOut.Len() != 0 {
			t.Errorf("%s migration audit stderr=%q", language, errOut.String())
		}
	}
}

func TestMenuUninstallDefaultsToCancelAcrossLanguages(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuUninstallFixture(t)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("6\n5\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s uninstall cancellation exit=%d stderr=%q", language, code, errOut.String())
		}
		normalized := strings.Join(strings.Fields(out.String()), " ")
		if !strings.Contains(normalized, strings.Join(strings.Fields(i18n.T(language, "menu.confirm.uninstall")), " ")) ||
			!strings.Contains(normalized, strings.Join(strings.Fields(i18n.T(language, "menu.confirm.defaultNo")), " ")) {
			t.Errorf("%s uninstall confirmation was not localized/default-No: %q", language, out.String())
		}
		for _, rel := range []string{host.SandboxMarker, "usr/local/bin/xray", "etc/idleleo/v1/metadata.json", "etc/idleleo/conf/xray/config.json"} {
			if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
				t.Errorf("%s cancelled uninstall changed %s: %v", language, rel, err)
			}
		}
	}
}

func TestMenuUninstallUsesSharedCoreAndKeepsConfiguration(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuUninstallFixture(t)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("6\n5\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s confirmed uninstall exit=%d stderr=%q output=%q", language, code, errOut.String(), out.String())
		}
		normalized := menuComparableText(out.String())
		summary := menuComparableText(i18n.T(language, "menu.uninstall.resultSummary", 4, false, false, true))
		if !strings.Contains(normalized, summary) {
			t.Errorf("%s localized uninstall result summary missing %q: %q", language, summary, out.String())
		}
		for _, rel := range []string{"usr/local/bin/xray", "etc/idleleo/v1/metadata.json", "usr/local/nginx", "etc/idleleo/v1/nginx.json"} {
			if _, err := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(err) {
				t.Errorf("%s managed path %s remains after uninstall (err=%v)", language, rel, err)
			}
		}
		for _, rel := range []string{"etc/idleleo/conf/xray/config.json", "etc/idleleo/conf/nginx/site.conf"} {
			if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
				t.Errorf("%s configuration %s was not preserved: %v", language, rel, err)
			}
		}
	}
}

func TestMenuCertificateCleanupDefaultsToCancelAcrossLanguages(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuCertCleanupFixture(t)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("4\n5\n1\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s certificate cleanup cancellation exit=%d stderr=%q output=%q", language, code, errOut.String(), out.String())
		}
		text := menuComparableText(out.String())
		for _, key := range []string{"menu.certCleanup.impact", "menu.certCleanup.plan", "menu.confirm.certCleanup", "menu.confirm.defaultNo"} {
			message := i18n.T(language, key)
			if key == "menu.certCleanup.plan" {
				message = fmt.Sprintf(message, 2, 1)
			}
			if !strings.Contains(text, menuComparableText(message)) {
				t.Errorf("%s cleanup flow omitted localized %s: %q", language, key, out.String())
			}
		}
		for _, rel := range []string{"etc/idleleo/cert/xray.crt", "etc/idleleo/cert/xray.key", "etc/idleleo/cert/third-party.pem"} {
			if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
				t.Errorf("%s cancelled cleanup changed %s: %v", language, rel, err)
			}
		}
		if _, err := os.Stat(filepath.Join(root, "var/lib/idleleo/certclear")); !os.IsNotExist(err) {
			t.Errorf("%s cancelled cleanup wrote transaction state: %v", language, err)
		}
	}
}

func TestMenuCertificateCleanupUsesSharedCoreAndPreservesUnknownFiles(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := menuCertCleanupFixture(t)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language}, Options{
			In: strings.NewReader("4\n5\n1\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
		})
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%s confirmed certificate cleanup exit=%d stderr=%q output=%q", language, code, errOut.String(), out.String())
		}
		text := menuComparableText(out.String())
		if !strings.Contains(text, menuComparableText(fmt.Sprintf(i18n.T(language, "menu.certCleanup.done"), 2, 1))) {
			t.Errorf("%s cleanup result not localized or incorrect: %q", language, out.String())
		}
		for _, rel := range []string{"etc/idleleo/cert/xray.crt", "etc/idleleo/cert/xray.key"} {
			if _, err := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(err) {
				t.Errorf("%s managed unused cert %s remains (err=%v)", language, rel, err)
			}
		}
		if _, err := os.Stat(filepath.Join(root, "etc/idleleo/cert/third-party.pem")); err != nil {
			t.Errorf("%s unknown third-party file was removed: %v", language, err)
		}
		if strings.Contains(out.String(), "cert clear:") || strings.Contains(out.String(), `"dryRun"`) {
			t.Errorf("%s leaked CLI output through localized menu: %q", language, out.String())
		}
	}
}

func menuComparableText(value string) string {
	clean := stripTerminalControls(value)
	return strings.Join(strings.Fields(clean), "")
}

func menuActionByCmd(t *testing.T, page, cmd string) menuChoice {
	t.Helper()
	for _, action := range menuActions[page] {
		if action.cmd == cmd {
			return action
		}
	}
	t.Fatalf("menu action %q is missing from page %q", cmd, page)
	return menuChoice{}
}

func menuCertCleanupFixture(t *testing.T) string {
	t.Helper()
	root := menuInstalledTestRoot(t)
	for _, rel := range []string{"etc/idleleo/conf/nginx", "usr/local/nginx/conf"} {
		if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(rel string, body []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write(host.SandboxMarker, []byte(host.SandboxMarkerValue), 0o600)
	writeMenuDailyCertificate(t, root, time.Now().Add(45*24*time.Hour))
	cert, err := os.ReadFile(filepath.Join(root, "etc/idleleo/cert/xray.crt"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(root, "etc/idleleo/cert/xray.key"))
	if err != nil {
		t.Fatal(err)
	}
	write("etc/idleleo/cert/third-party.pem", []byte("unowned certificate"), 0o600)
	hash := func(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
	marker := "managed-by=idleleo\nformat=2\n" +
		"file=xray.crt\ttype=regular\tsha256=" + hash(cert) + "\n" +
		"file=xray.key\ttype=regular\tsha256=" + hash(key) + "\n"
	write("etc/idleleo/cert/.managed-by-idleleo", []byte(marker), 0o600)
	return root
}

func menuInstalledTestRoot(t *testing.T) string {
	t.Helper()
	return menuDailyNodeFixture(t, `{"inbounds":[{"tag":"main","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
}

func menuDailyRelayFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	metadata, err := json.Marshal(store.Metadata{
		SchemaVersion: 1, ActiveEngine: "xray", Role: "relay", TLS: "None",
		OwnedResources: []string{}, UpdatedAt: "2026-11-30T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, "etc/idleleo/v1/metadata.json", metadata, 0o600)
	return root
}

func menuUninstallFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel string, data []byte, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(host.SandboxMarker, []byte(host.SandboxMarkerValue), 0o600)
	config := []byte(`{"inbounds":[{"tag":"main","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws","security":"none"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	write("etc/idleleo/conf/xray/config.json", config, 0o600)
	metadata, err := json.Marshal(store.Metadata{
		SchemaVersion: 1, ActiveEngine: "xray", Role: "node", TLS: "None", Transport: "ws",
		RuntimeConfigPath: "etc/idleleo/conf/xray/config.json", RuntimeSHA256: store.HashBytes(config),
		OwnedResources: []string{"usr/local/bin/xray", "etc/idleleo/conf/xray/config.json"}, UpdatedAt: "2026-11-29T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	write("etc/idleleo/v1/metadata.json", metadata, 0o600)
	write("usr/local/bin/xray", []byte("test xray binary"), 0o755)
	write("usr/local/bin/idleleo", []byte("test manager binary"), 0o755)
	write("usr/local/nginx/sbin/nginx", []byte("test nginx binary"), 0o755)
	write("etc/idleleo/v1/nginx.json", []byte(`{"managed":true}`), 0o600)
	write("etc/idleleo/conf/nginx/site.conf", []byte("# retained fragment\n"), 0o600)
	return root
}

func TestMenuInvalidInputAndEOFAreBounded(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", t.TempDir(), "--lang", "en"}, Options{
		In: strings.NewReader(strings.Repeat("x", 17*1024) + "\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 2 || !strings.Contains(errOut.String(), "too long") {
		t.Fatalf("long input: code=%d stderr=%q", code, errOut.String())
	}
	var eofOut, eofErr bytes.Buffer
	code = Run(context.Background(), []string{"--root", t.TempDir(), "--lang", "en"}, Options{
		In: strings.NewReader(""), Out: &eofOut, Err: &eofErr, TTY: true,
	})
	if code != 0 || eofErr.Len() != 0 || !strings.Contains(eofOut.String(), "Get started") {
		t.Fatalf("EOF: code=%d out=%q err=%q", code, eofOut.String(), eofErr.String())
	}
}

func TestMenuReportsNonzeroCommandExitCode(t *testing.T) {
	var out, errOut bytes.Buffer
	dispatchMenuCommand(context.Background(), Options{Out: &out, Err: &errOut}, config{root: t.TempDir(), lang: "en"}, "invalid-command", nil)
	if !strings.Contains(errOut.String(), "exit code 2") {
		t.Fatalf("menu omitted non-zero command result: %q", errOut.String())
	}
}

func TestGenericFailureHasLocalizedSummaryAndPreservesDiagnostic(t *testing.T) {
	diagnostic := "lstat /sandbox/etc: no such file or directory"
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var errOut bytes.Buffer
		code := fail(Options{Err: &errOut}, config{lang: language}, fmt.Errorf("%s", diagnostic))
		if code != 1 {
			t.Errorf("%s generic failure code=%d, want 1", language, code)
		}
		if !strings.Contains(errOut.String(), i18n.T(language, "operation_failed", diagnostic)) {
			t.Errorf("%s missing localized summary or original diagnostic: %q", language, errOut.String())
		}
	}
}

func TestStatsMissingConfigUsesLocalizedSummaryAndStableExitCode(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := t.TempDir()
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--lang", language, "stats", "--json"}, Options{
			Out: &out, Err: &errOut,
		})
		if code != 3 {
			t.Errorf("%s stats missing-config code=%d, want 3 (stderr=%q)", language, code, errOut.String())
		}
		want := i18n.T(language, "stats.configUnavailable", filepath.Join(root, "etc/idleleo/conf/xray/config.json"))
		if errOut.String() != want {
			t.Errorf("%s stats error=%q, want localized summary %q", language, errOut.String(), want)
		}
		if out.Len() != 0 {
			t.Errorf("%s error text leaked to JSON stdout: %q", language, out.String())
		}
	}
}

func TestMenuBackupRestorePreviewsAndDefaultNoLeavesFilesUntouched(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	archive := filepath.Join(t.TempDir(), "state.tar.gz")
	if code, _, errOut := run(t, "--root", root, "backup", "create", "--out", archive, "--container"); code != 0 {
		t.Fatalf("backup create rc=%d stderr=%s", code, errOut)
	}
	config := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	original, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(append([]byte(nil), original...), '\n')
	if err := os.WriteFile(config, changed, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	input := fmt.Sprintf("6\n3\n3\n%s\n0\n0\n0\n", archive)
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu restore cancel rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	after, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, changed) {
		t.Fatal("default-No restore changed the live config")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/idleleo/backup")); !os.IsNotExist(err) {
		t.Fatalf("cancelled restore created a pre-restore backup: %v", err)
	}
	for _, want := range []string{"Dry run:", "entries checked", "Default is cancel", "Cancelled"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("restore preview/cancel feedback missing %q: %q", want, out.String())
		}
	}
	if strings.Contains(out.String(), "dry-run: files=") {
		t.Fatalf("menu exposed the raw duplicate dry-run summary: %q", out.String())
	}
}

func TestMenuBackupCreateRendersStructuredLocalizedResult(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	var out, errOut bytes.Buffer
	input := strings.NewReader("6\n3\n1\n1\n0\n")
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: input, Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu backup create rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	for _, expected := range []string{"Backup created", "files", "Archive:", "SHA-256:"} {
		if !strings.Contains(out.String(), expected) {
			t.Errorf("backup result omitted %q: %q", expected, out.String())
		}
	}
	if strings.Contains(out.String(), "archive=") || strings.Contains(out.String(), "files=") {
		t.Fatalf("menu exposed raw CLI report instead of structured result: %q", out.String())
	}
	entries, err := os.ReadDir(filepath.Join(root, "etc/idleleo/backup"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("menu did not create exactly one backup archive: entries=%d err=%v", len(entries), err)
	}
}

func TestMenuBackupCreateDefaultNoDoesNotCreateArchive(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	var out, errOut bytes.Buffer
	input := strings.NewReader("6\n3\n1\n0\n0\n0\n0\n")
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: input, Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("cancelled menu backup rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "Cancelled") {
		t.Fatalf("backup cancellation was not made visible: %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(root, "etc/idleleo/backup")); !os.IsNotExist(err) {
		t.Fatalf("default-No backup confirmation wrote an archive or directory: %v", err)
	}
}

func TestAdvancedInboundPortRouteHasNoInteractiveValidatorPrompt(t *testing.T) {
	for _, actions := range menuActions {
		for _, action := range actions {
			if action.mode == "change-port" || action.cmd == "change set-inbound-port" {
				t.Fatalf("legacy advanced inbound-port route is registered in ordinary menu: %+v", action)
			}
		}
	}
	// Ordinary user mutations derive the validator from the managed install;
	// only the explicit advanced CLI may ask for a validator/service override.
	source, err := os.ReadFile("menu.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{`"menu.prompt.validator"`, `"menu.prompt.service"`, `selected.mode == "change-port"`} {
		if strings.Contains(string(source), token) {
			t.Fatalf("menu.go retains unreachable low-level input/route %s", token)
		}
	}
}

func TestMenuExposesPublicEntryPortWithoutInboundPortShortcut(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[
			{"id":"11111111-1111-4111-8111-111111111111","email":"alice"}
		]},"streamSettings":{"network":"xhttp","security":"reality"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.action.publicPort")) {
		t.Fatalf("public-entry-port action missing: %q", out.String())
	}
	if strings.Contains(out.String(), i18n.T("en", "menu.action.changePort")) {
		t.Fatalf("advanced Xray inbound-port operation is exposed as a normal menu action: %q", out.String())
	}
}

func TestPublicPortResultsDoNotLeakFormatTokensAndSeparateCommitFromConnectivity(t *testing.T) {
	for _, tc := range []struct {
		state string
		want  string
	}{
		{state: "NO_CHANGE", want: i18n.T("en", "menu.result.noChange")},
		{state: "FAILED", want: i18n.T("en", "menu.port.result.uncommitted")},
		{state: "ROLLED_BACK", want: i18n.T("en", "menu.port.result.rollbackUnknown")},
		{state: "COMMITTED", want: i18n.T("en", "menu.port.result.partialTitle")},
	} {
		var out bytes.Buffer
		menuRenderPublicPortResult(Options{In: strings.NewReader(""), Out: &out}, config{root: "/", lang: "en"}, "8443", "9443", tc.state)
		if strings.Contains(out.String(), "%s") || !strings.Contains(out.String(), tc.want) {
			t.Errorf("state %q rendered incorrectly, want %q and no format tokens: %q", tc.state, tc.want, out.String())
		}
	}
}

func TestPublicPortOwnershipFailureDoesNotSuggestChangingThePort(t *testing.T) {
	for _, language := range []string{"en", "zh", "fr", "fa", "ru", "ko"} {
		coreReason := "this root is managed by the Bash installer (install_config.json); refusing to edit only the Go copy"
		result := menuPortResult{
			oldPort: "443", newPort: "8443",
			state: "FAILED · " + strings.TrimSpace(i18n.T(language, "operation_failed", coreReason)),
		}
		page, options, action := menuPublicPortResultPage(context.Background(), config{lang: language}, result)
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 80, Rows: 24}, menuResultPage(config{lang: language}, page, options))
		got := menuComparableText(out.String())
		if action != "doctor" {
			t.Errorf("%s: action=%q, want diagnostics", language, action)
		}
		if !strings.Contains(got, menuComparableText(i18n.T(language, "menu.port.result.ownershipNext"))) {
			t.Errorf("%s: ownership guidance missing: %q", language, got)
		}
		if !strings.Contains(got, menuComparableText(i18n.T(language, "menu.port.result.legacyOwnership"))) {
			t.Errorf("%s: ownership reason was not localized: %q", language, got)
		}
		if strings.Contains(got, menuComparableText(i18n.T(language, "menu.port.result.failedNext"))) || strings.Contains(got, menuComparableText(i18n.T(language, "menu.port.result.retry"))) {
			t.Errorf("%s: ownership conflict still suggests a retry or different port: %q", language, got)
		}
	}
}

func TestPublicPortFailureGuidanceMatchesFailureStage(t *testing.T) {
	for _, tc := range []struct {
		point string
		want  string
	}{
		{"reality-handshake", "menu.port.result.partialNext"},
		{"nginx-test", "menu.port.result.next.serviceValidation"},
		{"nginx-reload", "menu.port.result.next.serviceValidation"},
		{"xray-test", "menu.port.result.next.serviceValidation"},
		{"xray-restart", "menu.port.result.next.serviceValidation"},
		{"preflight", "menu.port.result.next.transactionFailure"},
		{"backup", "menu.port.result.next.transactionFailure"},
		{"", "menu.port.result.failedNext"},
	} {
		result := menuPortResult{state: "FAILED", failurePoint: tc.point}
		if got := menuPublicPortFailureGuidance(result); got != tc.want {
			t.Errorf("point %q guidance=%q want %q", tc.point, got, tc.want)
		}
	}
	for _, state := range []string{"RECOVERY_REQUIRED", "ROLLED_BACK"} {
		result := menuPortResult{state: state, failurePoint: "reality-handshake"}
		if got := menuPublicPortFailureGuidance(result); got != "menu.port.result.partialNext" {
			t.Errorf("%s must prioritize rollback/recovery verification, got %q", state, got)
		}
	}
	verifiedRollback := menuPortResult{state: "ROLLED_BACK", failurePoint: "reality-handshake", rollbackOK: true}
	if got := menuPublicPortFailureGuidance(verifiedRollback); got != "menu.port.result.next.realityHandshake" {
		t.Fatalf("verified rollback handshake guidance=%q", got)
	}
	verifiedTransactionRollback := menuPortResult{state: "ROLLED_BACK", failurePoint: "backup", rollbackOK: true}
	if got := menuPublicPortFailureGuidance(verifiedTransactionRollback); got != "menu.port.result.partialNext" {
		t.Fatalf("verified transaction rollback must not claim rollback state unknown: %q", got)
	}
	for _, tc := range []struct {
		result menuPortResult
		want   string
	}{
		{menuPortResult{state: "FAILED", failurePoint: "xray-test", reservedPort: 9443}, "menu.port.result.failedNext"},
		{menuPortResult{state: "FAILED", failurePoint: "xray-test", busyPort: 9443}, "menu.port.result.next.busyPort"},
	} {
		if got := menuPublicPortFailureGuidance(tc.result); got != tc.want {
			t.Errorf("reserved/busy priority got %q want %q", got, tc.want)
		}
	}
	if got := menuPublicPortFailureGuidance(menuPortResult{state: "FAILED", failurePoint: "future-stage"}); got != "menu.port.result.failedNext" {
		t.Fatalf("unknown stage guidance=%q", got)
	}
}

func TestPublicPortRealityFailurePageShowsStageAndNoBlanketPortRetry(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		cfg := config{lang: lang}
		raw := []byte(`{"failurePoint":"reality-handshake","realityProbe":"failed: dial tcp 203.0.113.10:9443 timeout","realityRollbackProbe":"ok: old link still completes a vless+reality handshake+request","backupDir":"/private/host/backup"}`)
		result := menuNewPortResult(cfg, "8443", "9443", "ROLLED_BACK", raw, nil)
		page, options, action := menuPublicPortResultPage(context.Background(), cfg, result)
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 40}, menuResultPage(cfg, page, options))
		got := menuComparableText(out.String())
		if !strings.Contains(got, menuComparableText(i18n.T(lang, "menu.port.result.next.realityHandshake"))) {
			t.Errorf("%s missing concise primary next action: %q", lang, out.String())
		}
		if strings.Contains(got, menuComparableText(i18n.T(lang, "menu.port.result.stage.realityHandshake"))) {
			t.Errorf("%s long stage explanation must stay out of the primary result: %q", lang, out.String())
		}
		detailRows := menuPortResultDetailRows(lang, &result)
		detailText := make([]string, 0, len(detailRows))
		for _, row := range detailRows {
			detailText = append(detailText, row.Text)
		}
		if !strings.Contains(menuComparableText(strings.Join(detailText, "\n")), menuComparableText(i18n.T(lang, "menu.port.result.stage.realityHandshake"))) {
			t.Errorf("%s failure stage was lost from Details", lang)
		}
		if strings.Contains(got, menuComparableText(i18n.T(lang, "menu.port.result.failedNext"))) {
			t.Errorf("%s still gives blanket choose-another-port advice: %q", lang, out.String())
		}
		if action != "doctor" {
			t.Errorf("%s action=%q, want diagnostics before another port attempt", lang, action)
		}
		if len(options) < 2 || options[0].Key != "D" || options[1].Key != "1" {
			t.Errorf("%s options=%+v, want D then secondary port retry", lang, options)
		}
		for _, leaked := range []string{"203.0.113.10", "/private/host/backup", "dial tcp"} {
			// Main page must not print raw probe/backup details; Details owns them.
			if strings.Contains(stripTestANSI(out.String()), leaked) {
				t.Errorf("%s main failure page leaked %q", lang, leaked)
			}
		}
		// result.detail intentionally retains the existing technical backup/probe
		// evidence for the on-demand Details page; this test makes no claim that
		// those advanced fields are redacted.
	}
}

func TestMenuShowResultPaginatesLongReportAndPreservesAction(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "24")
	longDetail := strings.Repeat("A long diagnostic sentence stays intact and wraps by words. ", 18)
	page := menuPage{
		Title: "Runtime diagnostics",
		Summary: []menuRow{
			{Text: "Diagnostics need attention", Tone: menuToneWarning, Card: true, Wrap: true},
			{Text: longDetail, Tone: menuToneMuted, Card: true, Wrap: true},
		},
	}
	input := strings.NewReader("n\np\nR\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	action := menuShowResult(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"}, page, []menuResultOption{{Key: "R", LabelKey: "menu.doctor.recheck"}}, "menu.back")
	if action != "R" {
		t.Fatalf("action=%q, want R after N/P", action)
	}
	text := stripTestANSI(out.String())
	if !strings.Contains(text, "1/2") || !strings.Contains(text, "2/2") {
		t.Fatalf("long result did not expose both page statuses:\n%s", text)
	}
	if strings.Count(text, "Diagnostics need attention") < 2 {
		t.Fatalf("headline was not retained on continuation pages:\n%s", text)
	}
	if !strings.Contains(text, i18n.T("en", "menu.doctor.recheck")) {
		t.Fatalf("fixed action disappeared from paged result:\n%s", text)
	}
}

func TestMenuUsersPaginationKeepsLargeRosterAndSelectedTarget(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, cols := range []int{40, 80} {
			t.Setenv("COLUMNS", strconv.Itoa(cols))
			t.Setenv("LINES", "24")
			cfg := config{lang: lang}
			users := make([]menuDailyUser, 30)
			rows := make([]menuRow, 30)
			for i := range users {
				users[i] = menuDailyUser{Index: i, DisplayName: fmt.Sprintf("user%02d", i+1), Primary: i == 0}
				label := users[i].DisplayName
				if i == 0 {
					label += " · " + i18n.T(lang, "menu.users.primary")
				}
				rows[i] = menuRow{Text: fmt.Sprintf("%d  %s", i+1, label), Card: true}
			}
			actions := []menuRow{
				{Text: "A  " + i18n.T(lang, "menu.users.compact.add"), Tone: menuToneAction},
				{Text: "S  " + i18n.T(lang, "menu.users.compact.share"), Tone: menuToneAction},
				{Text: "C  " + i18n.T(lang, "menu.users.compact.qr"), Tone: menuToneAction},
				{Text: "U  " + i18n.T(lang, "menu.users.compact.uuid"), Tone: menuToneAction},
				{Text: "R  " + i18n.T(lang, "menu.users.compact.remove"), Tone: menuToneAction},
			}
			caps := menuTerminalCaps{Columns: cols, Rows: 23}
			base := menuPage{
				Breadcrumb: i18n.T(lang, "menu.category.2"),
				Summary: []menuRow{
					{Text: fmt.Sprintf(i18n.T(lang, "menu.users.nodeSummaryCompact"), "Reality", len(users)), Wrap: true, Card: true},
					{Text: i18n.T(lang, "menu.users.chooseObject"), Wrap: true, Card: true},
				},
				Footer: menuShortcutRows(lang, caps, "0", "menu.back"),
			}
			_, _, pageCount := menuUsersPaginatedPage(cfg, caps, base, rows, actions, -1, 0)
			if pageCount < 2 {
				t.Fatalf("%s/%d: 30 users did not paginate at 24 rows", lang, cols)
			}
			for pageIndex := 0; pageIndex < pageCount; pageIndex++ {
				page, gotIndex, count := menuUsersPaginatedPage(cfg, caps, base, rows, actions, -1, pageIndex)
				if gotIndex != pageIndex || count != pageCount {
					t.Fatalf("%s/%d page identity=%d/%d want %d/%d", lang, cols, gotIndex, count, pageIndex, pageCount)
				}
				if got := len(pageRowsForCaps(page, caps, false)); got > caps.Rows {
					t.Errorf("%s/%d page %d has %d rows > %d", lang, cols, pageIndex+1, got, caps.Rows)
				}
				if len(page.Sections) != 2 || len(page.Sections[1].Rows) != len(actions) {
					t.Errorf("%s/%d page %d lost fixed actions", lang, cols, pageIndex+1)
				}
				if count > 1 {
					if len(page.Footer) != len(base.Footer) {
						t.Errorf("%s/%d page %d repeats N/P help outside the compact page status", lang, cols, pageIndex+1)
					}
					status := menuComparableText(i18n.T(lang, "menu.result.pageStatus", pageIndex+1, count))
					foundStatus := false
					for _, row := range page.Summary {
						if menuComparableText(row.Text) == status {
							foundStatus = true
							break
						}
					}
					if !foundStatus {
						t.Errorf("%s/%d page %d lost compact page status", lang, cols, pageIndex+1)
					}
				}
			}
			last, lastIndex, _ := menuUsersPaginatedPage(cfg, caps, base, rows, actions, 29, -1)
			if lastIndex != pageCount-1 || !strings.Contains(last.Sections[0].Rows[len(last.Sections[0].Rows)-1].Text, "30  user30") {
				t.Fatalf("%s/%d selected user30 not on last page %d", lang, cols, lastIndex)
			}
			// N/P is an explicit page request. A selected object on an earlier
			// page must not drag the operator back on every repaint.
			requested := pageCount - 1
			_, manualIndex, _ := menuUsersPaginatedPage(cfg, caps, base, rows, actions, 0, requested)
			if manualIndex != requested {
				t.Fatalf("%s/%d selected user1 overrode requested page %d, got %d", lang, cols, requested, manualIndex)
			}
		}
	}
}

func TestMenuUsersPaginationMeasuresLongNamesOnLaterPages(t *testing.T) {
	caps := menuTerminalCaps{Columns: 40, Rows: 23}
	cfg := config{lang: "en"}
	base := menuPage{
		Breadcrumb: "Users",
		Summary:    []menuRow{{Text: "Reality · 8443 · 30 users", Wrap: true, Card: true}},
		Footer:     menuShortcutRows("en", caps, "0", "menu.back"),
	}
	actions := []menuRow{{Text: "A  Add", Tone: menuToneAction}}
	rows := make([]menuRow, 30)
	for i := range rows {
		name := fmt.Sprintf("user%02d", i+1)
		if i >= 12 {
			name += "-" + strings.Repeat("abcdefgh", 10)
		}
		rows[i] = menuRow{Text: fmt.Sprintf("%d  %s", i+1, name), Card: true, Wrap: true}
	}
	_, _, count := menuUsersPaginatedPage(cfg, caps, base, rows, actions, -1, 0)
	if count < 2 {
		t.Fatalf("fixture did not paginate: count=%d", count)
	}
	for requested := 0; requested < count; requested++ {
		page, index, actualCount := menuUsersPaginatedPage(cfg, caps, base, rows, actions, -1, requested)
		if index != requested || actualCount != count {
			t.Fatalf("requested page %d got %d/%d", requested, index, actualCount)
		}
		if got := len(pageRowsForCaps(page, caps, false)); got > caps.Rows {
			t.Fatalf("page %d/%d has %d rows > %d", index+1, count, got, caps.Rows)
		}
	}
}

func TestMenuUsersPageSelectsGlobal30ForRemoveThenCancels(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "24")
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() { menuSessionLang = oldLang })
	users := make([]menuDailyUser, 30)
	for i := range users {
		users[i] = menuDailyUser{Index: i, DisplayName: fmt.Sprintf("user%02d", i+1), Primary: i == 0}
	}
	data := menuDailyData{Inbounds: menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{
		Index: 0, Tag: "Reality", Port: "8443", Network: "raw", Security: "reality",
		Users: menuDataValue[[]menuDailyUser]{State: menuDataKnown, Value: users},
	}}}}
	input := strings.NewReader("30\nr\n0\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	menuUsersPage(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"}, data, 0)
	text := stripTestANSI(out.String())
	if !strings.Contains(text, "user30") {
		t.Fatalf("remove confirmation did not target global user30:\n%s", text)
	}
	if !strings.Contains(text, i18n.T("en", "menu.cancelled")) {
		t.Fatalf("remove preview was not cancelled:\n%s", text)
	}
}

func TestUsersCompactActionsFit40ColumnsAt40Rows(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "40")
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		users := make([]menuDailyUser, 30)
		for i := range users {
			users[i] = menuDailyUser{Index: i, DisplayName: fmt.Sprintf("user%02d", i+1), Primary: i == 0}
		}
		data := menuDailyData{Inbounds: menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{
			Index: 0, Tag: "Reality", Users: menuDataValue[[]menuDailyUser]{State: menuDataKnown, Value: users},
		}}}}
		input := strings.NewReader("0\n")
		var out bytes.Buffer
		menuUsersPage(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &out, TTY: true}, config{lang: lang}, data, 0)
		text := stripTestANSI(out.String())
		for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
			if got := displayColumns(line); got > 40 {
				t.Errorf("%s 40x40 users line width %d: %q", lang, got, line)
			}
		}
	}
}

func TestUsersPromptAsksForObjectBeforeActions(t *testing.T) {
	users := []menuDailyUser{{Index: 0, DisplayName: "alice", Primary: true}, {Index: 1, DisplayName: "bob"}}
	data := menuDailyData{Inbounds: menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{
		Index: 0, Tag: "Reality", Users: menuDataValue[[]menuDailyUser]{State: menuDataKnown, Value: users},
	}}}}
	input := strings.NewReader("0\n")
	var out bytes.Buffer
	menuUsersPage(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &out, TTY: true}, config{lang: "en"}, data, 0)
	text := stripTestANSI(out.String())
	if !strings.Contains(text, i18n.T("en", "menu.users.promptShort")) {
		t.Fatalf("unselected users page did not ask for an object number at the prompt: %q", text)
	}
}

func TestMenuUsersPageClearsHiddenSelectionWhenPaging(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	t.Setenv("LINES", "24")
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() { menuSessionLang = oldLang })
	users := make([]menuDailyUser, 30)
	for i := range users {
		users[i] = menuDailyUser{Index: i, DisplayName: fmt.Sprintf("user%02d", i+1), Primary: i == 0}
	}
	data := menuDailyData{Inbounds: menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{
		Index: 0, Tag: "Reality", Port: "8443", Network: "raw", Security: "reality",
		Users: menuDataValue[[]menuDailyUser]{State: menuDataKnown, Value: users},
	}}}}
	input := strings.NewReader("2\nn\ns\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
	menuUsersPage(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"}, data, 0)
	rawText := stripTestANSI(out.String())
	pageStatus := i18n.T("en", "menu.result.pageStatus", 2, 4)
	statusAt := strings.LastIndex(rawText, pageStatus)
	if statusAt < 0 {
		t.Fatalf("N did not render page 2/4: %q", rawText)
	}
	pageStart := strings.LastIndex(rawText[:statusAt], i18n.T("en", "menu.category.2"))
	if pageStart < 0 {
		pageStart = 0
	}
	paged := rawText[pageStart:]
	if !strings.Contains(paged, "2/") || !strings.Contains(paged, i18n.T("en", "menu.users.selectFirst")) {
		t.Fatalf("N did not move to the next page and explain the cleared object selection:\n%s", paged)
	}
	if strings.Contains(paged, "▸") {
		t.Fatalf("hidden selected-object marker remained after paging:\n%s", paged)
	}
}

func TestPublicPortVerifiedRealityFailureOffersDirectDiagnostics(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		cfg := config{lang: lang}
		raw := []byte(`{"failurePoint":"reality-handshake","realityProbe":"failed: timeout","realityRollbackProbe":"ok: old client responds"}`)
		result := menuNewPortResult(cfg, "8443", "18445", "ROLLED_BACK", raw, nil)
		page, options, action := menuPublicPortResultPageWidth(context.Background(), cfg, result, 40)
		if action != "doctor" {
			t.Fatalf("%s: unreachable Reality path should lead with diagnostics, got %q", lang, action)
		}
		keys := map[string]bool{}
		for _, option := range options {
			keys[option.Key] = true
		}
		for _, key := range []string{"1", "D", "2"} {
			if !keys[key] {
				t.Errorf("%s: missing result action %s: %+v", lang, key, options)
			}
		}
		if len(options) == 0 || options[0].Key != "D" {
			t.Errorf("%s: diagnostics must precede another port retry: %+v", lang, options)
		}
		rendered := menuResultPage(cfg, page, options)
		info := renderTerminalMenuPage(io.Discard, menuTerminalCaps{Columns: 40, Rows: 24}, rendered)
		if info.NeedsScroll {
			t.Errorf("%s: verified failure result with direct diagnostics needs scrolling: %+v", lang, info)
		}
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 24}, rendered)
		text := menuComparableText(out.String())
		for _, want := range []string{
			i18n.T(lang, "menu.port.result.next.realityHandshake.compact"),
			i18n.T(lang, "menu.port.result.runDiagnostics"),
			i18n.T(lang, "menu.port.result.diagnostics"),
		} {
			if !strings.Contains(text, menuComparableText(want)) {
				t.Errorf("%s: result omits %q:\n%s", lang, want, out.String())
			}
		}
	}
}

func TestPublicPortPreviewRebuildsLanguageAfterLinksPage(t *testing.T) {
	oldShareURI := menuPortShareURI
	oldLang := menuSessionLang
	t.Cleanup(func() { menuPortShareURI = oldShareURI; menuSessionLang = oldLang })
	menuPortShareURI = func(_ context.Context, _ Options, _ config, _ int, port, _, _ string) (string, error) {
		return "vless://user@share.example.test:" + port, nil
	}
	input := strings.NewReader("s\nl\n2\n0\n0\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
	page := menuPublicPortPreviewPage(config{lang: "zh"}, "8443", "18445", "Reality + raw", true)
	result := menuPortResult{oldPort: "8443", newPort: "18445", inbound: 0, users: []string{"alice"}, host: "share.example.test"}
	rebuilds := 0
	confirmed := menuPublicPortConfirm(t.Context(), bufio.NewScanner(input), opts, config{lang: "zh"}, page, result, func(c config) menuPage {
		rebuilds++
		if c.lang != "en" && rebuilds > 1 {
			t.Errorf("preview rebuild language=%q after switching to English", c.lang)
		}
		return menuPublicPortPreviewPageWidth(c, "8443", "18445", "Reality + raw", true, 80)
	})
	if confirmed {
		t.Fatal("final 0 unexpectedly confirmed the preview")
	}
	if rebuilds < 2 {
		t.Fatalf("preview was not rebuilt after returning from links: %d", rebuilds)
	}
	text := stripTestANSI(out.String())
	if !strings.Contains(text, i18n.T("en", "menu.publicPort.confirmAction")) || !strings.Contains(text, i18n.T("en", "menu.cancel.default")) {
		t.Fatalf("returned preview was not repainted in English: %q", text)
	}
}

func TestPublicPortResultKeysFollowDisplayedActions(t *testing.T) {
	failure := menuPortResult{oldPort: "8443", newPort: "18445", state: "ROLLED_BACK", failurePoint: "reality-handshake", rollbackOK: true, detail: []menuRow{{Text: "bounded detail"}}}
	for _, tc := range []struct{ key, want string }{
		{key: "1", want: "retry"},
		{key: "D", want: "doctor"},
		{key: "d", want: "doctor"},
		{key: "2", want: "details"},
	} {
		input := strings.NewReader(tc.key + "\n")
		var out bytes.Buffer
		got := menuShowPublicPortResult(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &out, TTY: true}, config{lang: "en"}, failure)
		if got != tc.want {
			t.Errorf("Reality failure key %s returned %q, want %q", tc.key, got, tc.want)
		}
	}
	success := menuPortResult{oldPort: "8443", newPort: "18445", state: "COMMITTED", committed: true, clientOK: true}
	input := strings.NewReader("1\n")
	var out bytes.Buffer
	if got := menuShowPublicPortResult(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &out, TTY: true}, config{lang: "en"}, success); got != "links" {
		t.Fatalf("success key 1 returned %q, want links", got)
	}
}

func TestPublicPortPlainStderrFailureKeepsDetailsAction(t *testing.T) {
	result := menuNewPortResult(config{lang: "zh"}, "8443", "18445", "FAILED", nil, []byte("validator permission denied"))
	rows := menuPortResultDetailRows("zh", &result)
	if len(rows) < 2 || !strings.Contains(rows[len(rows)-1].Text, "validator permission denied") {
		t.Fatalf("port summary or plain stderr detail lost: %+v", rows)
	}
	page, options, _ := menuPublicPortResultPage(context.Background(), config{lang: "zh"}, result)
	found := false
	for _, option := range options {
		if option.Key == "2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("details action removed despite stderr evidence: page=%+v options=%+v", page.Summary, options)
	}
}

func TestPublicPortResultDetailBuilderRebuildsLocalizedStage(t *testing.T) {
	result := menuNewPortResult(config{lang: "zh"}, "8443", "18445", "ROLLED_BACK", []byte(`{"changed":["publicPort"],"failurePoint":"reality-handshake","realityRollbackProbe":"ok: old link"}`), nil)
	if result.parsedReport == nil {
		t.Fatal("typed report was not retained")
	}
	zh := menuRowsText(menuPortResultDetailRows("zh", &result))
	en := menuRowsText(menuPortResultDetailRows("en", &result))
	if !strings.Contains(zh, i18n.T("zh", "menu.port.result.stage.realityHandshake")) || !strings.Contains(en, i18n.T("en", "menu.port.result.stage.realityHandshake")) {
		t.Fatalf("stage detail missing: zh=%q en=%q", zh, en)
	}
	if zh == en {
		t.Fatal("localized detail did not change with language")
	}
	for _, machine := range []string{"failurePoint: reality-handshake", "realityRollbackProbe: ok: old link"} {
		if !strings.Contains(zh, machine) || !strings.Contains(en, machine) {
			t.Fatalf("machine detail %q changed/disappeared: zh=%q en=%q", machine, zh, en)
		}
	}
}

func TestPublicPortVerifiedRealityFailureDRunsDiagnosticTask(t *testing.T) {
	original := menuDoctorLoadReport
	t.Cleanup(func() { menuDoctorLoadReport = original })
	doctorCalls := 0
	menuDoctorLoadReport = func(context.Context, Options, config) (doctor.Report, error) {
		doctorCalls++
		return doctor.Report{SchemaVersion: 1, Checks: []doctor.Check{{ID: "services", Status: doctor.StatusOK, Message: "active"}}}, nil
	}
	result := menuPortResult{oldPort: "8443", newPort: "18445", state: "ROLLED_BACK", failurePoint: "reality-handshake", rollbackOK: true}
	input := strings.NewReader("D\n0\n")
	scanner := bufio.NewScanner(input)
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	menuPublicPortTaskLoop(t.Context(), scanner, opts, config{lang: "en"}, menuDailyData{}, func(context.Context, *bufio.Scanner, Options, config, menuDailyData) (menuPortResult, bool) {
		return result, true
	})
	if doctorCalls != 1 {
		t.Fatalf("D opened doctor %d times, want exactly once", doctorCalls)
	}
}

func TestPublicPortInputRetriesInvalidValueWithoutDispatch(t *testing.T) {
	original := menuPortAttemptDispatch
	t.Cleanup(func() { menuPortAttemptDispatch = original })
	dispatchCalls := 0
	menuPortAttemptDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		dispatchCalls++
		return 0, []byte(`{"dryRun":true,"changed":["public-port"],"transport":"raw"}`), nil
	}
	input := strings.NewReader("abc\n70000\n18445\n0\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	data := menuDailyData{
		PublicPort:   menuDataValue[string]{State: menuDataKnown, Value: "8443"},
		NginxService: menuDataValue[string]{State: menuDataNotApplicable, ReasonCode: "nginx-not-managed"},
		Inbounds:     menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{Index: 0, Network: "raw", Security: "reality"}}},
	}
	_, ok := menuPublicPortAttempt(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"}, data)
	if ok {
		t.Fatal("cancelled preview unexpectedly returned a confirmed result")
	}
	if dispatchCalls != 1 {
		t.Fatalf("dispatch calls=%d, want one dry-run after valid input and no apply", dispatchCalls)
	}
	if count := strings.Count(out.String(), i18n.T("en", "menu.publicPort.prompt")); count != 3 {
		t.Fatalf("prompt count=%d, want initial plus one redraw after each of two invalid values:\n%s", count, out.String())
	}
	text := menuComparableText(out.String())
	for _, want := range []string{
		"8443",
		"reality + raw",
		"must be an integer between 1 and 65535",
		i18n.T("en", "menu.publicPort.confirmPrompt"),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Errorf("port input flow missing %q:\n%s", want, out.String())
		}
	}
}

func TestPublicPortUnknownTopologyBlocksBeforeDispatch(t *testing.T) {
	original := menuPortAttemptDispatch
	t.Cleanup(func() { menuPortAttemptDispatch = original })
	calls := 0
	menuPortAttemptDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		calls++
		return 0, []byte(`{"dryRun":true,"changed":["public-port"]}`), nil
	}
	for _, state := range []menuDataState{menuDataUnknown, menuDataError, menuDataAmbiguous, ""} {
		t.Run(string(state), func(t *testing.T) {
			input := strings.NewReader("18445\n")
			var out bytes.Buffer
			opts := Options{In: input, Out: &out, Err: &out}
			data := menuDailyData{
				PublicPort:   menuDataValue[string]{State: menuDataKnown, Value: "8443"},
				NginxService: menuDataValue[string]{State: state},
			}
			result, ok := menuPublicPortAttempt(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"}, data)
			if !ok || result.state != "TOPOLOGY_UNKNOWN" {
				t.Fatalf("result=%+v ok=%v, want retained topology block", result, ok)
			}
			page, options, action := menuPublicPortResultPage(t.Context(), config{lang: "en"}, result)
			text := menuRowsText(page.Summary)
			if !strings.Contains(text, i18n.T("en", "menu.port.result.topologyUnknown")) || action != "doctor" {
				t.Fatalf("topology result text=%q action=%q", text, action)
			}
			if len(options) == 0 || options[0].Action != "doctor" {
				t.Fatalf("topology block lacks diagnostic action: %+v", options)
			}
		})
	}
	if calls != 0 {
		t.Fatalf("dispatch calls=%d, want zero for unknown/error/ambiguous topology", calls)
	}
}

func TestPublicPortNarrowRealityGuidanceAvoidsOrphanedCheck(t *testing.T) {
	result := menuPortResult{state: "ROLLED_BACK", failurePoint: "reality-handshake", rollbackOK: true}
	page, _, _ := menuPublicPortResultPageWidth(t.Context(), config{lang: "zh"}, result, 40)
	text := menuRowsText(page.Summary)
	want := i18n.T("zh", "menu.port.result.next.realityHandshake.compact")
	if !strings.Contains(menuComparableText(text), menuComparableText(want)) {
		t.Fatalf("narrow page omitted compact guidance: %q", text)
	}
	for _, row := range pageRowsForCaps(page, menuTerminalCaps{Columns: 40, Rows: 24}, false) {
		trimmed := strings.TrimSpace(row.Text)
		if trimmed == "检查" || trimmed == "!" || trimmed == "✓" || trimmed == "。" || trimmed == "，" || trimmed == "；" {
			t.Fatalf("orphaned status/check/punctuation row %q in %+v", row.Text, page.Summary)
		}
	}
}

func TestPublicPortDirectTopologyStateMapping(t *testing.T) {
	for _, tc := range []struct {
		state      menuDataState
		direct     bool
		topologyOK bool
	}{
		{menuDataKnown, false, true},
		{menuDataNotApplicable, true, true},
		{menuDataUnknown, false, false},
		{menuDataError, false, false},
		{menuDataAmbiguous, false, false},
		{menuDataNotInstalled, false, false},
	} {
		direct, ok := menuPublicPortDirectTopology(tc.state)
		if direct != tc.direct || ok != tc.topologyOK {
			t.Errorf("state=%q => direct=%v known=%v, want %v/%v", tc.state, direct, ok, tc.direct, tc.topologyOK)
		}
	}
}

func TestPublicPortInputCancellationStaysUntilExplicitBack(t *testing.T) {
	input := strings.NewReader("0\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
	data := menuDailyData{PublicPort: menuDataValue[string]{State: menuDataKnown, Value: "8443"}}
	_, ok := menuPublicPortAttempt(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"}, data)
	if ok {
		t.Fatal("0 at port input unexpectedly continued")
	}
	text := menuComparableText(out.String())
	if count := strings.Count(text, menuComparableText(i18n.T("en", "menu.cancelled"))); count != 1 {
		t.Fatalf("cancel notice count=%d, want one: %s", count, out.String())
	}
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.result.return.nodes"))) {
		t.Fatalf("cancel frame did not offer explicit return: %s", out.String())
	}
}

func TestPublicPortPreviewShowsPortsAndHidesLinksUntilAsked(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		page := menuPublicPortPreviewPage(config{lang: language}, "8443", "9443", "xhttp", false)
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 80, Rows: 40}, page)
		got := menuComparableText(out.String())
		for _, expected := range []string{
			"8443", "9443", "xhttp",
			i18n.T(language, "menu.publicPort.clientWarn"),
			i18n.T(language, "menu.publicPort.precheck"),
			i18n.T(language, "menu.publicPort.showLinks"),
			i18n.T(language, "menu.publicPort.confirmAction"),
			i18n.T(language, "menu.cancel.default"),
			i18n.T(language, "menu.publicPort.linksHint"),
		} {
			if !strings.Contains(got, menuComparableText(expected)) {
				t.Errorf("%s public-port preview omitted %q: %q", language, expected, out.String())
			}
		}
		// The preview must never print a credential link before the user asks.
		if strings.Contains(out.String(), "vless://") {
			t.Errorf("%s public-port preview leaked a connection link: %q", language, out.String())
		}
	}
}

func TestPublicPortPreviewCompactSixLanguageFits24Rows(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		page := menuPublicPortPreviewPageWidth(config{lang: language}, "8443", "18445", "raw", true, 40)
		info := renderTerminalMenuPage(io.Discard, menuTerminalCaps{Columns: 40, Rows: 24}, page)
		if info.NeedsScroll {
			t.Errorf("%s compact port preview still needs scroll: %+v", language, info)
		}
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 24}, page)
		got := menuComparableText(out.String())
		for _, key := range []string{"menu.publicPort.compact.clientWarn", "menu.publicPort.compact.direct", "menu.publicPort.compact.precheck", "menu.publicPort.compact.showLinks", "menu.publicPort.confirmAction", "menu.cancel.default"} {
			if !strings.Contains(got, menuComparableText(i18n.T(language, key))) {
				t.Errorf("%s compact preview omitted %s: %q", language, key, out.String())
			}
		}
		if !strings.Contains(got, "8443") || !strings.Contains(got, "18445") {
			t.Errorf("%s compact preview lost old/new ports", language)
		}
	}
}

func TestPublicPortPreviewCancelDoesNotConfirm(t *testing.T) {
	page := menuPublicPortPreviewPage(config{lang: "en"}, "8443", "9443", "xhttp", false)
	var out, errOut bytes.Buffer
	input := strings.NewReader("0\n")
	if ok := menuPublicPortConfirm(context.Background(), bufio.NewScanner(input), Options{
		In: input, Out: &out, Err: &errOut, TTY: true,
	}, config{lang: "en"}, page, menuPortResult{oldPort: "8443", newPort: "9443"}); ok {
		t.Fatalf("public-port preview accepted a default-cancel response")
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.publicPort.confirmPrompt")) {
		t.Fatalf("preview did not render its confirm prompt: %q", out.String())
	}
}
func TestPublicPortPreviewLinksWaitForReturnBeforeConfirmation(t *testing.T) {
	oldShareURI := menuPortShareURI
	t.Cleanup(func() { menuPortShareURI = oldShareURI })
	menuPortShareURI = func(_ context.Context, _ Options, _ config, _ int, port, _, _ string) (string, error) {
		return "vless://user@share.example.test:" + port, nil
	}
	var out, errOut bytes.Buffer
	input := strings.NewReader("s\n0\n1\n")
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
	page := menuPublicPortPreviewPage(config{lang: "en"}, "8443", "18445", "Reality + raw", true)
	confirmed := menuPublicPortConfirm(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"}, page, menuPortResult{
		oldPort: "8443", newPort: "18445", inbound: 0, users: []string{"alice"}, host: "share.example.test",
	})
	if !confirmed {
		t.Fatal("S, 0, 1 did not return from the retained links page and confirm the preview")
	}
	if strings.Count(out.String(), i18n.T("en", "menu.publicPort.linksHeading")) == 0 {
		t.Fatalf("links heading was not rendered: %q", out.String())
	}
	if !strings.Contains(out.String(), "vless://user@share.example.test:8443") {
		t.Fatalf("links page did not retain/copy the requested URI: %q", out.String())
	}
}

func TestPublicPortResultPageOwnsSinglePrompt(t *testing.T) {
	result := menuPortResult{oldPort: "8443", newPort: "18445", state: "COMMITTED", committed: true, clientOK: true}
	page, options, _ := menuPublicPortResultPageWidth(context.Background(), config{lang: "en"}, result, 80)
	page = menuResultPage(config{lang: "en"}, page, options)
	page.Footer = menuResultPagerFooter("en", "menu.port.result.return", 0, 1, menuTerminalCaps{Columns: 80, Rows: 24})
	page.Prompt = i18n.T("en", "menu.prompt")
	caps := menuTerminalCaps{Columns: 80, Rows: 24}
	rows := pageRowsForCaps(page, caps, false)
	prompts := 0
	for _, row := range rows {
		if strings.Contains(row.Text, i18n.T("en", "menu.prompt")) {
			prompts++
			if strings.TrimSpace(row.Text) != i18n.T("en", "menu.prompt")+" ›" {
				t.Fatalf("result prompt lost its cursor: %q", row.Text)
			}
		}
	}
	if prompts != 1 {
		t.Fatalf("result page contains %d prompt rows, want exactly 1", prompts)
	}
}

func TestMenuShareHostRequiresExplicitDialAddress(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  string
		ok    bool
	}{
		{name: "host accepted", input: "node.example.net\n", want: "node.example.net", ok: true},
		{name: "cancel", input: "0\n", want: "", ok: false},
		{name: "empty rejected", input: "\n", want: "", ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			in := strings.NewReader(tc.input)
			scanner := bufio.NewScanner(in)
			got, ok := menuShareHost(context.Background(), scanner, Options{
				In: in, Out: &out, Err: &errOut, TTY: true,
			}, config{root: "/", lang: "en"})
			if got != tc.want || ok != tc.ok {
				t.Fatalf("menuShareHost(%q)=(%q,%t), want (%q,%t); out=%q err=%q",
					tc.input, got, ok, tc.want, tc.ok, out.String(), errOut.String())
			}
		})
	}
}

func TestMenuShareHostPromptIsLocalizedInAllLanguages(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		if !i18n.Complete(language) {
			t.Fatalf("%s catalog is incomplete", language)
		}
		if got := i18n.T(language, "menu.share.hostPrompt"); strings.Contains(got, "%!") || got == "" {
			t.Errorf("%s share host prompt is not a plain localized string: %q", language, got)
		}
	}
}

func TestPublicPortApplyStateUsesChangedFieldsWhenNoChangesFlagIsSet(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report string
		want   string
	}{
		{name: "public entry changed", report: `{"dryRun":false,"noChanges":true,"changed":["public-port"]}`, want: "COMMITTED"},
		{name: "actual no-op", report: `{"dryRun":false,"noChanges":true,"changed":[]}`, want: "NO_CHANGE"},
		{name: "config committed", report: `{"dryRun":false,"noChanges":false,"changed":["config"],"newSha256":"abc"}`, want: "COMMITTED"},
		{name: "dry run is not committed", report: `{"dryRun":true,"noChanges":false,"changed":["public-port"]}`, want: "UNKNOWN"},
		{name: "invalid report", report: `{`, want: "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := menuPublicPortApplyState([]byte(tc.report)); got != tc.want {
				t.Fatalf("menuPublicPortApplyState(%s)=%q, want %q", tc.report, got, tc.want)
			}
		})
	}
}

func TestPublicPortFailureStateNamesOnlyStableFailurePoint(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report string
		want   string
	}{
		{name: "validation point", report: `{"failurePoint":"xray-test"}`, want: "FAILED · xray-test"},
		{name: "control characters stripped", report: "{\"failurePoint\":\"reload\\u001b[31m\"}", want: "FAILED · reload[31m"},
		{name: "empty report", report: `{}`, want: "FAILED"},
		{name: "non-json output", report: `not json`, want: "FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := menuFailureState([]byte(tc.report)); got != tc.want {
				t.Fatalf("menuFailureState(%s)=%q, want %q", tc.report, got, tc.want)
			}
		})
	}
	// A rejected preview must render the old port and the uncommitted notice,
	// not a bare exit-code line.
	var out bytes.Buffer
	menuRenderPublicPortResult(Options{In: strings.NewReader(""), Out: &out}, config{root: "/", lang: "en"}, "8443", "9443", menuFailureState([]byte(`{"failurePoint":"xray-test"}`)))
	if !strings.Contains(out.String(), "8443") || !strings.Contains(out.String(), "xray-test") {
		t.Fatalf("rejected preview result lost the retained port or reason: %q", out.String())
	}
	if !strings.Contains(out.String(), "Choose a different public port and retry.") {
		t.Fatalf("failed result page omitted the next step: %q", out.String())
	}
}

func TestUserMutationConfirmationRetainsTargetInboundAndConsequences(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		page := menuUserChangeConfirmPage(language, "remove-user", "chosen-user", "Reality · vless · xhttp · 8443", true)
		var out, errOut bytes.Buffer
		input := strings.NewReader("0\n")
		if ok := menuConfirmPage(context.Background(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &errOut}, config{lang: language}, page); ok {
			t.Fatalf("%s user removal confirmation accepted a default-No response", language)
		}
		got := menuComparableText(out.String())
		for _, expected := range []string{
			"chosen-user", "Reality", "vless", "xhttp", "8443",
			i18n.T(language, "menu.category.2"),
			i18n.T(language, "menu.action.removeUser"),
			i18n.T(language, "menu.userChange.user"),
			i18n.T(language, "menu.userChange.removeNewConnections"),
			i18n.T(language, "menu.userChange.removeOtherUsers"),
			i18n.T(language, "menu.userChange.removeSessions"),
			i18n.T(language, "menu.userChange.removeApply"),
			i18n.T(language, "menu.confirm.rootUserChange"),
			i18n.T(language, "menu.userChange.confirmRemove"),
			i18n.T(language, "menu.cancel.default"),
		} {
			if !strings.Contains(got, menuComparableText(expected)) {
				t.Errorf("%s user confirmation omitted %q: %q", language, expected, out.String())
			}
		}
		if errOut.Len() != 0 {
			t.Errorf("%s confirmation wrote stderr: %q", language, errOut.String())
		}
	}
}

func TestRemoveUserConfirmationCompactHeightKeepsContextAndDefaultNo(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		page := menuUserChangeConfirmPage(language, "remove-user", "chosen-user", "VLESS-Reality-in · 8443", true, true)
		info := renderTerminalMenuPage(io.Discard, menuTerminalCaps{Columns: 40, Rows: 24}, page)
		if info.NeedsScroll {
			t.Errorf("%s compact removal confirmation still overflows: %+v", language, info)
		}
		var out bytes.Buffer
		renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 24}, page)
		got := menuComparableText(out.String())
		for _, expected := range []string{
			i18n.T(language, "menu.category.2"),
			i18n.T(language, "menu.action.removeUser"),
			i18n.T(language, "menu.userChange.user"),
			"chosen-user", "8443",
			i18n.T(language, "menu.userChange.removeNewConnections"),
			i18n.T(language, "menu.userChange.removeOtherUsers"),
			i18n.T(language, "menu.userChange.removeSessions"),
			i18n.T(language, "menu.userChange.removeApply"),
			i18n.T(language, "menu.userChange.confirmRemove"),
			i18n.T(language, "menu.cancel.default"),
		} {
			if !strings.Contains(got, menuComparableText(expected)) {
				t.Errorf("%s compact confirmation omitted %q: %q", language, expected, out.String())
			}
		}
	}
}

func TestUserMutationResultRendersTargetWithoutFormatArtifacts(t *testing.T) {
	var out bytes.Buffer
	menuRenderUserMutationResult(Options{In: strings.NewReader(""), Out: &out}, config{root: "/", lang: "en"}, "menu.action.addUser", "COMMITTED", "menu-qual@idleleo")
	rendered := out.String()
	if strings.Contains(rendered, "%!(EXTRA") || !strings.Contains(rendered, "Target: menu-qual@idleleo") || !strings.Contains(rendered, i18n.T("en", "menu.result.return")) {
		t.Fatalf("user result target rendered incorrectly: %q", rendered)
	}
}

func TestUserMutationFailurePreservesRollbackStateFromCore(t *testing.T) {
	for _, tc := range []struct {
		state string
		raw   string
	}{
		{state: "ROLLED_BACK", raw: `{"state":"ROLLED_BACK"}`},
		{state: "ROLLED_BACK", raw: `{"entry":{"state":"ROLLED_BACK"}}`},
		{state: "RECOVERY_REQUIRED", raw: `{"state":"RECOVERY_REQUIRED"}`},
	} {
		if got := menuUserMutationFailureState([]byte(tc.raw)); got != tc.state {
			t.Errorf("core state %q from %s was rendered as %q", tc.state, tc.raw, got)
		}
	}
	if got := menuUserMutationFailureState([]byte(`{"entry":{"state":"FAILED"}}`)); got != "FAILED" {
		t.Fatalf("unexpected state was not bounded to FAILED: %q", got)
	}
}

func menuTestPageText(page menuPage) string {
	var text strings.Builder
	for _, row := range page.Summary {
		text.WriteString(row.Text)
		text.WriteByte('\n')
	}
	for _, section := range page.Sections {
		for _, row := range section.Rows {
			text.WriteString(row.Text)
			text.WriteByte('\n')
		}
	}
	return text.String()
}

func TestUserMutationFailureKeepsReasonBehindExecutionDetails(t *testing.T) {
	raw := []byte(`{"entry":{"state":"ROLLED_BACK","reason":"validator rejected config"}}`)
	errRaw := []byte(`permission denied while opening /private/root/etc/idleleo/conf/xray/config.json`)
	failure := menuUserMutationFailureFromOutput("en", 7, raw, errRaw)
	if failure.state != "ROLLED_BACK" || failure.exitCode != 7 {
		t.Fatalf("failure=%+v, want rolled back and exit 7", failure)
	}
	if !strings.Contains(failure.detailText(), "validator rejected config") {
		t.Fatalf("transaction reason was lost: %+v", failure)
	}
	if strings.Contains(failure.detailText(), "/private/root") {
		t.Fatalf("technical path was not redacted from detail: %q", failure.detailText())
	}
	options := menuUserMutationFailureOptions("menu.action.addUser", failure, "new-user@example.test")
	if len(options) != 2 || options[0].Key != "D" || options[1].Key != "2" {
		t.Fatalf("failure options=%+v, want D diagnostics and 2 details", options)
	}
	page := menuUserMutationFailureResultPage(config{lang: "en"}, "menu.action.addUser", failure, "new-user@example.test")
	visible := menuTestPageText(page)
	if strings.Contains(visible, "validator rejected config") || strings.Contains(visible, "/private/root") {
		t.Fatalf("raw failure detail leaked onto primary result: %q", visible)
	}
}

func TestUserMutationFailureRetainsServiceRootCauseAfterVersionBanner(t *testing.T) {
	stderr := []byte("Xray 26.11.9 (Go 1.27)\n\nFailed to start Xray: service validation failed\n")
	failure := menuUserMutationFailureFromOutput("en", 9, nil, stderr)
	if !strings.Contains(failure.reason, "Failed to start Xray") {
		t.Fatalf("service root cause lost behind banner: %+v", failure)
	}
	if !strings.Contains(failure.detailText(), "Xray 26.11.9") || !strings.Contains(failure.detailText(), "Failed to start Xray") {
		t.Fatalf("bounded stderr details lost output lines: %q", failure.detailText())
	}
}

func TestUserMutationFailureUsesSpecificLineAfterLocalizedSummary(t *testing.T) {
	stderr := []byte("操作被拒绝。请查看下方原始诊断；不能据此认定变更已完成。\nemail already exists at index 1\n")
	failure := menuUserMutationFailureFromOutput("zh", 2, nil, stderr)
	want := i18n.T("zh", "menu.userChange.error.emailExists")
	if failure.reason != want {
		t.Fatalf("reason=%q, want %q", failure.reason, want)
	}
	page := menuUserMutationFailureResultPage(config{lang: "zh"}, "menu.action.addUser", failure, "r113u02")
	if text := menuComparableText(menuTestPageText(page)); !strings.Contains(text, menuComparableText(want)) {
		t.Fatalf("primary failure page omitted localized duplicate-email reason: %q", text)
	}
}

func TestMenuMaintenanceStableWarningsAreLocalizedWithoutHidingDetail(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for input, key := range map[string]string{
			"update lock is held by another process":                          "menu.backup.warning.updateLocked",
			"recovered before any file was replaced":                          "menu.backup.warning.recoveredBeforeReplace",
			"unknown restore journal state: RECOVERY_REQUIRED":                "menu.backup.warning.unknownState",
			"service apply failed: permission denied":                         "menu.backup.warning.serviceApplyFailed",
			"service restart and unit rebuild are skipped for a sandbox root": "menu.backup.warning.sandboxServicesSkipped",
			"recovery rollback failed: permission denied":                     "menu.backup.warning.recoveryRollbackFailed",
		} {
			got := menuMaintenanceWarningText(lang, input)
			if got == input && lang != "en" {
				t.Errorf("%s warning was not localized: %q", lang, input)
			}
			if key == "menu.backup.warning.unknownState" && !strings.Contains(got, "RECOVERY_REQUIRED") {
				t.Errorf("%s lost state enum: %q", lang, got)
			}
			if (key == "menu.backup.warning.serviceApplyFailed" || key == "menu.backup.warning.recoveryRollbackFailed") && !strings.Contains(got, "permission denied") {
				t.Errorf("%s lost bounded technical cause: %q", lang, got)
			}
		}
	}
}

func TestMenuMaintenanceFailureTitleMatchesActualTask(t *testing.T) {
	page := menuMaintenanceFailurePage(config{lang: "en"}, "menu.action.certIssue", []byte(`{"error":"acme failed"}`), nil)
	text := menuComparableText(menuTestPageText(page))
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.maintenance.result.failed"))) {
		t.Fatalf("generic failure heading missing: %q", text)
	}
	if strings.Contains(text, menuComparableText(i18n.T("en", "menu.backup.result.failed"))) {
		t.Fatalf("certificate failure was mislabeled as backup creation: %q", text)
	}
	if page.Title != i18n.T("en", "menu.action.certIssue") {
		t.Fatalf("failure title=%q", page.Title)
	}
}

func TestMenuBackupRestoreConfirmationUsesSharedRestoreCore(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	archive := filepath.Join(t.TempDir(), "state.tar.gz")
	if code, _, errOut := run(t, "--root", root, "backup", "create", "--out", archive, "--container"); code != 0 {
		t.Fatalf("backup create rc=%d stderr=%s", code, errOut)
	}
	config := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	original, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(append([]byte(nil), original...), '\n')
	if err := os.WriteFile(config, changed, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	input := fmt.Sprintf("6\n3\n3\n%s\n1\n0\n0\n", archive)
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu restore rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	after, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, original) {
		t.Fatal("confirmed restore did not restore the archived config")
	}
	entries, err := os.ReadDir(filepath.Join(root, "etc/idleleo/backup"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("confirmed restore did not retain a pre-restore backup: entries=%d err=%v", len(entries), err)
	}
	if !strings.Contains(out.String(), "restored=") || !strings.Contains(out.String(), "preBackup=") {
		t.Fatalf("restore outcome/pre-backup feedback missing: %q", out.String())
	}
}

func TestFarsiDefaultNoUsesAcceptedASCIIConfirmationDigit(t *testing.T) {
	text := i18n.T("fa", "menu.confirm.defaultNo")
	if !strings.Contains(text, "1") || strings.Contains(text, "۱") {
		t.Fatalf("Farsi confirmation must show the ASCII digit accepted by the menu parser: %q", text)
	}
}

func TestMenuPlainModesControlOnlySupportedTerminalFeatures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		term      string
		noColor   bool
		wantClear bool
	}{
		{name: "dumb disables all escape sequences", term: "dumb", noColor: true, wantClear: false},
		{name: "NO_COLOR keeps screen control but removes colour", term: "xterm", noColor: true, wantClear: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("COLUMNS", "40")
			t.Setenv("TERM", tc.term)
			if tc.noColor {
				t.Setenv("NO_COLOR", "1")
			}
			// bytes.Buffer has no terminal ioctl, so exercise the environment
			// policy directly; real PTY captures cover emitted clear frames.
			caps := menuTerminalCaps{TTY: true}
			term := strings.TrimSpace(os.Getenv("TERM"))
			_, noColor := os.LookupEnv("NO_COLOR")
			caps.Color = term != "" && term != "dumb" && !noColor
			caps.ScreenControl = term != "" && term != "dumb"
			if caps.ScreenControl != tc.wantClear {
				t.Fatalf("screen-control=%v, want %v", caps.ScreenControl, tc.wantClear)
			}
			if caps.Color {
				t.Fatalf("NO_COLOR/dumb mode enabled colour")
			}
			var out bytes.Buffer
			renderMenuPage(&out, caps, menuPage{Title: "plain"})
			if tc.wantClear && !strings.HasPrefix(out.String(), "\x1b[2J\x1b[H") {
				t.Fatalf("supported terminal did not clear before page: %q", out.String())
			}
			for _, sequence := range []string{"\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[36m"} {
				if strings.Contains(out.String(), sequence) {
					t.Fatalf("NO_COLOR emitted colour %q: %q", sequence, out.String())
				}
			}
			if tc.term == "dumb" && strings.Contains(out.String(), "\x1b[") {
				t.Fatalf("dumb terminal emitted escape sequence: %q", out.String())
			}
		})
	}
}

func TestTTYHelpWrapsByDisplayColumnsAndPreservesNonTTYOutput(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		var ttyOut bytes.Buffer
		printHelp(Options{Out: &ttyOut, TTY: true}, language)
		for lineNo, line := range strings.Split(strings.TrimSuffix(ttyOut.String(), "\n"), "\n") {
			if width := displayColumns(line); width > 40 {
				t.Errorf("%s help line %d is %d columns: %q", language, lineNo+1, width, line)
			}
		}
		if !strings.Contains(strings.Join(strings.Fields(ttyOut.String()), " "), "change set-inbound-port") {
			t.Errorf("%s wrapped help split or omitted the change command: %q", language, ttyOut.String())
		}

		var pipeOut bytes.Buffer
		printHelp(Options{Out: &pipeOut, TTY: false}, language)
		if want := i18n.T(language, "help", CurrentVersion()); pipeOut.String() != want {
			t.Errorf("%s non-TTY help changed: got %q, want %q", language, pipeOut.String(), want)
		}
	}
}

func TestMenuShowsMetadataBackedProtocolWithoutMutatingRoot(t *testing.T) {
	root := fixture(t)
	before := snapshot(t, root)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	// The design home shows the security mode and transport as one line instead
	// of separate "Role:"/"Transport:" labels; both still come from metadata.
	for _, want := range []string{"Reality + tcp"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("menu omitted metadata backed value %q: %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "Status: "+i18n.T("en", "menu.installed")) {
		t.Error("installed home repeated the redundant installation status")
	}
	if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
		t.Fatal("read-only home menu changed sandbox files")
	}
}

func TestInstalledHomeSeparatesConnectionSummaryOnWideTerminals(t *testing.T) {
	data := menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataKnown, Value: true},
		TLS:          menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
		Transport:    menuDataValue[string]{State: menuDataKnown, Value: "tcp"},
		XrayService:  menuDataValue[string]{State: menuDataKnown, Value: "active"},
		NginxService: menuDataValue[string]{State: menuDataKnown, Value: "active"},
		PublicPort:   menuDataValue[string]{State: menuDataKnown, Value: "443"},
		Certificate:  menuDataValue[menuCertificateInfo]{State: menuDataNotApplicable},
		Inbounds: menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{
			UserCount: menuDataValue[int]{State: menuDataKnown, Value: 3},
		}}},
	}
	render := func(columns int) string {
		t.Setenv("COLUMNS", strconv.Itoa(columns))
		t.Setenv("LINES", "24")
		var out bytes.Buffer
		renderHomeData(Options{In: strings.NewReader(""), Out: &out}, config{lang: "en"}, data)
		return out.String()
	}
	wide, compact := render(80), render(40)
	for name, frame := range map[string]string{"wide": wide} {
		if strings.ContainsAny(frame, "─│") {
			t.Fatalf("%s home should separate status groups with whitespace, not rules: %q", name, frame)
		}
		if !strings.Contains(frame, "Xray active") || !strings.Contains(frame, "Reality + tcp") {
			t.Fatalf("%s home lost the service/connection hierarchy: %q", name, frame)
		}
	}
	if !strings.Contains(compact, "Xray active") || !strings.Contains(compact, "Reality + tcp") {
		t.Fatalf("compact home lost the service/connection hierarchy: %q", compact)
	}
	if !strings.Contains(wide, "Reality + tcp") || !strings.Contains(wide, "Public port 443") || !strings.Contains(wide, "Users 3") {
		t.Fatalf("wide home lost live connection summaries: %q", wide)
	}
	plainWide := stripTerminalControls(wide)
	for _, pair := range [][2]string{
		{"Reality + tcp", "Public port 443"},
		{"Users 3", "Cert N/A"},
	} {
		found := false
		for _, line := range strings.Split(plainWide, "\n") {
			if strings.Contains(line, pair[0]) && strings.Contains(line, pair[1]) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("wide home facts were not paired on one line: %v\n%s", pair, plainWide)
		}
	}
}

func TestMenuUsersDirectSelectsInboundAndNeverDisplaysUUIDs(t *testing.T) {
	t.Setenv("LINES", "40")
	root := menuDailyNodeFixture(t, `{
		"inbounds": [
			{"tag":"first","port":443,"protocol":"vless","settings":{"clients":[
				{"id":"11111111-1111-4111-8111-111111111111","email":"alice"}
			]},"streamSettings":{"network":"xhttp","security":"reality"}},
			{"tag":"second","port":8443,"protocol":"vless","settings":{"clients":[
				{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}
			]},"streamSettings":{"network":"ws","security":"none"}}
		],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\n2\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	for _, want := range []string{"Select an inbound", "bob", i18n.T("en", "menu.users.hiddenCredentials")} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("user list omitted %q: %s", want, out.String())
		}
	}
	for _, secret := range []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("menu leaked a UUID: %s", out.String())
		}
	}
	usersHeading := "\n  Idleleo / Users\n"
	usersStart := strings.Index(out.String(), usersHeading)
	if usersStart < 0 {
		t.Fatalf("user list page missing: %q", out.String())
	}
	usersEnd := strings.Index(out.String()[usersStart+len(usersHeading):], "\n  Idleleo · Xray Manager")
	if usersEnd < 0 {
		t.Fatalf("user list did not return directly to home: %q", out.String())
	}
	usersPage := out.String()[usersStart : usersStart+len(usersHeading)+usersEnd]
	if got := strings.Count(usersPage, "0  Back"); got != 1 {
		t.Fatalf("user list must render one 0 Back footer, got %d: %q", got, usersPage)
	}
	if !strings.Contains(usersPage, "Choose an action") {
		t.Fatalf("user list input prompt missing: %q", usersPage)
	}
}

func TestMenuUsersDirectSingleInboundSkipsLegacyCategory(t *testing.T) {
	root := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"front","port":8443,"protocol":"vless","settings":{"clients":[
		{"id":"11111111-1111-4111-8111-111111111111","email":"alice"}
	]},"streamSettings":{"network":"raw","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("direct users exit=%d stderr=%q", code, errOut.String())
	}
	if strings.Contains(out.String(), i18n.T("en", "menu.inbound.select")) {
		t.Fatalf("single inbound should not add a selection step: %q", out.String())
	}
	if !strings.Contains(out.String(), "1  alice") || strings.Contains(out.String(), "▸ alice") || !strings.Contains(out.String(), "A  "+i18n.T("en", "menu.users.compact.add")) {
		t.Fatalf("2 did not open the object workspace directly without a redundant sole-user marker: %q", out.String())
	}
}

func TestMenuInboundSelectionRetriesInvalidInputInContext(t *testing.T) {
	root := menuDailyNodeFixture(t, `{"inbounds":[
		{"tag":"first","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"alice"}]},"streamSettings":{"network":"tcp","security":"reality"}},
		{"tag":"second","port":8443,"protocol":"vless","settings":{"clients":[{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}]},"streamSettings":{"network":"ws","security":"none"}}
	],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	data := readMenuDailyData(context.Background(), root, "en")
	var out, errOut bytes.Buffer
	index, ok := menuSelectInbound(context.Background(), bufio.NewScanner(strings.NewReader("invalid\n2\n")), Options{
		In: strings.NewReader(""), Out: &out, Err: &errOut,
	}, config{root: root, lang: "en"}, data)
	if !ok || index != data.Inbounds.Value[1].Index {
		t.Fatalf("inbound selection=%d, ok=%t; want second inbound %d", index, ok, data.Inbounds.Value[1].Index)
	}
	if strings.Count(out.String(), i18n.T("en", "menu.inbound.select")) != 1 || !strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("invalid choice should retry in the existing page; stdout=%q stderr=%q", out.String(), errOut.String())
	}
}

func TestMenuUserSelectionRetriesInvalidInputInContext(t *testing.T) {
	root := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[
		{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},
		{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}
	]},"streamSettings":{"network":"tcp","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	data := readMenuDailyData(context.Background(), root, "en")
	var out, errOut bytes.Buffer
	user, ok := menuSelectUser(context.Background(), bufio.NewScanner(strings.NewReader("invalid\n2\n")), Options{
		In: strings.NewReader(""), Out: &out, Err: &errOut,
	}, config{root: root, lang: "en"}, data, data.Inbounds.Value[0].Index, false)
	if !ok || user != "bob" {
		t.Fatalf("user selection=%q, ok=%t; want bob", user, ok)
	}
	if strings.Count(out.String(), i18n.T("en", "menu.users.select")) != 1 || !strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("invalid choice should retry in the existing page; stdout=%q stderr=%q", out.String(), errOut.String())
	}
}

func TestMenuLogTypeRetriesInvalidInputWithoutRedispatch(t *testing.T) {
	var out, errOut bytes.Buffer
	args, ok := menuArgs(context.Background(), bufio.NewScanner(strings.NewReader("invalid\n2\n")), Options{
		In: strings.NewReader(""), Out: &out, Err: &errOut,
	}, config{lang: "en"}, menuChoice{mode: "logs"})
	if !ok || !reflect.DeepEqual(args, []string{"--kind", "error"}) {
		t.Fatalf("log choice args=%v, ok=%t; want error log", args, ok)
	}
	if strings.Count(out.String(), i18n.T("en", "menu.logs.prompt")) != 2 || !strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("invalid selection should repeat only the contextual prompt; stdout=%q stderr=%q", out.String(), errOut.String())
	}
}

func TestMenuShareHostBlankInputRetries(t *testing.T) {
	var out, errOut bytes.Buffer
	host, ok := menuShareHost(context.Background(), bufio.NewScanner(strings.NewReader("\nedge.example.test\n")), Options{
		In: strings.NewReader(""), Out: &out, Err: &errOut,
	}, config{lang: "en"})
	if !ok || host != "edge.example.test" {
		t.Fatalf("share host=%q, ok=%t; want retried host", host, ok)
	}
	if strings.Count(out.String(), i18n.T("en", "menu.share.hostPrompt")) != 2 || !strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("blank share host should retry in context; stdout=%q stderr=%q", out.String(), errOut.String())
	}
}

func TestMenuValidShareHostRejectsURLsPortsAndInjection(t *testing.T) {
	valid := []string{"node.example.test", "203.0.113.10", "2001:db8::10", "[2001:db8::10]"}
	for _, host := range valid {
		if !menuValidShareHost(host) {
			t.Errorf("valid share host %q rejected", host)
		}
	}
	invalid := []string{
		"", "https://node.example.test", "node.example.test/path", "node.example.test?x=1",
		"node.example.test:443", "bad host.example", "user@example.test", "node\n.example",
		"[2001:db8::10", "2001:db8::10]", "-bad.example.test", "example..test",
		strings.Repeat("a", 64) + ".example.test",
	}
	for _, host := range invalid {
		if menuValidShareHost(host) {
			t.Errorf("invalid share host %q accepted", host)
		}
	}
}

func TestMenuShareHostInvalidURLRetriesBeforeDispatch(t *testing.T) {
	var out, errOut bytes.Buffer
	input := strings.NewReader("https://node.example.test\nedge.example.test\n")
	host, ok := menuShareHost(context.Background(), bufio.NewScanner(input), Options{
		In: strings.NewReader(""), Out: &out, Err: &errOut,
	}, config{lang: "en"})
	if !ok || host != "edge.example.test" {
		t.Fatalf("share host=%q ok=%t, want corrected host", host, ok)
	}
	if !strings.Contains(errOut.String(), i18n.T("en", "menu.share.hostInvalid")) {
		t.Fatalf("invalid URL did not show localized host error: %q", errOut.String())
	}
}

func TestMenuUsersLongNamesWrapAndRemainMeasured(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			caps := menuTerminalCaps{Columns: 40, Rows: 23}
			base := menuPage{
				Breadcrumb: i18n.T(lang, "menu.category.2"),
				Summary: []menuRow{{
					Text: fmt.Sprintf(i18n.T(lang, "menu.users.nodeSummaryCompact"), "Reality", 1),
					Wrap: true, Card: true,
				}},
				Footer: menuShortcutRows(lang, caps, "0", "menu.back"),
			}
			longName := "user-" + strings.Repeat("abcdefgh", 10)
			rows := []menuRow{{Text: "1  " + longName, Card: true, Wrap: true}}
			actions := []menuRow{{Text: "A  " + i18n.T(lang, "menu.users.compact.add"), Tone: menuToneAction}}
			page, _, count := menuUsersPaginatedPage(config{lang: lang}, caps, base, rows, actions, -1, 0)
			if count != 1 {
				t.Fatalf("one long user created %d pages", count)
			}
			if got := len(pageRowsForCaps(page, caps, false)); got > caps.Rows {
				t.Fatalf("long user page has %d rows > %d", got, caps.Rows)
			}
			var out bytes.Buffer
			info := renderTerminalMenuPage(&out, caps, page)
			if info.NeedsScroll {
				t.Fatalf("long user unexpectedly requires scrolling")
			}
			text := stripTestANSI(out.String())
			for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
				if got := displayColumns(line); got > caps.Columns {
					t.Fatalf("long user produced width %d > %d: %q", got, caps.Columns, line)
				}
			}
			if compact := menuComparableText(text); !strings.Contains(compact, menuComparableText("abcdefgh")) {
				t.Fatalf("wrapped long user content disappeared: %q", text)
			}
		})
	}
}

func TestAddUserCommittedResultOffersDirectShareOnlyWhenUsable(t *testing.T) {
	options := menuUserMutationResultOptions("menu.action.addUser", "COMMITTED", "new-user@example.test")
	if len(options) != 2 || options[0].Key != "1" || options[1].Key != "2" {
		t.Fatalf("committed add options=%+v, want share and details", options)
	}
	for _, tc := range []struct{ action, state, user string }{
		{"menu.action.addUser", "ROLLED_BACK", "new-user@example.test"},
		{"menu.action.addUser", "COMMITTED", ""},
		{"menu.action.removeUser", "COMMITTED", "old-user@example.test"},
		{"menu.action.userUUID", "COMMITTED", "user@example.test"},
	} {
		got := menuUserMutationResultOptions(tc.action, tc.state, tc.user)
		if len(got) != 1 || got[0].Key != "2" {
			t.Errorf("%s/%s/%q options=%+v, want details only", tc.action, tc.state, tc.user, got)
		}
	}
}

func TestMenuUUIDChangeCancelAndEOFNeverDispatch(t *testing.T) {
	for _, input := range []string{"2\n1\nu\n0\n0\n", "2\n1\nu\n"} {
		t.Run(fmt.Sprintf("input_%d_bytes", len(input)), func(t *testing.T) {
			root := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"alice"}]},"streamSettings":{"network":"tcp","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
			before := snapshot(t, root)
			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
				In: strings.NewReader(input), Out: &out, Err: &errOut, TTY: true,
			})
			if code != 0 || errOut.Len() != 0 {
				t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
			}
			if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
				t.Fatalf("UUID cancel/EOF dispatched a mutation: before=%v after=%v", before, after)
			}
			if strings.Contains(out.String(), "COMMITTED") {
				t.Fatalf("UUID cancel/EOF rendered a committed result: %q", out.String())
			}
		})
	}
}

func TestMenuAddUserBlankNameRetriesWithoutLeavingTask(t *testing.T) {
	root := menuDailyNodeFixture(t, `{"inbounds":[{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"existing"}]},"streamSettings":{"network":"tcp","security":"reality"}}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	before := snapshot(t, root)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\na\n\nnew-user\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || !strings.Contains(errOut.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("invalid name did not retry cleanly; exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	// The add-user task owns a dedicated input page; a blank answer retries the
	// same field in place instead of dropping back to the category menu.
	if got := strings.Count(out.String(), i18n.T("en", "menu.addUser.prompt")); got < 2 {
		t.Fatalf("add-user prompt should remain in context after blank input, shown %d times: %q", got, out.String())
	}
	if !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.addUser.uuidAutoWithAdvanced"))) {
		t.Fatalf("add-user page did not state that the UUID is generated: %q", out.String())
	}
	if strings.Count(out.String(), i18n.T("en", "menu.addUser.nameLabel")) != 0 {
		t.Fatalf("add-user page repeated the name label above its input prompt: %q", out.String())
	}
	if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
		t.Fatal("default-no confirmation after retried input changed sandbox files")
	}
}

func TestMenuAddUserUsesDefaultUUIDAndCancelStopsBeforeWrite(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[
			{"id":"11111111-1111-4111-8111-111111111111","email":"existing"}
		]},"streamSettings":{"network":"tcp","security":"reality"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out, errOut bytes.Buffer
	before := snapshot(t, root)
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\na\nalice@example.test\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.cancelled")) {
		t.Fatalf("cancel feedback missing: %s", out.String())
	}
	if strings.Contains(out.String(), i18n.T("en", "menu.prompt.uuidOptional")) || strings.Contains(out.String(), "Validator") {
		t.Fatalf("ordinary add flow exposed advanced UUID or validator input: %s", out.String())
	}
	if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
		t.Fatal("default-no add confirmation changed sandbox files")
	}
}

func TestMenuUserAddRendersTransactionWithoutCredentials(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[
			{"id":"11111111-1111-4111-8111-111111111111","email":"existing"}
		]},"streamSettings":{"network":"tcp","security":"reality"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	markSandbox(t, root)
	validator := filepath.Join(root, "usr/local/bin/xray")
	if err := os.MkdirAll(filepath.Dir(validator), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validator, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In:  strings.NewReader("2\na\nnew-user\n1\n0\n0\n"),
		Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "new-user") || !strings.Contains(out.String(), i18n.T("en", "menu.result.state.committed")) {
		t.Fatalf("safe transaction summary missing: %q", out.String())
	}
	if strings.Contains(out.String(), i18n.T("en", "menu.userChange.transaction", "COMMITTED")) {
		t.Fatalf("primary user result exposed raw transaction state: %q", out.String())
	}
	if strings.Contains(out.String(), i18n.T("en", "menu.prompt.uuidOptional")) || strings.Contains(out.String(), "Validator") {
		t.Fatalf("ordinary add flow exposed advanced UUID or validator input: %q", out.String())
	}
	for _, secret := range []string{"11111111-1111-4111-8111-111111111111"} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("menu mutation leaked a UUID: %q", out.String())
		}
	}
}

func TestMenuASCIIUsesEphemeralEnglishAndPlainOutput(t *testing.T) {
	root := t.TempDir()
	before := snapshot(t, root)
	t.Setenv("IDLELEO_ASCII", "1")
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "dumb")
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "zh"}, Options{
		In: strings.NewReader("0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	if strings.Contains(out.String(), string(rune(27))+"[") || !strings.Contains(out.String(), "Choose an action >") {
		t.Fatalf("ASCII override is not plain English output: %q", out.String())
	}
	if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
		t.Fatal("temporary ASCII language changed persistent state")
	}
}

func TestReadonlyResultFooterAdvertisesOnlyWorkingNavKeysAt40Columns(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		caps := menuTerminalCaps{Columns: 40, Rows: 23}
		rows := menuResultPagerNavFooter(lang, "menu.result.return", 0, 2, caps)
		page := menuPage{Footer: rows}
		rendered := pageRowsForCaps(page, caps, false)
		if len(rows) != 3 || len(rendered) > 3 {
			t.Fatalf("%s nav footer rows=%d rendered=%d, want two navigation rows plus one N/P row: %+v", lang, len(rows), len(rendered), rows)
		}
		for i := 0; i < 2; i++ {
			if displayColumns(rows[i].Text) > 38 {
				t.Fatalf("%s navigation row %d wrapped or exceeds 40 columns: %q", lang, i, rows[i].Text)
			}
		}
		text := menuComparableText(strings.Join(func() []string {
			var values []string
			for _, row := range rows {
				values = append(values, row.Text)
			}
			return values
		}(), "\n"))
		for _, key := range []string{"0", "?", "L", "N", "P"} {
			if !strings.Contains(text, key) {
				t.Errorf("%s footer omitted %s: %+v", lang, key, rows)
			}
		}
		for _, label := range []string{i18n.T(lang, "menu.nav.back.short"), i18n.T(lang, "menu.nav.help.short"), i18n.T(lang, "menu.language.short")} {
			if !strings.Contains(text, label) {
				t.Errorf("%s footer omitted short label %q: %+v", lang, label, rows)
			}
		}
		for _, row := range rendered {
			if displayColumns(row.Text) > 40 {
				t.Errorf("%s footer row width %d: %q", lang, displayColumns(row.Text), row.Text)
			}
		}
	}
}

func TestReadonlyResultLanguageAndHelpKeysRemainFunctional(t *testing.T) {
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() { menuSessionLang = oldLang })
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{name: "language", input: "L\n2\n0\n", want: "en"},
		{name: "help", input: "?\n0\n0\n", want: "zh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			menuSessionLang = ""
			input := strings.NewReader(tc.input)
			var out, errOut bytes.Buffer
			opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
			paint := func(cfg config) menuPage {
				return menuPage{Breadcrumb: i18n.T(cfg.lang, "menu.category.5"), Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.doctor.title"), Wrap: true}}}
			}
			cfg, action := menuReadonlyPaginatedResultLoop(context.Background(), bufio.NewScanner(input), opts, config{lang: "zh"}, paint, nil, "menu.result.return")
			if action != "" || cfg.lang != tc.want {
				t.Fatalf("cfg.lang=%q action=%q, want %q/return", cfg.lang, action, tc.want)
			}
			if strings.Contains(errOut.String(), i18n.T("zh", "menu.invalid")) {
				t.Fatalf("?/L produced invalid-input error: %q", errOut.String())
			}
			if tc.name == "help" && !strings.Contains(out.String(), i18n.T("zh", "menu.help")) {
				t.Fatalf("help key did not open help: %q", out.String())
			}
		})
	}
}

func TestUsersUnselectedObjectActionExplainsSelectionInEveryLanguage(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[
			{"id":"11111111-1111-4111-8111-111111111111","email":"primary"},
			{"id":"22222222-2222-4222-8222-222222222222","email":"second"}
		]},"streamSettings":{"network":"tcp","security":"reality"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	data := readMenuDailyData(context.Background(), root, "en")
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() { menuSessionLang = oldLang })
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, action := range []string{"s", "c", "u", "r"} {
			t.Run(lang+"/"+action, func(t *testing.T) {
				var out, errOut bytes.Buffer
				opts := Options{In: strings.NewReader(action + "\n2\n0\n"), Out: &out, Err: &errOut, TTY: true}
				menuUsersPage(context.Background(), bufio.NewScanner(opts.In), opts, config{lang: lang, root: root}, data, 0)
				if errOut.Len() != 0 {
					t.Fatalf("unexpected invalid/dispatch error: %q", errOut.String())
				}
				text := menuComparableText(out.String())
				notice := i18n.T(lang, "menu.users.selectFirst")
				if !strings.Contains(text, menuComparableText(notice)) {
					t.Fatalf("unselected %s did not show %q: %q", action, notice, text)
				}
				category := i18n.T(lang, "menu.category.2")
				last := text
				if idx := strings.LastIndex(text, menuComparableText(category)); idx >= 0 {
					last = text[idx:]
				}
				if strings.Contains(last, menuComparableText(notice)) {
					t.Fatalf("selection notice survived choosing an object: %q", last)
				}
				for _, unexpected := range []string{"menu.share.hostPrompt", "menu.addUser.uuidPrompt", "menu.confirm.remove"} {
					if keyText := i18n.T(lang, unexpected); keyText != unexpected && strings.Contains(text, keyText) {
						t.Fatalf("unselected action %s entered %s: %q", action, unexpected, text)
					}
				}
			})
		}
	}
}

func TestMenuASCIILanguageSwitchKeepsEveryTaskPageEnglish(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [{"tag":"front","port":443,"protocol":"vless","settings":{"clients":[]},
		"streamSettings":{"network":"tcp","security":"reality"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	before := snapshot(t, root)
	oldLang := menuSessionLang
	menuSessionLang = ""
	t.Cleanup(func() { menuSessionLang = oldLang })
	t.Setenv("IDLELEO_ASCII", "1")
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "dumb")
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root}, Options{
		In: strings.NewReader("L\n1\n2\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu rc=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if menuSessionLang != "en" {
		t.Fatalf("ASCII language switch recorded %q, want en", menuSessionLang)
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.users.compact.add")) || !strings.Contains(out.String(), "Users") {
		t.Fatalf("task page did not render English navigation: %q", out.String())
	}
	for _, fragment := range []string{"用户管理", "添加用户", "请选择", "???", "????"} {
		if strings.Contains(out.String(), fragment) {
			t.Fatalf("ASCII task flow contains non-English or replacement fragment %q: %q", fragment, out.String())
		}
	}
	if after := snapshot(t, root); !reflect.DeepEqual(before, after) {
		t.Fatal("ASCII language switch changed files")
	}
}

func TestDisplayColumnsCountsWideAndCombiningRunes(t *testing.T) {
	if got := displayColumns("한국어 e\u0301 فارسی"); got != 14 {
		t.Fatalf("display columns=%d", got)
	}
}

func TestLocalizedMenuAndRiskCopyFitSupportedWidths(t *testing.T) {
	for _, columns := range []int{40, 80, 120} {
		t.Setenv("COLUMNS", fmt.Sprint(columns))
		for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			cfg := config{root: t.TempDir(), lang: language}
			for _, render := range []func(Options, config){
				renderHome,
				func(opts Options, cfg config) { renderCategory(opts, cfg, "2") },
			} {
				var out bytes.Buffer
				render(Options{Out: &out}, cfg)
				for _, line := range strings.Split(out.String(), "\n") {
					if got := displayColumns(line); got > columns {
						t.Errorf("%s/%d-column menu line uses %d columns: %q", language, columns, got, line)
					}
				}
			}
			for _, key := range []string{"menu.confirm.removeUser", "menu.confirm.addUser", "menu.confirm.backup", "menu.confirm.defaultNo"} {
				var out bytes.Buffer
				writeWrapped(&out, i18n.T(language, key), columns)
				for _, line := range strings.Split(out.String(), "\n") {
					if got := displayColumns(line); got > columns {
						t.Errorf("%s/%d-column risk copy %s uses %d columns: %q", language, columns, key, got, line)
					}
				}
			}
		}
	}
}

func TestUninstalledHomeShowsFirstRunActionsAndGuidance(t *testing.T) {
	root := t.TempDir()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("i\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	normalized := menuComparableText(out.String())
	for _, want := range []string{
		i18n.T("en", "menu.home.installProxy"),
		i18n.T("en", "menu.home.installRelay"),
		// Choosing I now runs the real first-install flow instead of pointing at
		// the CLI, so the environment check and the node type are both visible.
		i18n.T("en", "menu.install.check.heading"),
		i18n.T("en", "menu.install.check.write"),
		i18n.T("en", "menu.install.type.heading"),
		i18n.T("en", "menu.install.type.reality"),
		i18n.T("en", "menu.cancelled"),
	} {
		if !strings.Contains(normalized, menuComparableText(want)) {
			t.Errorf("uninstalled home omitted %q: %q", want, out.String())
		}
	}
	// Cancelling the node-type question must not create a managed installation.
	if _, err := os.Stat(filepath.Join(root, "etc/idleleo/v1/metadata.json")); err == nil {
		t.Fatal("cancelled first install wrote installation metadata")
	}
	for _, inapplicable := range []string{
		"1  " + i18n.T("en", "menu.category.1"),
		"2  " + i18n.T("en", "menu.category.2"),
		"7  " + i18n.T("en", "menu.category.7"),
	} {
		if strings.Contains(normalized, menuComparableText(inapplicable)) {
			t.Errorf("first-run home must not present installed-only category %q as selectable: %q", inapplicable, out.String())
		}
	}
	for _, available := range []string{i18n.T("en", "menu.help"), i18n.T("en", "menu.language"), i18n.T("en", "menu.exit")} {
		if !strings.Contains(normalized, menuComparableText(available)) {
			t.Errorf("first-run footer lost safe global action %q: %q", available, out.String())
		}
	}
}

func TestUninstalledHomeRejectsInstalledOnlyNumericCategories(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", t.TempDir(), "--lang", "en"}, Options{
		In: strings.NewReader("1\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("uninstalled menu exit=%d stderr=%q", code, errOut.String())
	}
	if strings.Contains(out.String(), i18n.T("en", "menu.category.1")) {
		t.Fatalf("numeric category unexpectedly opened from first-run home: %q", out.String())
	}
	if !strings.Contains(errOut.String(), i18n.T("en", "menu.notApplicable")) {
		t.Fatalf("numeric category rejection should explain non-applicability: %q", errOut.String())
	}
}

func TestMenuInstallWarningRowKeepsNginxVersionInformational(t *testing.T) {
	version := menuInstallWarningRow("nginx version: nginx/1.30.6")
	if version.Tone != menuToneMuted || !strings.HasPrefix(version.Text, "i ") {
		t.Fatalf("Nginx version should render as neutral information: %#v", version)
	}
	warning := menuInstallWarningRow("managed nginx: local-IP guard skipped")
	if warning.Tone != menuToneWarning || !strings.HasPrefix(warning.Text, "! ") {
		t.Fatalf("actionable warning lost its warning treatment: %#v", warning)
	}
}

func TestMenuHomeTitleKeepsVersionInlineWithinCommonWidths(t *testing.T) {
	compact := menuHomeTitle("en", 40, "menu.title", false)
	if displayColumns(compact) > 40 || !strings.Contains(compact, CurrentVersion()) || !strings.HasPrefix(compact, "Idleleo ") {
		t.Fatalf("compact home title does not fit or include version: %q (%d columns)", compact, displayColumns(compact))
	}
	wide := menuHomeTitle("en", 80, "menu.title", false)
	if displayColumns(wide) > 80 || !strings.Contains(wide, CurrentVersion()) || !strings.Contains(wide, i18n.T("en", "menu.title")) {
		t.Fatalf("wide home title does not retain localized title and version: %q", wide)
	}
	compactRelay := menuHomeTitle("en", 40, "menu.home.title.relay", true)
	if displayColumns(compactRelay) > 40 || !strings.Contains(strings.ToLower(compactRelay), "relay") || !strings.Contains(compactRelay, CurrentVersion()) {
		t.Fatalf("compact relay title lost role or version: %q", compactRelay)
	}
}

func TestInstalledHomeUsesCompactApplicableServicePanel(t *testing.T) {
	data := menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataKnown, Value: true},
		XrayService:  menuDataValue[string]{State: menuDataKnown, Value: "active"},
		NginxService: menuDataValue[string]{State: menuDataNotApplicable},
		Transport:    menuDataValue[string]{State: menuDataKnown, Value: "tcp"},
		TLS:          menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
		PublicPort:   menuDataValue[string]{State: menuDataKnown, Value: "443"},
		Inbounds:     menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{UserCount: menuDataValue[int]{State: menuDataKnown, Value: 1}}}},
	}
	var out bytes.Buffer
	renderHomeInstalled(Options{Out: &out}, config{lang: "en"}, menuTerminalCaps{Columns: 80, Rows: 24, Color: true}, data)
	text := stripTestANSI(out.String())
	for _, forbidden := range []string{"Installed", "Nginx: not applicable", "Nginx: N/A"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("home panel kept redundant or long status %q: %q", forbidden, text)
		}
	}
	if !strings.Contains(text, "Xray active") || !strings.Contains(text, "Reality + tcp") || !strings.Contains(text, "Public port 443") {
		t.Fatalf("home panel omitted real applicable status: %q", text)
	}
	if strings.Contains(out.String(), "48;") || !strings.Contains(out.String(), "\x1b[32;1m●\x1b[0m") {
		t.Fatalf("healthy service should colour only its marker and keep the default background: %q", out.String())
	}

	data.NginxService = menuDataValue[string]{State: menuDataKnown, Value: "active"}
	out.Reset()
	renderHomeInstalled(Options{Out: &out}, config{lang: "en"}, menuTerminalCaps{Columns: 80, Rows: 24}, data)
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "Xray active") && strings.Contains(line, "Nginx active") {
			return
		}
	}
	t.Fatalf("two healthy service facts were not paired: %q", out.String())
}

func TestInstalledHomeWideFactsUseAlignedColumns(t *testing.T) {
	data := menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataKnown, Value: true},
		XrayService:  menuDataValue[string]{State: menuDataKnown, Value: "active"},
		NginxService: menuDataValue[string]{State: menuDataNotApplicable},
		Transport:    menuDataValue[string]{State: menuDataKnown, Value: "raw"},
		TLS:          menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
		PublicPort:   menuDataValue[string]{State: menuDataKnown, Value: "8443"},
		Inbounds:     menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{UserCount: menuDataValue[int]{State: menuDataKnown, Value: 3}}}},
		Certificate:  menuDataValue[menuCertificateInfo]{State: menuDataKnown, Value: menuCertificateInfo{RemainingDays: 67}},
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		page := menuHomeInstalledPage(config{lang: lang}, menuTerminalCaps{Columns: 80, Rows: 24}, data)
		aligned := 0
		for _, row := range page.Summary {
			if row.Aligned {
				aligned++
				if row.Wrap {
					t.Fatalf("%s aligned row also marked Wrap", lang)
				}
				if got := displayColumns(row.Text); got > 80 {
					t.Fatalf("%s aligned row width %d > 80", lang, got)
				}
			}
		}
		if aligned < 2 {
			t.Errorf("%s wide home aligned fact rows=%d, want service/connection/user-cert where localized values fit", lang, aligned)
		}
	}
}

func TestHomeFactPairUsesColumnsForRealShortStatus(t *testing.T) {
	a := menuRow{Text: "● Xray active · Nginx N/A"}
	b := menuRow{Text: "Reality + raw · Public port 8443"}
	if got := menuHomeFactPair(a, b, 80, true); len(got) != 1 || !got[0].Aligned || strings.Contains(got[0].Text, "·  ") {
		t.Fatalf("service pair did not use aligned columns: %+v", got)
	}
	users := menuRow{Text: "Users 1"}
	cert := menuRow{Text: "Cert N/A"}
	if got := menuHomeFactPair(users, cert, 80, true); len(got) != 1 || !got[0].Aligned {
		t.Fatalf("user/cert pair did not use aligned columns: %+v", got)
	}
	longA := menuRow{Text: strings.Repeat("long service state ", 4)}
	if got := menuHomeFactPair(longA, cert, 80, true); len(got) != 2 || got[0].Aligned {
		t.Fatalf("long left fact must fall back to separate rows: %+v", got)
	}
}

func TestInstalledHomeNarrowSummaryUsesThreeCompactFacts(t *testing.T) {
	data := menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataKnown, Value: true},
		XrayService:  menuDataValue[string]{State: menuDataUnknown},
		NginxService: menuDataValue[string]{State: menuDataUnknown},
		Transport:    menuDataValue[string]{State: menuDataKnown, Value: "raw"},
		TLS:          menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
		PublicPort:   menuDataValue[string]{State: menuDataKnown, Value: "8443"},
		Inbounds:     menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{UserCount: menuDataValue[int]{State: menuDataKnown, Value: 2}}}},
		Certificate:  menuDataValue[menuCertificateInfo]{State: menuDataNotApplicable},
	}
	var out bytes.Buffer
	renderHomeInstalled(Options{Out: &out}, config{lang: "en"}, menuTerminalCaps{Columns: 40, Rows: 24}, data)
	lines := strings.Split(stripTestANSI(out.String()), "\n")
	var facts []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Xray") || strings.HasPrefix(trimmed, "● Xray") || strings.HasPrefix(trimmed, "Reality") || strings.HasPrefix(trimmed, "Users") {
			facts = append(facts, trimmed)
		}
	}
	if len(facts) != 3 {
		t.Fatalf("narrow home facts=%d, want service/connection/users-cert three rows: %q", len(facts), facts)
	}
	for _, want := range []string{"Xray Unknown", "Nginx Unknown", "Reality + raw", "Public port 8443", "Users 2", "Cert N/A"} {
		if !strings.Contains(strings.Join(facts, "\n"), want) {
			t.Errorf("narrow home missing %q: %q", want, facts)
		}
	}
	if strings.Contains(out.String(), "Public entry port:") || strings.Contains(out.String(), "Certificate:") {
		t.Fatalf("narrow home retained long field labels: %q", out.String())
	}
}

func TestInstalledHomeSixLanguageFactsFitTerminalWidth(t *testing.T) {
	data := menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataKnown, Value: true},
		XrayService:  menuDataValue[string]{State: menuDataKnown, Value: "active"},
		NginxService: menuDataValue[string]{State: menuDataNotApplicable},
		Transport:    menuDataValue[string]{State: menuDataKnown, Value: "raw"},
		TLS:          menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
		PublicPort:   menuDataValue[string]{State: menuDataKnown, Value: "8443"},
		Inbounds:     menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{UserCount: menuDataValue[int]{State: menuDataKnown, Value: 2}}}},
		Certificate:  menuDataValue[menuCertificateInfo]{State: menuDataNotApplicable},
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, columns := range []int{40, 80} {
			t.Run(fmt.Sprintf("%s-%d", lang, columns), func(t *testing.T) {
				caps := menuTerminalCaps{Columns: columns, Rows: 24}
				page := menuHomeInstalledPage(config{lang: lang}, caps, data)
				rows := pageRowsForCaps(page, caps, false)
				if len(rows) > caps.Rows {
					t.Fatalf("home needs %d rows > %d; overflow=%q", len(rows), caps.Rows, page.OverflowNotice)
				}
				for _, row := range rows {
					if got := displayColumns(row.Text); got > columns {
						t.Fatalf("home line width %d > %d: %q", got, columns, row.Text)
					}
					if strings.Contains(row.Text, "menu.") {
						t.Fatalf("unresolved catalog key: %q", row.Text)
					}
				}
			})
		}
	}
}

func TestHomeNarrowFooterKeepsLanguageOnTheShortcutLine(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, ascii := range []bool{false, true} {
			rows := menuShortcutRows(lang, menuTerminalCaps{Columns: 40, Rows: 24, ASCII: ascii}, "0", "menu.exit")
			if len(rows) != 1 {
				t.Fatalf("%s ascii=%v 40-column footer wrapped into %d rows: %#v", lang, ascii, len(rows), rows)
			}
			for _, want := range []string{i18n.T(lang, "menu.exit"), i18n.T(lang, "menu.help"), i18n.T(lang, "menu.language.short")} {
				if !strings.Contains(rows[0].Text, want) {
					t.Errorf("%s ascii=%v narrow footer omitted %q: %q", lang, ascii, want, rows[0].Text)
				}
			}
		}
	}
}

func TestInstalledHomeNarrowPacksNotApplicableService(t *testing.T) {
	data := menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataKnown, Value: true},
		XrayService:  menuDataValue[string]{State: menuDataKnown, Value: "active"},
		NginxService: menuDataValue[string]{State: menuDataNotApplicable},
		Transport:    menuDataValue[string]{State: menuDataKnown, Value: "raw"},
		TLS:          menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
		PublicPort:   menuDataValue[string]{State: menuDataKnown, Value: "443"},
	}
	var out bytes.Buffer
	renderHomeInstalled(Options{Out: &out}, config{lang: "en"}, menuTerminalCaps{Columns: 40, Rows: 24}, data)
	if !strings.Contains(out.String(), "Xray active · Nginx N/A") {
		t.Fatalf("N/A service did not share the compact status row: %q", out.String())
	}
}

func TestUsersPageShowsTaskBarAndSelectsUser(t *testing.T) {
	t.Setenv("LINES", "40")
	root := menuDailyNodeFixture(t, `{
		"inbounds": [
			{"tag":"first","port":443,"protocol":"vless","settings":{"clients":[
				{"id":"11111111-1111-4111-8111-111111111111","email":"alice"}
			]},"streamSettings":{"network":"xhttp","security":"reality"}},
			{"tag":"second","port":8443,"protocol":"vless","settings":{"clients":[
				{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}
			]},"streamSettings":{"network":"ws","security":"none"}}
		],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\n2\n1\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	for _, want := range []string{
		"A  " + i18n.T("en", "menu.users.compact.add"),
		"S  " + i18n.T("en", "menu.users.action.share"),
		"R  " + i18n.T("en", "menu.action.removeUser"),
		"1  bob",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("users page omitted %q: %q", want, out.String())
		}
	}
}

func TestUsersPagePersianZeroReturns(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [{"tag":"first","port":443,"protocol":"vless","settings":{"clients":[
			{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},
			{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}
		]},"streamSettings":{"network":"xhttp","security":"reality"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	input := strings.NewReader("۰\n")
	var out bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &out, TTY: true}
	data := readMenuDailyData(context.Background(), root, "fa")
	menuUsersPage(context.Background(), bufio.NewScanner(input), opts, config{lang: "fa", root: root}, data, 0)
	if !strings.Contains(out.String(), i18n.T("fa", "menu.users.promptShort")) {
		t.Fatalf("Persian user prompt missing: %q", out.String())
	}
	if strings.Contains(out.String(), i18n.T("fa", "menu.invalid")) {
		t.Fatalf("Persian zero was rejected as invalid: %q", out.String())
	}
}

func TestAddUserEscapedZeroIsLiteralAndPlainZeroStillCancels(t *testing.T) {
	for _, tc := range []struct {
		name       string
		input      string
		wantOK     bool
		wantCancel bool
	}{
		{name: "escaped literal zero", input: `\0` + "\n1\n", wantOK: true},
		{name: "plain zero cancels", input: "0\n", wantCancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.NewReader(tc.input)
			var out bytes.Buffer
			opts := Options{In: input, Out: &out, Err: &out, TTY: true}
			data := menuDailyData{Inbounds: menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{Index: 0, Security: "reality", Network: "raw"}}}}
			_, args, ok := menuUserChange(context.Background(), bufio.NewScanner(input), opts, config{lang: "en"}, data, "add-user", 0, "")
			if ok != tc.wantOK {
				t.Fatalf("ok=%v, want %v; output=%q", ok, tc.wantOK, out.String())
			}
			if tc.wantOK {
				joined := strings.Join(args, " ")
				if !strings.Contains(joined, "--email 0") || strings.Contains(joined, `\0`) {
					t.Fatalf("args=%q do not bind literal email 0", args)
				}
			}
			if tc.wantCancel && !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.cancelled"))) {
				t.Fatalf("plain 0 did not show cancellation: %q", out.String())
			}
		})
	}
}

func TestUsersSelectedObjectIsNamedInSummary(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [{"tag":"first","port":443,"protocol":"vless","settings":{"clients":[
			{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},
			{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}
		]},"streamSettings":{"network":"xhttp","security":"reality"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out bytes.Buffer
	reader := strings.NewReader("2\n2\n0\n0\n")
	opts := Options{In: reader, Out: &out, Err: &out, TTY: true}
	data := readMenuDailyData(context.Background(), root, "en")
	menuUsersPage(context.Background(), bufio.NewScanner(reader), opts, config{lang: "en", root: root}, data, 0)
	lastFrame := out.String()
	if idx := strings.LastIndex(lastFrame, "\x1b[2J\x1b[H"); idx >= 0 {
		lastFrame = lastFrame[idx:]
	}
	if !strings.Contains(lastFrame, i18n.T("en", "menu.users.selected", "bob")) || !strings.Contains(lastFrame, "▸ bob") {
		t.Fatalf("selected user bob is not named in both summary and multi-user row marker: %q", lastFrame)
	}
	if !strings.Contains(menuComparableText(lastFrame), menuComparableText("Then choose S/C/U/R for this user")) {
		t.Fatalf("selected user summary does not explain the next object action: %q", lastFrame)
	}
}

func TestMenuProtocolOmitsLiteralNoneTLS(t *testing.T) {
	data := menuDailyData{
		TLS:       menuDataValue[string]{State: menuDataKnown, Value: "None"},
		Transport: menuDataValue[string]{State: menuDataKnown, Value: "ws"},
	}
	if got := menuProtocolText(data); got != "ws" {
		t.Fatalf("protocol=%q, want only ws without internal None", got)
	}
}

func TestWrappedNumericActionKeepsTwoColumnGutter(t *testing.T) {
	lines := wrapMenuDescription("  1  "+strings.Repeat("Update components and backups ", 4), 40)
	if len(lines) < 2 {
		t.Fatalf("expected a wrapped action: %q", lines)
	}
	if !strings.HasPrefix(lines[0], "  1  ") {
		t.Fatalf("numeric gutter collapsed: %q", lines[0])
	}
	for _, line := range lines {
		if width := displayColumns(line); width > 40 {
			t.Fatalf("wrapped line width %d: %q", width, line)
		}
	}
}

func TestMenuHomeUnknownServiceStateOffersDiagnostics(t *testing.T) {
	data := menuDailyData{Installation: menuDataValue[bool]{State: menuDataKnown, Value: true}}
	rows, ok := menuHomeAdvice("en", data)
	if !ok || len(rows) != 2 || !strings.Contains(rows[0].Text, i18n.T("en", "menu.home.unknownAdvice")) || rows[1].Text != "D  "+i18n.T("en", "menu.home.runDiagnostics") {
		t.Fatalf("unknown service advice=%+v ok=%v", rows, ok)
	}
	data.XrayService = menuDataValue[string]{State: menuDataKnown, Value: "active"}
	if _, ok := menuHomeAdvice("en", data); ok {
		t.Fatal("healthy known service unexpectedly produced unknown-state advice")
	}
}

func TestUsersPagePromptsForSelectionBeforeObjectActions(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [
			{"tag":"first","port":443,"protocol":"vless","settings":{"clients":[
				{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},
				{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}
			]},"streamSettings":{"network":"xhttp","security":"reality"}}
		],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\nS\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("menu exit=%d stderr=%q out=%q", code, errOut.String(), out.String())
	}
	if strings.Contains(out.String(), i18n.T("en", "menu.share.hostPrompt")) {
		t.Fatalf("uppercase S without selection entered the share host prompt: %q", out.String())
	}
	nodeSummary := fmt.Sprintf(i18n.T("en", "menu.users.nodeSummary"), "Reality · 443", 2)
	if !strings.Contains(strings.Join(strings.Fields(out.String()), " "), nodeSummary) {
		t.Fatalf("multi-user page omitted real node context %q: %q", nodeSummary, out.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.users.chooseObject")) {
		t.Fatalf("multi-user page did not prompt for an object selection and actions: %q", out.String())
	}
	if strings.Contains(out.String(), "Selected:") {
		t.Fatalf("multi-user page implicitly selected an object: %q", out.String())
	}
	lastFrame := out.String()
	if idx := strings.LastIndex(lastFrame, "\x1b[2J\x1b[H"); idx >= 0 {
		lastFrame = lastFrame[idx:]
	}
	for _, visible := range []string{"S  " + i18n.T("en", "menu.users.compact.share"), "C  " + i18n.T("en", "menu.users.compact.qr"), "U  " + i18n.T("en", "menu.users.compact.uuid"), "R  " + i18n.T("en", "menu.users.compact.remove")} {
		if !strings.Contains(lastFrame, visible) {
			t.Fatalf("object action should remain discoverable before selection %q: %q", visible, lastFrame)
		}
	}
	if !strings.Contains(lastFrame, "A  "+i18n.T("en", "menu.users.compact.add")) {
		t.Fatalf("add action missing before selection: %q", lastFrame)
	}
}

func TestUsersPageCompactHeightKeepsTitleAndActionsVisible(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			caps := menuTerminalCaps{Columns: 40, Rows: 24}
			actions := []menuRow{
				{Text: "A  " + i18n.T(lang, "menu.users.compact.add"), Tone: menuToneAction},
				{Text: "S  " + i18n.T(lang, "menu.users.compact.share"), Tone: menuToneAction},
				{Text: "C  " + i18n.T(lang, "menu.users.compact.qr"), Tone: menuToneAction},
				{Text: "U  " + i18n.T(lang, "menu.users.compact.uuid"), Tone: menuToneAction},
				{Text: "R  " + i18n.T(lang, "menu.users.compact.remove"), Tone: menuToneMuted},
			}
			page := menuPage{
				Breadcrumb: i18n.T(lang, "menu.category.2"),
				Summary: []menuRow{
					{Text: fmt.Sprintf(i18n.T(lang, "menu.users.nodeSummaryCompact"), "Reality · 8443", 2), Tone: menuToneMuted, Wrap: true},
				},
				Sections: []menuSection{
					{Rows: []menuRow{{Text: "1  ▸ primary-user · " + i18n.T(lang, "menu.users.primary")}, {Text: "2  visual-user"}}},
					{SeparatorBefore: true, Rows: actions},
				},
				Footer: menuShortcutRows(lang, caps, "0", "menu.back"),
			}
			rows := pageRowsForCaps(page, caps, false)
			var text strings.Builder
			for _, row := range rows {
				text.WriteString(row.Text)
				text.WriteByte('\n')
			}
			for _, want := range []string{i18n.T(lang, "menu.category.2"), "Reality", "8443", "visual-user", i18n.T(lang, "menu.users.compact.add"), i18n.T(lang, "menu.users.compact.remove")} {
				if !strings.Contains(text.String(), want) {
					t.Errorf("compact page omitted %q:\n%s", want, text.String())
				}
			}
			if len(rows) > caps.Rows {
				t.Fatalf("compact users page needs %d rows > %d; title would scroll away:\n%s", len(rows), caps.Rows, text.String())
			}
		})
	}
}

func TestUsersPagePrimaryConstraintIsShortBeforeAttemptingRemove(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [
			{"tag":"first","port":8443,"protocol":"vless","settings":{"clients":[
				{"id":"11111111-1111-4111-8111-111111111111","email":"alice"}
			]},"streamSettings":{"network":"xhttp","security":"reality"}}
		],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.users.primaryProtectedShort")) {
		t.Fatalf("primary R action lacks the compact protected marker: %q", out.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.users.selected", "alice")) ||
		strings.Contains(out.String(), "▸ alice") ||
		strings.Contains(out.String(), i18n.T("en", "menu.users.primaryCannotRemove")) {
		t.Fatalf("user list lacks selected-object context, repeats a sole-user marker, or dumps the full restriction before R: %q", out.String())
	}
}

func TestUsersPageBlocksPrimaryRemovalBeforeConfirmation(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [
			{"tag":"first","port":8443,"protocol":"vless","settings":{"clients":[
				{"id":"11111111-1111-4111-8111-111111111111","email":"alice"},
				{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}
			]},"streamSettings":{"network":"xhttp","security":"reality"}}
		],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	configPath := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\n1\nR\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu exit=%d stderr=%q", code, errOut.String())
	}
	normalized := strings.Join(strings.Fields(out.String()), " ")
	if !strings.Contains(normalized, i18n.T("en", "menu.users.primaryCannotRemove")) {
		t.Fatalf("primary removal was not explained: %q", out.String())
	}
	if strings.Contains(out.String(), i18n.T("en", "menu.userChange.removeApply")) {
		t.Fatalf("primary removal reached the confirmation page: %q", out.String())
	}
	after, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("primary-removal attempt changed config (read err=%v)", err)
	}

	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("2\n2\nr\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("non-primary preview exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(strings.Join(strings.Fields(out.String()), " "), i18n.T("en", "menu.userChange.removeApply")) {
		t.Fatalf("second user did not reach normal removal preview: %q", out.String())
	}
}

func TestHomeFaultAdviceOnlyForKnownStoppedService(t *testing.T) {
	base := menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataKnown, Value: true},
	}
	base.XrayService = menuDataValue[string]{State: menuDataKnown, Value: "failed"}
	if _, ok := menuHomeAdvice("en", base); !ok {
		t.Fatal("a known failed Xray service should produce one advice block")
	}
	base.XrayService = menuDataValue[string]{State: menuDataKnown, Value: "active"}
	if _, ok := menuHomeAdvice("en", base); ok {
		t.Fatal("an active Xray service must not produce fault advice")
	}
	base.XrayService = menuDataValue[string]{State: menuDataUnknown}
	rows, ok := menuHomeAdvice("en", base)
	if !ok || len(rows) != 2 {
		t.Fatalf("unknown service should offer bounded diagnostics, got %+v ok=%v", rows, ok)
	}
	if strings.Contains(rows[0].Text, i18n.T("en", "menu.home.faultAdvice")) || !strings.Contains(rows[0].Text, i18n.T("en", "menu.home.unknownAdvice")) {
		t.Fatalf("unknown service was rendered as a fault instead of unknown: %+v", rows)
	}
}

func TestUserMutationResultSeparatesCommitFromClientVerification(t *testing.T) {
	var out bytes.Buffer
	menuRenderUserMutationResult(Options{In: strings.NewReader(""), Out: &out}, config{root: "/", lang: "en"}, "menu.action.addUser", "COMMITTED", "user@example.test")
	for _, want := range []string{
		i18n.T("en", "menu.result.state.committed"),
		i18n.T("en", "menu.result.verify.config"),
		i18n.T("en", "menu.result.verify.client"),
		i18n.T("en", "menu.result.nextStep.add"),
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("committed result omitted %q: %q", want, out.String())
		}
	}
	// The lead state is a warning, not a green success claim. Check the semantic
	// tone directly because a non-TTY test buffer correctly suppresses ANSI.
	page := menuUserMutationResultPage(config{lang: "en"}, "menu.action.addUser", "COMMITTED", "user@example.test")
	if len(page.Summary) == 0 || page.Summary[0].Tone != menuToneWarning {
		t.Fatalf("committed result title tone = %+v, want warning", page.Summary)
	}
	for _, row := range page.Summary {
		if strings.Contains(row.Text, "Transaction state:") {
			t.Fatalf("raw transaction state must stay in details: %+v", page.Summary)
		}
	}
	detail := menuUserMutationStateRow(config{lang: "en"}, "COMMITTED")
	if !strings.Contains(detail.Text, "COMMITTED") {
		t.Fatalf("execution detail must retain the machine state: %+v", detail)
	}
}

func TestUserChangeNodeLabelUsesFriendlyTransportInsteadOfInternalTag(t *testing.T) {
	root := menuDailyNodeFixture(t, `{
		"inbounds": [{"tag":"VLESS-Reality-in","port":8443,"protocol":"vless","settings":{"clients":[]},
		"streamSettings":{"network":"tcp","security":"reality"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)
	data := readMenuDailyData(context.Background(), root, "en")
	if got := menuInboundNodeLabel(data, 0); got != "Reality · 8443" {
		t.Fatalf("node label=%q, want Reality · 8443", got)
	}
}

func TestRemoveUserResultUsesDeletionSpecificGuidanceAt40Columns(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		cfg := config{lang: lang}
		page := menuUserMutationResultPage(cfg, "menu.action.removeUser", "COMMITTED", "removed-user@example.test")
		page.Footer = menuShortcutRows(lang, menuTerminalCaps{Columns: 40, Rows: 24}, "0", "menu.result.return")
		var out bytes.Buffer
		info := renderTerminalMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 24}, page)
		if info.NeedsScroll {
			t.Fatalf("%s: remove result overflows 40x24: %+v", lang, info)
		}
		text := menuComparableText(out.String())
		for _, want := range []string{"menu.result.state.committed", "menu.result.verify.removed", "menu.result.nextStep.remove"} {
			if !strings.Contains(text, menuComparableText(i18n.T(lang, want))) {
				t.Errorf("%s: missing %s:\n%s", lang, want, out.String())
			}
		}
		if strings.Contains(text, menuComparableText(i18n.T(lang, "menu.result.verify.client"))) {
			t.Errorf("%s: removal result still asks to verify the deleted user's connection", lang)
		}
		if strings.Contains(text, "menu.") {
			t.Errorf("%s: unresolved key in remove result", lang)
		}
	}
}

func TestUserMutationResultTitlesAndRowsFit40Columns(t *testing.T) {
	for _, action := range []string{"menu.action.addUser", "menu.action.removeUser", "menu.action.userUUID"} {
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			t.Run(action+"/"+lang, func(t *testing.T) {
				page := menuUserMutationResultPage(config{lang: lang}, action, "COMMITTED", "user@example.test")
				page.Footer = menuShortcutRows(lang, menuTerminalCaps{Columns: 40, Rows: 24}, "0", "menu.result.return")
				var out bytes.Buffer
				caps := menuTerminalCaps{Columns: 40, Rows: 24}
				info := renderTerminalMenuPage(&out, caps, page)
				if info.NeedsScroll {
					t.Fatalf("%s/%s: result overflows 40x24: %+v", action, lang, info)
				}
				for _, line := range strings.Split(strings.ReplaceAll(out.String(), "\r\n", "\n"), "\n") {
					line = stripTestANSI(line)
					if width := displayColumns(line); width > 40 {
						t.Fatalf("%s/%s: line width %d>40: %q", action, lang, width, line)
					}
				}
				comparable := menuComparableText(out.String())
				nextKey := "menu.result.nextStep"
				switch action {
				case "menu.action.addUser":
					nextKey = "menu.result.nextStep.add"
				case "menu.action.removeUser":
					nextKey = "menu.result.nextStep.remove"
				}
				for _, key := range []string{"menu.result.state.committed", nextKey} {
					if !strings.Contains(comparable, menuComparableText(i18n.T(lang, key))) {
						t.Errorf("missing %s", key)
					}
				}
			})
		}
	}
}

func TestLanguagePageMarksCurrentChoiceAndPersistence(t *testing.T) {
	var out bytes.Buffer
	chooseMenuLanguage(context.Background(), bufio.NewScanner(strings.NewReader("0\n")), Options{In: strings.NewReader(""), Out: &out}, config{lang: "en"})
	if !strings.Contains(out.String(), "✓ "+i18n.T("en", "menu.language.current")) {
		t.Errorf("language page did not mark the current language: %q", out.String())
	}
	normalized := strings.Join(strings.Fields(out.String()), " ")
	if !strings.Contains(normalized, i18n.T("en", "menu.language.persistence")) {
		t.Errorf("language page did not explain persistence: %q", out.String())
	}
	out.Reset()
	chooseMenuLanguage(context.Background(), bufio.NewScanner(strings.NewReader("0\n")), Options{In: strings.NewReader(""), Out: &out}, config{lang: "en", langExplicit: true})
	if !strings.Contains(out.String(), i18n.T("en", "menu.language.temporary")) {
		t.Errorf("explicit --lang page did not disclose session-only behavior: %q", out.String())
	}
}

func TestUsersPageShowsUUIDActionAndSelection(t *testing.T) {
	data := menuDailyData{Inbounds: menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{
		Index: 0, Protocol: "vless",
		Users: menuDataValue[[]menuDailyUser]{State: menuDataKnown, Value: []menuDailyUser{{Index: 0, DisplayName: "alice"}}},
	}}}}
	var out bytes.Buffer
	opts := Options{In: strings.NewReader(""), Out: &out}
	menuRenderUsers(opts, config{lang: "en"}, data, 0)
	text := out.String()
	for _, want := range []string{
		"A  " + i18n.T("en", "menu.action.addUser"),
		"S  " + i18n.T("en", "menu.users.action.share"),
		"U  " + i18n.T("en", "menu.users.action.uuid"),
		"R  " + i18n.T("en", "menu.action.removeUser"),
		"1  alice",
		"alice",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("users page missing %q: %q", want, text)
		}
	}
}

func TestLegacyHomeRendersMigrationActions(t *testing.T) {
	data := emptyMenuDailyData()
	data.Legacy = menuDataValue[menuLegacyInfo]{State: menuDataKnown, Value: menuLegacyInfo{Version: "3.3.6"}}
	var out bytes.Buffer
	renderHomeData(Options{In: strings.NewReader(""), Out: &out}, config{lang: "zh"}, data)
	text := out.String()
	for _, want := range []string{
		i18n.T("zh", "menu.home.title.legacy"),
		i18n.T("zh", "menu.home.legacyDetected"),
		"M  " + i18n.T("zh", "menu.home.legacyPlan"),
		"B  " + i18n.T("zh", "menu.home.legacyBackup"),
		"D  " + i18n.T("zh", "menu.home.legacyCheck"),
		"Bash 3.3.6",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("legacy home missing %q: %q", want, text)
		}
	}
}

func TestReadLegacyInfoDetectsBashInstall(t *testing.T) {
	root := t.TempDir()
	if _, ok := readLegacyInfo(root); ok {
		t.Fatal("fresh root was classified as a legacy install")
	}
	for rel, body := range map[string]string{
		"etc/idleleo/conf/install_config.json": `{"shell_version":"3.3.6","xray_version":"25.0","port":443,"role":"node","tls":"Reality"}`,
		"usr/bin/idleleo":                      "#!/bin/sh\n",
		"etc/idleleo/install.sh":               "#!/bin/sh\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	info, ok := readLegacyInfo(root)
	if !ok || info.Version != "3.3.6" {
		t.Fatalf("legacy info = %+v ok=%t", info, ok)
	}
}

func TestInboundSelectionUsesSnapshotIndex(t *testing.T) {
	data := emptyMenuDailyData()
	data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{
		{Index: 4, Protocol: "vless"},
		{Index: 9, Protocol: "vless"},
	}}
	in := strings.NewReader("2\n")
	var out bytes.Buffer
	idx, ok := menuSelectInbound(context.Background(), bufio.NewScanner(in), Options{In: in, Out: &out}, config{lang: "en"}, data)
	if !ok || idx != 9 {
		t.Fatalf("selected index = %d ok=%t; output=%q", idx, ok, out.String())
	}
}
