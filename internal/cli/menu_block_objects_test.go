package cli

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuBlockObjectListParsesTypedJSONAndRejectsMissing(t *testing.T) {
	report := testMenuBlockReport()
	countries, ok := menuNetworkBlockObjectList(report, menuBlockCountries)
	if !ok || len(countries.values) != 3 || countries.values[2] != "../../private" {
		t.Fatalf("countries must be retained for explicit core validation, got %+v ok=%v", countries, ok)
	}
	domains, ok := menuNetworkBlockObjectList(report, menuBlockDomains)
	if !ok || !domains.enabled || len(domains.values) != 2 {
		t.Fatalf("domains=%+v ok=%v", domains, ok)
	}
	ips, ok := menuNetworkBlockObjectList(report, menuBlockIPs)
	if !ok || ips.enabled || len(ips.values) != 1 {
		t.Fatalf("ips=%+v ok=%v", ips, ok)
	}
	delete(report, "countries")
	if _, ok := menuNetworkBlockObjectList(report, menuBlockCountries); ok {
		t.Fatal("missing countries must fail closed")
	}
}

func TestMenuBlockObjectAddRemoveAndToggleDispatchExistingCore(t *testing.T) {
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	report := testMenuBlockReport()
	calls := [][]string{}
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		calls = append(calls, append([]string(nil), args...))
		updated := testMenuBlockReport()
		switch {
		case len(args) >= 2 && args[0] == "country" && args[1] == "add":
			updated["countries"] = []any{"CN", "US", "JP"}
		case len(args) >= 2 && args[0] == "country" && args[1] == "remove":
			updated["countries"] = []any{"US"}
		case len(args) >= 3 && args[0] == "custom" && args[1] == "disable":
			list := updated["customDomains"].(map[string]any)
			list["enabled"] = false
			updated["customDomains"] = list
		}
		_ = writeJSONNoExit(opts.Out, updated)
		return 0
	}
	// C countries: A, valid values, confirm add, close saved result; 1 removes
	// CN, confirm and close result; 0 returns to hub. D: E disables, close
	// result, 0 returns, 0 leaves hub. Host tests do not append --container.
	in := strings.NewReader("C\na\nCN,JP\n1\n0\n1\n1\n0\n0\nD\ne\n0\n0\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	menuNetworkBlockObjects(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report)
	joined := make([]string, len(calls))
	for i, args := range calls {
		joined[i] = strings.Join(args, " ")
	}
	want := []string{"block country add CN JP", "block country remove CN", "block custom disable --kind domain"}
	if menuNetworkInContainer() {
		for i := range want {
			want[i] += " --container"
		}
	}
	if len(calls) != len(want) {
		t.Fatalf("calls=%v want %v\nOUTPUT:\n%s", joined, want, menuLogDisplayText(out.String()))
	}
	for i := range want {
		if joined[i] != want[i] {
			t.Fatalf("call %d=%q want %q (all %v)", i, joined[i], want[i], joined)
		}
	}
	if strings.Contains(strings.Join(joined, "\n"), "apply") {
		t.Fatal("object edits must not apply or restart Xray")
	}
}

func TestMenuBlockObjectInvalidInputAndCancelDoNotDispatch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "invalid country then cancel", input: "C\na\nUSA\n0\n0\n0\n"},
		{name: "add confirmation default no", input: "C\na\nCN\n\n0\n0\n"},
		{name: "remove confirmation no", input: "C\n1\n\n0\n0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := menuNetworkDispatchCommand
			t.Cleanup(func() { menuNetworkDispatchCommand = original })
			called := false
			menuNetworkDispatchCommand = func(context.Context, Options, config, string, []string) int {
				called = true
				return 0
			}
			in := strings.NewReader(tc.input)
			var out bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &out, TTY: true}
			menuNetworkBlockObjects(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, testMenuBlockReport())
			if called {
				t.Fatal("invalid/cancelled object mutation reached core")
			}
		})
	}
}

func TestMenuBlockObjectPaginationSelectsOnlyVisibleCurrentPageItem(t *testing.T) {
	report := testMenuBlockReport()
	countries := make([]any, 0, 10)
	for i := 0; i < 10; i++ {
		countries = append(countries, string(rune('a'+i))+"z")
	}
	report["countries"] = countries
	original := menuNetworkDispatchCommand
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	var got []string
	menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
		got = append([]string(nil), args...)
		updated := testMenuBlockReport()
		updated["countries"] = countries[9:]
		_ = writeJSONNoExit(opts.Out, updated)
		return 0
	}
	in := strings.NewReader("n\n1\n1\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	menuNetworkBlockObjectCategory(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report, menuBlockCountries, &report)
	if len(got) < 4 || got[0] != "block" || got[1] != "country" || got[2] != "remove" || got[3] != "iz" {
		t.Fatalf("args=%v, want second-page first object iz", got)
	}
}

func TestMenuBlockApplyRejectsOnlyTotallyEmptyEffectivePolicy(t *testing.T) {
	report := testMenuBlockReport()
	report["ads"] = false
	report["privateIp"] = false
	report["bittorrent"] = false
	report["countries"] = []any{}
	domains := report["customDomains"].(map[string]any)
	domains["enabled"] = true
	domains["items"] = []any{}
	ips := report["customIps"].(map[string]any)
	ips["enabled"] = true
	ips["items"] = []any{}
	if menuNetworkBlockHasEffectivePolicy(report) {
		t.Fatal("empty enabled lists must not count as effective policy")
	}
	report["bittorrent"] = true
	if !menuNetworkBlockHasEffectivePolicy(report) {
		t.Fatal("BitTorrent switch is an effective selector even without geo files")
	}
	report["bittorrent"] = false
	domains["items"] = []any{"blocked.example"}
	if !menuNetworkBlockHasEffectivePolicy(report) {
		t.Fatal("non-empty enabled custom list is effective")
	}
	domains["enabled"] = false
	if menuNetworkBlockHasEffectivePolicy(report) {
		t.Fatal("disabled non-empty custom list is not effective")
	}
}

func TestMenuBlockObjectEmptyListCannotBeEnabledButCanBeDisabled(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		input   string
		want    string
	}{
		{name: "empty enable refused", enabled: false, input: "e\n0\n", want: ""},
		{name: "empty enabled list can be disabled", enabled: true, input: "e\n0\n0\n", want: "disable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := menuNetworkDispatchCommand
			t.Cleanup(func() { menuNetworkDispatchCommand = original })
			var got []string
			menuNetworkDispatchCommand = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) int {
				got = append([]string(nil), args...)
				updated := testMenuBlockReport()
				list := updated["customDomains"].(map[string]any)
				list["enabled"] = false
				list["items"] = []any{}
				updated["customDomains"] = list
				_ = writeJSONNoExit(opts.Out, updated)
				return 0
			}
			report := testMenuBlockReport()
			list := report["customDomains"].(map[string]any)
			list["enabled"] = tc.enabled
			list["items"] = []any{}
			in := strings.NewReader(tc.input)
			var out bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &out, TTY: true}
			menuNetworkBlockObjectCategory(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, report, menuBlockDomains, &report)
			if tc.want == "" && len(got) != 0 {
				t.Fatalf("empty enable dispatched %v", got)
			}
			if tc.want != "" && (len(got) < 3 || got[2] != tc.want) {
				t.Fatalf("args=%v want custom %s", got, tc.want)
			}
		})
	}
}

func TestMenuBlockObjectResultActionLabelsExistInSixLanguages(t *testing.T) {
	// Keep this list in sync with the actual menuResultOption definitions;
	// checking only title keys let a renamed button key escape to a real PTY.
	for _, key := range []string{
		"menu.network.block.objects.manage",
		"menu.network.block.objects.countries",
		"menu.network.block.objects.domains",
		"menu.network.block.objects.ips",
		"menu.network.block.objects.add",
		"menu.network.block.objects.toggle",
		"menu.result.previousPage",
		"menu.result.nextPage",
		"menu.back",
	} {
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if text := i18n.T(lang, key); text == key || strings.TrimSpace(text) == "" {
				t.Fatalf("%s/%s missing catalog text", lang, key)
			}
		}
	}
}

func TestMenuBlockObjectInputHelpAndActionsAreLocalized(t *testing.T) {
	keys := []string{
		"menu.network.block.objects.inputCountries",
		"menu.network.block.objects.inputDomains",
		"menu.network.block.objects.inputIPs",
		"menu.network.block.objects.valuesPrompt",
		"menu.network.block.objects.addConfirm",
		"menu.network.block.objects.emptyEnable",
		"menu.network.block.objects.lastRemoved",
		"menu.network.block.apply.emptyPolicy",
		"menu.network.block.objects.categoryHint",
		"menu.network.block.objects.saved",
	}
	for _, key := range keys {
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if text := i18n.T(lang, key); text == key || strings.TrimSpace(text) == "" {
				t.Fatalf("%s/%s missing catalog text", lang, key)
			}
		}
	}
}

func TestMenuBlockObjectTranslationsKeepValuesBeforeCounts(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		remove := i18n.T(lang, "menu.network.block.objects.removeConfirm", "203.0.113.10")
		if !strings.Contains(remove, "203.0.113.10") {
			t.Fatalf("%s remove confirmation omitted object: %q", lang, remove)
		}
		for _, key := range []string{"menu.network.block.objects.countrySummary", "menu.network.block.objects.customSummary"} {
			text := i18n.T(lang, key, "List", 7)
			if !strings.Contains(text, "7") {
				t.Fatalf("%s %s omitted count: %q", lang, key, text)
			}
		}
	}
}

func TestMenuBlockObjectRealDispatchPersistsCountryAndCustomList(t *testing.T) {
	original := menuNetworkDispatchCommand
	menuNetworkDispatchCommand = dispatch
	t.Cleanup(func() { menuNetworkDispatchCommand = original })
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The object editor starts from a typed status report. No runtime config is
	// needed for a saved-only update, but BlockStatus tolerates its absence.
	report := testMenuBlockReport()
	in := strings.NewReader("C\na\nCN\n1\n0\n0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out, TTY: true}
	menuNetworkBlockObjects(t.Context(), bufio.NewScanner(in), opts, config{lang: "en", root: root}, report)
	after, err := deploy.BlockStatus(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Countries) != 1 || after.Countries[0] != "cn" {
		t.Fatalf("real core did not persist one confirmed country: %+v\n%s", after.Countries, menuLogDisplayText(out.String()))
	}
	if after.Applied || after.OwnedRuleCount != 0 {
		t.Fatalf("saved-only object edit claimed application: %+v", after)
	}
}
