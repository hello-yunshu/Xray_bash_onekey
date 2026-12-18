package cli

import (
	"bufio"
	"bytes"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuSettingsTerminalAndCLIAreReadOnly(t *testing.T) {
	for _, mode := range []string{"settings-terminal", "settings-cli"} {
		t.Run(mode, func(t *testing.T) {
			in := strings.NewReader("0\n")
			var out, errOut bytes.Buffer
			opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
			selected := menuChoice{mode: mode}
			if !runMenuSettingsTask(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"}, selected) {
				t.Fatal("settings route not handled")
			}
			if strings.Contains(out.String(), "menu.settings.") {
				t.Fatalf("unresolved settings key: %s", out.String())
			}
			if errOut.Len() != 0 {
				t.Fatalf("unexpected stderr: %s", errOut.String())
			}
		})
	}
}

func TestMenuSettingsTerminalReportsDetectedEnvironment(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "24")
	t.Setenv("NO_COLOR", "1")
	in := strings.NewReader("0\n")
	var out bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &out}
	menuSettingsTerminal(t.Context(), bufio.NewScanner(in), opts, config{lang: "en"})
	text := menuComparableText(menuLogDisplayText(out.String()))
	for _, want := range []string{
		i18n.T("en", "menu.settings.terminal.dimensions", 40, 24),
		i18n.T("en", "menu.settings.terminal.color", i18n.T("en", "menu.disabled")),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("missing %q in %s", want, out.String())
		}
	}
}

func TestMenuSettingsRoutesAreRegisteredWithoutChangingLegacyNumbers(t *testing.T) {
	actions := menuActions["7"]
	if len(actions) != 5 {
		t.Fatalf("settings actions=%d want language, help, version, terminal, CLI", len(actions))
	}
	if actions[0].mode != "language" || actions[1].cmd != "help" || actions[2].cmd != "version" ||
		actions[3].mode != "settings-terminal" || actions[4].mode != "settings-cli" {
		t.Fatalf("unexpected settings order: %+v", actions)
	}
	for _, mode := range []string{"settings-terminal", "settings-cli"} {
		if got := menuActionState(menuDailyData{}, menuChoice{mode: mode}); got != menuDataKnown {
			t.Fatalf("%s blocked before installation metadata: %s", mode, got)
		}
	}
}

func TestMenuSettingsCatalogCompleteInSixLanguages(t *testing.T) {
	for _, key := range []string{
		"menu.settings.terminal.title", "menu.settings.terminal.intro", "menu.settings.terminal.dimensions",
		"menu.settings.terminal.mode", "menu.settings.terminal.interactive", "menu.settings.terminal.plain",
		"menu.settings.terminal.color", "menu.settings.terminal.screenControl", "menu.settings.terminal.ascii",
		"menu.settings.terminal.envHint", "menu.settings.cli.title", "menu.settings.cli.intro",
		"menu.settings.cli.groups", "menu.settings.cli.helpHint",
	} {
		for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
			if text := i18n.T(lang, key); text == key || strings.TrimSpace(text) == "" {
				t.Fatalf("%s/%s missing", lang, key)
			}
		}
	}
}
