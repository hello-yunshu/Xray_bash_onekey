package cli

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuStatsRowsAggregateInboundCounters(t *testing.T) {
	raw := []byte(`{"stat":[
		{"name":"inbound>>>main>>>traffic>>>uplink","value":"2048"},
		{"name":"inbound>>>main>>>traffic>>>downlink","value":4096},
		{"name":"inbound>>>second>>>traffic>>>uplink","value":0},
		{"name":"outbound>>>direct>>>traffic>>>uplink","value":42}
	]}`)
	rows := menuStatsRows("en", 0, raw, nil)
	text := menuRowsText(rows)
	for _, want := range []string{"Inbound: main", "Inbound: second", "Uplink total: 2.0 KiB", "Downlink total: 4.0 KiB", "outbound>>>direct>>>traffic>>>uplink = 42"} {
		if !strings.Contains(text, want) {
			t.Fatalf("stats rows omitted %q:\n%s", want, text)
		}
	}
}

func TestMenuStatsFailureAndEmptyDoNotClaimZero(t *testing.T) {
	failure := menuRowsText(menuStatsRows("en", 8, nil, []byte("statistics API unavailable")))
	if !strings.Contains(failure, i18n.T("en", "menu.stats.unavailable")) || !strings.Contains(failure, "statistics API unavailable") {
		t.Fatalf("failure page lacks reason: %q", failure)
	}
	empty := menuRowsText(menuStatsRows("en", 0, []byte(`{"stat":[]}`), nil))
	if !strings.Contains(empty, i18n.T("en", "menu.stats.empty")) || strings.Contains(empty, "0 B") {
		t.Fatalf("empty response must not be rendered as measured zero traffic: %q", empty)
	}
	invalid := menuRowsText(menuStatsRows("en", 0, []byte(`not-json`), nil))
	if !strings.Contains(invalid, i18n.T("en", "menu.stats.invalidReport")) {
		t.Fatalf("invalid report was not explicit: %q", invalid)
	}
}

func TestMenuStatsNameRejectsAmbiguousRoute(t *testing.T) {
	for _, raw := range []string{"", "inbound>>>main", "inbound>>>main>>>traffic>>>sideways", "outbound>>>x>>>traffic>>>uplink"} {
		if _, _, ok := menuStatsName(raw); ok {
			t.Errorf("accepted invalid counter name %q", raw)
		}
	}
}

func TestMenuStatsRefreshQueriesAgain(t *testing.T) {
	old := menuStatsDispatch
	t.Cleanup(func() { menuStatsDispatch = old })
	calls := 0
	menuStatsDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		calls++
		return 0, []byte(`{"stat":[]}`), nil
	}
	reader := strings.NewReader("r\n0\n")
	var out, errOut bytes.Buffer
	menuStatsTask(context.Background(), bufio.NewScanner(reader), Options{In: reader, Out: &out, Err: &errOut, TTY: true}, config{lang: "en"})
	if calls != 2 {
		t.Fatalf("stats dispatch calls=%d, want initial + refresh", calls)
	}
}

func TestMainMenuStatsIDOpensStructuredPage(t *testing.T) {
	old := menuStatsDispatch
	t.Cleanup(func() { menuStatsDispatch = old })
	menuStatsDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		return 0, []byte(`{"stat":[{"name":"inbound>>>main>>>traffic>>>uplink","value":1024}]}`), nil
	}
	root := menuInstalledTestRoot(t)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--lang", "en"}, Options{
		In: strings.NewReader("5\nl\n1\n0\n0\n0\n"), Out: &out, Err: &errOut, TTY: true,
	})
	if code != 0 {
		t.Fatalf("menu rc=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Inbound: main") {
		t.Fatalf("5/L/1 did not open structured stats: %q", out.String())
	}
}

func TestMenuStatsLanguageSwitchRepaintsRows(t *testing.T) {
	reader := strings.NewReader("l\n2\n0\n")
	var out, errOut bytes.Buffer
	menuStatsPage(context.Background(), bufio.NewScanner(reader), Options{In: reader, Out: &out, Err: &errOut, TTY: true}, config{lang: "zh"}, 8, nil, []byte("stats unavailable"))
	if !strings.Contains(out.String(), i18n.T("en", "menu.stats.unavailable")) {
		t.Fatalf("language switch did not repaint stats rows in English: %q", out.String())
	}
}

func TestMenuStatsSixLanguageKeysPresent(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		if got := i18n.T(lang, "menu.stats.unavailable"); got == "menu.stats.unavailable" || got == "" {
			t.Errorf("%s missing stats failure text", lang)
		}
	}
}
