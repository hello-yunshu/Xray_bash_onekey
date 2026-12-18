package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func menuTrafficTestOptions(input string) (Options, *bytes.Buffer, *bytes.Buffer) {
	in := strings.NewReader(input)
	var out, errOut bytes.Buffer
	return Options{In: in, Out: &out, Err: &errOut, TTY: true}, &out, &errOut
}

func TestMenuSpeedtestCancelDoesNotDispatchOrPauseForAnotherLine(t *testing.T) {
	old := menuSpeedtestDispatch
	oldLang := menuSessionLang
	t.Cleanup(func() { menuSpeedtestDispatch = old; menuSessionLang = oldLang })
	menuSessionLang = ""
	calls := 0
	menuSpeedtestDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		calls++
		return 0, nil, nil
	}
	opts, out, _ := menuTrafficTestOptions("0\nEXTRA\n")
	reader := bufio.NewScanner(opts.In)
	menuSpeedtest(context.Background(), reader, opts, config{lang: "en"})
	if calls != 0 {
		t.Fatalf("cancel dispatched %d times", calls)
	}
	if !reader.Scan() || reader.Text() != "EXTRA" {
		t.Fatalf("cancel consumed another pause line; next=%q", reader.Text())
	}
	if !bytes.Contains(out.Bytes(), []byte("Cancelled")) {
		t.Fatalf("cancel confirmation missing: %q", out.String())
	}
}

func TestMenuSpeedtestSuccessQualifiesHostScopeAndUsesOneSample(t *testing.T) {
	old := menuSpeedtestDispatch
	oldLang := menuSessionLang
	t.Cleanup(func() { menuSpeedtestDispatch = old; menuSessionLang = oldLang })
	menuSessionLang = ""
	var gotArgs []string
	menuSpeedtestDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		if cmd != "speedtest" {
			t.Fatalf("cmd=%q", cmd)
		}
		gotArgs = append([]string{}, args...)
		return 0, []byte(`{"downMbps":81.25}`), nil
	}
	opts, out, _ := menuTrafficTestOptions("1\n0\n")
	menuSpeedtest(context.Background(), bufio.NewScanner(opts.In), opts, config{lang: "en"})
	if strings.Join(gotArgs, " ") != "--samples 1" {
		t.Fatalf("args=%v", gotArgs)
	}
	text := menuComparableText(out.String())
	for _, want := range []string{"Hostdownload:81.25Mbps", "notXrayclientthroughputorlatency"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %q", want, out.String())
		}
	}
}

func TestMenuSpeedtestFailureDoesNotShowThroughput(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		raw  string
	}{
		{name: "nonzero with valid body", code: 8, raw: `{"downMbps":99}`},
		{name: "invalid json", code: 0, raw: `not-json`},
		{name: "nonpositive", code: 0, raw: `{"downMbps":0}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := menuSpeedtestDispatch
			oldLang := menuSessionLang
			t.Cleanup(func() { menuSpeedtestDispatch = old; menuSessionLang = oldLang })
			menuSessionLang = ""
			menuSpeedtestDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
				return tc.code, []byte(tc.raw), []byte("dial failed api_key=supersecret at endpoint")
			}
			opts, out, _ := menuTrafficTestOptions("1\n0\n")
			menuSpeedtest(context.Background(), bufio.NewScanner(opts.In), opts, config{lang: "en"})
			text := menuComparableText(out.String())
			if !strings.Contains(text, "Speedtestfailed") {
				t.Fatalf("failure heading missing: %q", out.String())
			}
			if strings.Contains(text, "99.00Mbps") {
				t.Fatalf("valid body shown despite failure: %q", out.String())
			}
			if strings.Contains(out.String(), "secret") {
				t.Fatalf("credential leaked: %q", out.String())
			}
		})
	}
}

func TestMenuTrafficSuccessShowsLatestSampleAndStructuredRates(t *testing.T) {
	old := menuTrafficDispatch
	oldLang := menuSessionLang
	t.Cleanup(func() { menuTrafficDispatch = old; menuSessionLang = oldLang })
	menuSessionLang = ""
	rate := 12.5
	point := statsWatchSample{Stats: []statsWatchPoint{
		{Name: "inbound>>>main>>>traffic>>>uplink", Value: float64(1024), BytesPerSec: &rate},
		{Name: "inbound>>>main>>>traffic>>>downlink", Value: float64(2048)},
	}}
	raw, _ := json.Marshal([]statsWatchSample{
		{Stats: []statsWatchPoint{{Name: "inbound>>>old>>>traffic>>>uplink", Value: 999999}}},
		{},
		point,
	})
	var gotArgs []string
	menuTrafficDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		gotArgs = append([]string{}, args...)
		return 0, raw, nil
	}
	opts, out, _ := menuTrafficTestOptions("0\n")
	menuTrafficSample(context.Background(), bufio.NewScanner(opts.In), opts, config{lang: "en"}, []string{"--watch", "--samples", "3"})
	if strings.Join(gotArgs, " ") != "--watch --samples 3" {
		t.Fatalf("args=%v", gotArgs)
	}
	text := menuComparableText(out.String())
	for _, want := range []string{"Inbound:main", "Uplinktotal:1.0KiB", "Downlinktotal:2.0KiB", "Uplinkrate:12.5B/s", "Downlinkrate:—"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %q", want, out.String())
		}
	}
	if strings.Contains(text, "Inbound:old") {
		t.Fatalf("previous sample leaked into latest result: %q", out.String())
	}
}

func TestMenuTrafficFailureReportNeverShowsCounters(t *testing.T) {
	valid := []statsWatchSample{{}, {}, {Stats: []statsWatchPoint{{Name: "inbound>>>main>>>traffic>>>uplink", Value: 12345}}}}
	raw, _ := json.Marshal(valid)
	for _, tc := range []struct {
		name string
		code int
		raw  []byte
	}{
		{name: "nonzero with valid body", code: 8, raw: raw},
		{name: "invalid json", code: 0, raw: []byte(`{"not":"samples"}`)},
		{name: "short sample count", code: 0, raw: []byte(`[{},{}]`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := menuTrafficDispatch
			oldLang := menuSessionLang
			t.Cleanup(func() { menuTrafficDispatch = old; menuSessionLang = oldLang })
			menuSessionLang = ""
			menuTrafficDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
				return tc.code, tc.raw, []byte("api token=supersecret at /private/root/config.json")
			}
			opts, out, _ := menuTrafficTestOptions("0\n")
			menuTrafficSample(context.Background(), bufio.NewScanner(opts.In), opts, config{lang: "en"}, []string{"--watch", "--samples", "3"})
			text := menuComparableText(out.String())
			if !strings.Contains(text, "Trafficreadingsareunavailable") {
				t.Fatalf("unavailable heading missing: %q", out.String())
			}
			if strings.Contains(text, "Inbound:main") || strings.Contains(text, "12345") {
				t.Fatalf("counters shown for failed report: %q", out.String())
			}
			if strings.Contains(out.String(), "supersecret") {
				t.Fatalf("diagnostic credential leaked: %q", out.String())
			}
		})
	}
}

func TestMenuTrafficCounterResetDoesNotShowStaleRate(t *testing.T) {
	rate := 999.0
	rows := menuTrafficRows("en", []statsWatchPoint{{
		Name: "inbound>>>main>>>traffic>>>uplink", Value: float64(2), BytesPerSec: &rate, CounterReset: true,
	}})
	text := menuComparableText(fmt.Sprint(rows))
	if !strings.Contains(text, "counterreset") {
		t.Fatalf("reset state missing: %#v", rows)
	}
	if strings.Contains(text, "999.0B/s") {
		t.Fatalf("stale rate shown after reset: %s", text)
	}
}

func TestMenuTrafficResultPaginationAndReturn(t *testing.T) {
	old := menuTrafficDispatch
	oldLang := menuSessionLang
	t.Cleanup(func() { menuTrafficDispatch = old; menuSessionLang = oldLang })
	menuSessionLang = ""
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "12")
	points := []statsWatchPoint{}
	for i := 0; i < 8; i++ {
		points = append(points, statsWatchPoint{
			Name: fmt.Sprintf("inbound>>>node%d>>>traffic>>>uplink", i), Value: float64(i * 1024),
		})
	}
	raw, _ := json.Marshal([]statsWatchSample{{}, {}, {Stats: points}})
	menuTrafficDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		return 0, raw, nil
	}
	opts, out, errOut := menuTrafficTestOptions("n\np\n0\n")
	menuTrafficSample(context.Background(), bufio.NewScanner(opts.In), opts, config{lang: "en"}, []string{"--watch", "--samples", "3"})
	text := menuComparableText(out.String())
	if !strings.Contains(text, "1/") || !strings.Contains(text, "2/") {
		t.Fatalf("pager did not render multiple pages: %q", out.String())
	}
	if strings.Contains(errOut.String(), "Invalid selection") {
		t.Fatalf("N/P/0 were not accepted: %q", errOut.String())
	}
}

func TestMenuSpeedtestSuccessAllSixLanguages(t *testing.T) {
	old := menuSpeedtestDispatch
	oldLang := menuSessionLang
	t.Cleanup(func() { menuSpeedtestDispatch = old; menuSessionLang = oldLang })
	menuSessionLang = ""
	menuSpeedtestDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		return 0, []byte(`{"downMbps":12.5}`), nil
	}
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			opts, out, _ := menuTrafficTestOptions("1\n0\n")
			menuSpeedtest(context.Background(), bufio.NewScanner(opts.In), opts, config{lang: lang})
			text := menuComparableText(out.String())
			wantScope := menuComparableText(i18n.T(lang, "menu.speedtest.hostOnly"))
			wantResult := menuComparableText(i18n.T(lang, "menu.speedtest.result", 12.5))
			if !strings.Contains(text, wantScope) || !strings.Contains(text, wantResult) {
				t.Fatalf("localized result missing: want %q and %q; got %q", wantResult, wantScope, out.String())
			}
			if strings.Contains(text, "menu.") {
				t.Fatalf("catalog key leaked: %q", out.String())
			}
		})
	}
}

func TestMenuTrafficRowsAllSixLanguages(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		t.Run(lang, func(t *testing.T) {
			rate := 2048.0
			rows := menuTrafficRows(lang, []statsWatchPoint{{
				Name: "inbound>>>main>>>traffic>>>downlink", Value: float64(4096), BytesPerSec: &rate,
			}})
			text := menuComparableText(fmt.Sprint(rows))
			if strings.Contains(text, "menu.") {
				t.Fatalf("catalog key leaked: %s", text)
			}
			resetText := menuComparableText(i18n.T(lang, "menu.traffic.counterReset"))
			if strings.Contains(text, resetText) {
				// The healthy sample must not claim a reset in any language.
				t.Fatalf("unexpected reset text: %s", text)
			}
			if !strings.Contains(text, "2.0KiB/s") || !strings.Contains(text, "4.0KiB") {
				t.Fatalf("formatted values missing: %s", text)
			}
		})
	}
}
