package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestMenuRealityShortIDsListHidesShareURIs(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	var gotArgs []string
	menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		gotArgs = append([]string(nil), args...)
		raw, _ := json.Marshal(map[string]any{
			"schemaVersion": 1, "shortIds": []string{"abcd1234", "ef567890"},
			"shortIdLinks": []map[string]string{{"shortId": "abcd1234", "shareUri": "vless://secret-uuid@example.invalid/?sid=abcd1234"}},
		})
		return 0, raw, nil
	}
	in := strings.NewReader("1\n0\n")
	var out bytes.Buffer
	menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
	if !containsArg(gotArgs, "--short-id-list") || !containsArg(gotArgs, "--dry-run") {
		t.Fatalf("list args=%q", gotArgs)
	}
	text := menuComparableText(menuLogDisplayText(out.String()))
	for _, want := range []string{"abcd1234", "ef567890", i18n.T("en", "menu.reality.shortIds.listScope", 2)} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("list missing %q:\n%s", want, out.String())
		}
	}
	for _, forbidden := range []string{"vless://", "secret-uuid", "sid=abcd1234", "shareUri"} {
		if strings.Contains(out.String(), forbidden) {
			t.Fatalf("shortId list leaked %q: %s", forbidden, out.String())
		}
	}
}

func TestMenuRealityShortIDsAutoAddConfirmationAndArgs(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	var calls [][]string
	menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls = append(calls, append([]string(nil), args...))
		report := menuConfigEditReport{Changed: []string{"reality-short-ids"}, ShortIDs: []string{"abcd1234", "newid99"}}
		if containsArg(args, "--dry-run") {
			report.Disconnect = true
		}
		raw, _ := json.Marshal(report)
		return 0, raw, nil
	}
	for _, tc := range []struct {
		name      string
		input     string
		wantCalls int
		wantApply bool
	}{
		{name: "default no", input: "2\n0\n", wantCalls: 1},
		{name: "confirmed", input: "2\n1\n0\n", wantCalls: 2, wantApply: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			in := strings.NewReader(tc.input)
			var out bytes.Buffer
			menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			if len(calls) != tc.wantCalls {
				t.Fatalf("calls=%d want %d: %#v\n%s", len(calls), tc.wantCalls, calls, out.String())
			}
			if tc.wantApply {
				if !containsArg(calls[1], "--short-id-auto") || !containsArg(calls[1], "--yes") || containsArg(calls[1], "--dry-run") {
					t.Fatalf("apply args=%q", calls[1])
				}
				if !strings.Contains(menuComparableText(menuLogDisplayText(out.String())), menuComparableText(i18n.T("en", "menu.reality.shortIds.autoDone"))) {
					t.Fatalf("committed result missing: %s", out.String())
				}
			}
		})
	}
}

func TestRealityShortIDsFieldAppearsOnlyForReality(t *testing.T) {
	reality := menuDailyData{Transport: menuDataValue[string]{State: menuDataKnown, Value: "raw"}, TLS: menuDataValue[string]{State: menuDataKnown, Value: "Reality"}}
	found := false
	for _, field := range menuConfigEditFields(reality) {
		if field.Key == "reality-shortids" {
			found = true
			if field.Flag != "--short-id-list" {
				t.Fatalf("field=%#v", field)
			}
		}
	}
	if !found {
		t.Fatal("Reality node missing shortId management entry")
	}
	plain := reality
	plain.TLS.Value = "None"
	for _, field := range menuConfigEditFields(plain) {
		if field.Key == "reality-shortids" {
			t.Fatal("non-Reality node offered Reality shortIds")
		}
	}
}
