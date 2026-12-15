package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strconv"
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

func TestMenuRealityShortIDsRemoveSelectedID(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	var calls [][]string
	menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls = append(calls, append([]string(nil), args...))
		report := menuConfigEditReport{Changed: []string{"short-id-remove"}, ShortIDs: []string{"abcd1234"}}
		if containsArg(args, "--short-id-list") {
			report.NoChanges = true
			report.ShortIDs = []string{"abcd1234", "ef567890"}
		}
		raw, _ := json.Marshal(report)
		return 0, raw, nil
	}

	t.Run("typed confirmation removes selected object only", func(t *testing.T) {
		calls = nil
		in := strings.NewReader("3\n2\nef567890\n0\n")
		var out bytes.Buffer
		menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
		if len(calls) != 3 {
			t.Fatalf("calls=%d want list, dry-run, apply: %#v\n%s", len(calls), calls, out.String())
		}
		for i, want := range map[int]struct {
			dryRun bool
			yes    bool
		}{1: {true, false}, 2: {false, true}} {
			if !containsArg(calls[i], "--short-id-remove") || !containsArg(calls[i], "ef567890") {
				t.Fatalf("call %d lost selected ID: %q", i, calls[i])
			}
			if containsArg(calls[i], "abcd1234") {
				t.Fatalf("call %d included an unselected ID: %q", i, calls[i])
			}
			if got := containsArg(calls[i], "--dry-run"); got != want.dryRun {
				t.Fatalf("call %d dry-run=%v want %v: %q", i, got, want.dryRun, calls[i])
			}
			if got := containsArg(calls[i], "--yes"); got != want.yes {
				t.Fatalf("call %d yes=%v want %v: %q", i, got, want.yes, calls[i])
			}
		}
		text := menuComparableText(menuLogDisplayText(out.String()))
		if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.reality.shortIds.removeDone"))) {
			t.Fatalf("remove result missing: %s", out.String())
		}
		for _, forbidden := range []string{"vless://", "secret-uuid", "sid=ef567890"} {
			if strings.Contains(out.String(), forbidden) {
				t.Fatalf("remove flow leaked %q", forbidden)
			}
		}
	})

	t.Run("zero cancels typed confirmation without apply", func(t *testing.T) {
		calls = nil
		in := strings.NewReader("3\n2\n0\n")
		var out bytes.Buffer
		menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
		if len(calls) != 2 || !containsArg(calls[1], "--dry-run") || containsArg(calls[1], "--yes") {
			t.Fatalf("calls=%#v; cancellation must stop after list and dry-run", calls)
		}
	})

	t.Run("wrong typed value retries locally without apply", func(t *testing.T) {
		calls = nil
		in := strings.NewReader("3\n2\nabcd1234\nef567890\n0\n")
		var out bytes.Buffer
		menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
		if len(calls) != 3 || !containsArg(calls[2], "--yes") {
			t.Fatalf("calls=%#v; correct retyped ID should apply once after local retry", calls)
		}
		if !strings.Contains(menuComparableText(menuLogDisplayText(out.String())), menuComparableText(i18n.T("en", "menu.reality.shortIds.removeMismatch"))) {
			t.Fatalf("missing local mismatch message: %s", out.String())
		}
	})

	t.Run("invalid object number retries and cannot reach remove without valid selection", func(t *testing.T) {
		calls = nil
		in := strings.NewReader("3\n9\n2\n0\n")
		var out bytes.Buffer
		menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
		if len(calls) != 2 || !containsArg(calls[0], "--short-id-list") || !containsArg(calls[1], "--short-id-remove") {
			t.Fatalf("calls=%#v; invalid selection reached apply or valid retry did not recover", calls)
		}
		if !strings.Contains(menuComparableText(menuLogDisplayText(out.String())), menuComparableText(i18n.T("en", "menu.reality.shortIds.removeInvalidIndex", 2))) {
			t.Fatalf("missing range validation: %s", out.String())
		}
	})
}

func TestMenuRealityPrivateKeyRotationRequiresExactPhrase(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	var calls [][]string
	const secretURI = "vless://11111111-2222-3333-4444-555555555555@example.invalid/?sid=abcd1234"
	menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls = append(calls, append([]string(nil), args...))
		report := menuConfigEditReport{Changed: []string{"reality-private-key"}}
		if containsArg(args, "--dry-run") {
			report.Disconnect = true
		} else {
			report.RealityProbe = "ok: vless+reality handshake+request through 127.0.0.1:8443"
		}
		raw, _ := json.Marshal(report)
		if containsArg(args, "--dry-run") {
			raw = []byte(`{"changed":["reality-private-key"],"privateKeyRotated":true,"oldShareUri":"` + secretURI + `"}`)
		}
		return 0, raw, nil
	}

	t.Run("space-padded phrase rejected before exact phrase", func(t *testing.T) {
		calls = nil
		in := strings.NewReader("4\n rotate-reality-key \nrotate-reality-key\n0\n")
		var out bytes.Buffer
		menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
		if len(calls) != 2 || !containsArg(calls[1], "--yes") {
			t.Fatalf("padded phrase was accepted or exact retry did not apply: %#v", calls)
		}
		if !strings.Contains(menuComparableText(menuLogDisplayText(out.String())), menuComparableText(i18n.T("en", "menu.reality.rotate.mismatch"))) {
			t.Fatalf("padded phrase missing mismatch: %s", out.String())
		}
	})

	t.Run("wrong phrase then exact phrase applies once", func(t *testing.T) {
		calls = nil
		in := strings.NewReader("4\nwrong-phrase\nrotate-reality-key\n0\n")
		var out bytes.Buffer
		menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
		if len(calls) != 2 {
			t.Fatalf("calls=%#v want dry-run and apply", calls)
		}
		if !containsArg(calls[0], "--rotate-reality-private-key") || !containsArg(calls[0], "--dry-run") {
			t.Fatalf("preview args=%q", calls[0])
		}
		if !containsArg(calls[1], "--rotate-reality-private-key") || !containsArg(calls[1], "--yes") || !containsArg(calls[1], "--confirm-reality-rotation") || !containsArg(calls[1], rotateConfirmPhrase) {
			t.Fatalf("apply args=%q", calls[1])
		}
		if containsArg(calls[1], "--dry-run") {
			t.Fatalf("apply retained dry-run: %q", calls[1])
		}
		text := menuComparableText(menuLogDisplayText(out.String()))
		if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.reality.rotate.mismatch"))) {
			t.Fatalf("missing phrase mismatch: %s", out.String())
		}
		for _, forbidden := range []string{"vless://", "11111111-2222-3333-4444-555555555555", "sid=abcd1234"} {
			if strings.Contains(out.String(), forbidden) {
				t.Fatalf("rotation page leaked %q: %s", forbidden, out.String())
			}
		}
	})

	for _, tc := range []struct {
		name      string
		input     string
		wantCalls int
	}{
		{name: "zero cancels", input: "4\n0\n", wantCalls: 1},
		{name: "EOF cancels", input: "4\n", wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			in := strings.NewReader(tc.input)
			var out bytes.Buffer
			menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			if len(calls) != tc.wantCalls {
				t.Fatalf("%s calls=%#v want %d", tc.name, calls, tc.wantCalls)
			}
			for _, args := range calls {
				if containsArg(args, "--yes") {
					t.Fatalf("%s reached apply: %#v", tc.name, calls)
				}
			}
		})
	}
}

func TestMenuRealityRotationFailureShowsRollbackWithoutOldURI(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	const secretURI = "vless://11111111-2222-3333-4444-555555555555@example.invalid/?sid=abcd1234"
	menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		report := menuConfigEditReport{Changed: []string{"reality-private-key"}}
		if !containsArg(args, "--dry-run") {
			report.RealityProbe = "failed: new link rejected"
			report.RealityRollbackProbe = "ok: old link still completes a vless+reality handshake+request"
			raw, _ := json.Marshal(report)
			return 1, raw, []byte("reality handshake failed; rolled back\n")
		}
		if containsArg(args, "--dry-run") {
			return 0, []byte(`{"changed":["reality-private-key"],"oldShareUri":"` + secretURI + `"}`), nil
		}
		raw, _ := json.Marshal(report)
		return 0, raw, nil
	}
	in := strings.NewReader("4\nrotate-reality-key\n0\n")
	var out bytes.Buffer
	menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
	text := menuComparableText(menuLogDisplayText(out.String()))
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.reality.rotate.failed"))) {
		t.Fatalf("failure result missing: %s", out.String())
	}
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.reality.shortIds.rollbackProbe", menuRealityDetail("ok: old link still completes a vless+reality handshake+request")))) {
		t.Fatalf("rollback probe missing: %s", out.String())
	}
	if strings.Contains(text, menuComparableText(i18n.T("en", "menu.reality.rotate.done"))) || strings.Contains(out.String(), "vless://") || strings.Contains(out.String(), secretURI) {
		t.Fatalf("failure was presented as success or leaked old URI: %s", out.String())
	}
}

func TestMenuRealityRemoveSuccessCopyDistinguishesProbe(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	for _, tc := range []struct {
		name      string
		probe     string
		wantKey   string
		forbidKey string
	}{
		{name: "committed only", wantKey: "menu.reality.shortIds.removeDone", forbidKey: "menu.reality.shortIds.removeDoneWithProbe"},
		{name: "successful probe", probe: "ok: tested endpoint", wantKey: "menu.reality.shortIds.removeDoneWithProbe", forbidKey: "menu.reality.shortIds.removeDone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
				report := menuConfigEditReport{Changed: []string{"short-id-remove"}, ShortIDs: []string{"abcd1234"}}
				if containsArg(args, "--short-id-list") {
					report.NoChanges = true
					report.ShortIDs = []string{"abcd1234", "ef567890"}
				}
				if !containsArg(args, "--dry-run") && !containsArg(args, "--short-id-list") {
					report.RealityProbe = tc.probe
				}
				raw, _ := json.Marshal(report)
				return 0, raw, nil
			}
			in := strings.NewReader("3\n2\nef567890\n0\n")
			var out bytes.Buffer
			menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			text := menuComparableText(menuLogDisplayText(out.String()))
			if !strings.Contains(text, menuComparableText(i18n.T("en", tc.wantKey))) {
				t.Fatalf("missing %s: %s", tc.wantKey, out.String())
			}
			if strings.Contains(text, menuComparableText(i18n.T("en", tc.forbidKey))) {
				t.Fatalf("unexpected %s: %s", tc.forbidKey, out.String())
			}
		})
	}
}

func TestMenuRealityRemoveEOFDoesNotApply(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	var calls [][]string
	menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls = append(calls, append([]string(nil), args...))
		report := menuConfigEditReport{Changed: []string{"short-id-remove"}, ShortIDs: []string{"abcd1234"}}
		if containsArg(args, "--short-id-list") {
			report.NoChanges = true
			report.ShortIDs = []string{"abcd1234", "ef567890"}
		}
		raw, _ := json.Marshal(report)
		return 0, raw, nil
	}
	for _, tc := range []struct {
		name      string
		input     string
		wantCalls int
	}{
		{name: "at object selection", input: "3\n", wantCalls: 1},
		{name: "at typed confirmation", input: "3\n2\n", wantCalls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			in := strings.NewReader(tc.input)
			var out bytes.Buffer
			menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			if len(calls) != tc.wantCalls {
				t.Fatalf("calls=%#v want %d", calls, tc.wantCalls)
			}
			for _, args := range calls {
				if containsArg(args, "--yes") {
					t.Fatalf("EOF reached apply: %#v", calls)
				}
			}
		})
	}
}

func TestMenuRealityDiagnosticsRedactShareCredentials(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	const (
		secretUUID = "11111111-2222-3333-4444-555555555555"
		secretSID  = "deadbeef"
		secretPBK  = "j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8"
		secretURI  = "vless://" + secretUUID + "@example.invalid:8443?sid=" + secretSID + "&pbk=" + secretPBK
	)
	for _, action := range []string{"auto", "remove"} {
		t.Run(action, func(t *testing.T) {
			menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
				if containsArg(args, "--short-id-list") {
					raw, _ := json.Marshal(menuConfigEditReport{NoChanges: true, ShortIDs: []string{"abcd1234", "ef567890"}})
					return 0, raw, nil
				}
				if containsArg(args, "--dry-run") {
					raw, _ := json.Marshal(menuConfigEditReport{Changed: []string{"short-id-auto"}, ShortIDs: []string{"abcd1234", "ef567890"}})
					return 0, raw, nil
				}
				report := menuConfigEditReport{
					RealityProbe:         "failed: bad link " + secretURI,
					RealityRollbackProbe: "failed: old link " + secretURI,
				}
				raw, _ := json.Marshal(report)
				return 1, raw, []byte("operation failed: " + secretURI + "\n")
			}
			input := "2\n1\n0\n"
			if action == "remove" {
				input = "3\n2\nef567890\n0\n"
			}
			in := strings.NewReader(input)
			var out bytes.Buffer
			menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			for _, secret := range []string{secretURI, secretUUID, secretSID, secretPBK, "vless://"} {
				if strings.Contains(out.String(), secret) {
					t.Fatalf("%s leaked %q in result: %s", action, secret, out.String())
				}
			}
			text := menuComparableText(menuLogDisplayText(out.String()))
			if !strings.Contains(text, menuComparableText("[REDACTED SHARE URI]")) {
				t.Fatalf("%s lost redaction marker: %s", action, out.String())
			}
		})
	}
}

func TestMenuRealityLastShortIDWarningAndCancel(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	var calls [][]string
	menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		calls = append(calls, append([]string(nil), args...))
		report := menuConfigEditReport{Changed: []string{"short-id-remove"}, ShortIDs: []string{"abcd1234"}}
		if containsArg(args, "--short-id-list") {
			report.NoChanges = true
			report.ShortIDs = []string{"abcd1234"}
		}
		raw, _ := json.Marshal(report)
		return 0, raw, nil
	}
	in := strings.NewReader("3\n1\n0\n")
	var out bytes.Buffer
	menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
	text := menuComparableText(menuLogDisplayText(out.String()))
	if !strings.Contains(text, menuComparableText("only accepted ID")) {
		t.Fatalf("last-ID warning missing: %s", out.String())
	}
	if len(calls) != 2 || containsArg(calls[1], "--yes") {
		t.Fatalf("last-ID cancel must not apply: %#v", calls)
	}
}

func TestMenuRealityShortIDSuccessCopyDistinguishesProbe(t *testing.T) {
	original := menuRealityDispatch
	t.Cleanup(func() { menuRealityDispatch = original })
	for _, tc := range []struct {
		name      string
		probe     string
		wantKey   string
		forbidKey string
	}{
		{name: "committed only", wantKey: "menu.reality.shortIds.autoDone", forbidKey: "menu.reality.shortIds.autoDoneWithProbe"},
		{name: "successful probe", probe: "ok: tested endpoint", wantKey: "menu.reality.shortIds.autoDoneWithProbe", forbidKey: "menu.reality.shortIds.autoDone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			menuRealityDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
				report := menuConfigEditReport{Changed: []string{"short-id-auto"}, ShortIDs: []string{"abcd1234"}}
				if !containsArg(args, "--dry-run") {
					report.RealityProbe = tc.probe
				}
				raw, _ := json.Marshal(report)
				return 0, raw, nil
			}
			in := strings.NewReader("2\n1\n0\n")
			var out bytes.Buffer
			menuRealityShortIDsTask(t.Context(), bufio.NewScanner(in), Options{In: in, Out: &out, Err: &out, TTY: true}, config{lang: "en"})
			text := menuComparableText(menuLogDisplayText(out.String()))
			if !strings.Contains(text, menuComparableText(i18n.T("en", tc.wantKey))) {
				t.Fatalf("missing %s: %s", tc.wantKey, out.String())
			}
			if strings.Contains(text, menuComparableText(i18n.T("en", tc.forbidKey))) {
				t.Fatalf("unexpected %s: %s", tc.forbidKey, out.String())
			}
		})
	}
}

func TestMenuRealityRemoveConfirmationFitsNarrowTerminals(t *testing.T) {
	const selected = "ef567890" // exactly eight columns, like a real shortId
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, width := range []int{40, 80, 120} {
			t.Run(lang+"/"+strconv.Itoa(width), func(t *testing.T) {
				page := menuPage{
					Title: i18n.T(lang, "menu.reality.shortIds.remove"), Breadcrumb: i18n.T(lang, "menu.action.editConfig"),
					Summary: []menuRow{
						{Text: i18n.T(lang, "menu.reality.shortIds.removeTarget", selected), Wrap: true, Card: true},
						{Text: i18n.T(lang, "menu.reality.shortIds.removeImpact"), Tone: menuToneWarning, Wrap: true, Card: true},
						{Text: i18n.T(lang, "menu.reality.shortIds.removeTypePrompt", selected), Tone: menuToneWarning, Wrap: true, Card: true},
						{Text: i18n.T(lang, "menu.reality.shortIds.removeLast"), Tone: menuToneError, Wrap: true, Card: true},
					},
					Footer: menuShortcutRows(lang, menuTerminalCaps{Columns: width}, "0", "menu.cancel"),
					Prompt: i18n.T(lang, "menu.reality.shortIds.removeTypeShort"),
				}
				rows := pageRows(page, width, false)
				if len(rows) > 23 {
					t.Fatalf("confirmation uses %d rows, want <=23 at %dx24", len(rows), width)
				}
				for _, row := range rows {
					if got := displayColumns(row.Text); got > width {
						t.Fatalf("unwrapped prompt row width %d > %d: %q", got, width, row.Text)
					}
				}
			})
		}
	}
}

func TestMenuRealityRotationConfirmationFitsNarrowTerminals(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, width := range []int{40, 80, 120} {
			t.Run(lang+"/"+strconv.Itoa(width), func(t *testing.T) {
				page := menuPage{
					Title: i18n.T(lang, "menu.reality.rotate.title"), Breadcrumb: i18n.T(lang, "menu.action.editConfig"),
					Summary: []menuRow{
						{Text: i18n.T(lang, "cli.xray.edit.rotateImpact"), Tone: menuToneError, Wrap: true, Card: true},
						{Text: i18n.T(lang, "menu.reality.rotate.oldLinkHidden"), Tone: menuToneWarning, Wrap: true, Card: true},
						{Text: i18n.T(lang, "menu.reality.rotate.typePrompt", rotateConfirmPhrase), Tone: menuToneWarning, Wrap: true, Card: true},
					},
					Footer: menuShortcutRows(lang, menuTerminalCaps{Columns: width}, "0", "menu.cancel"),
					Prompt: i18n.T(lang, "menu.reality.rotate.typeShort"),
				}
				rows := pageRows(page, width, false)
				if len(rows) > 23 {
					t.Fatalf("rotation confirmation uses %d rows, want <=23", len(rows))
				}
				for _, row := range rows {
					if got := displayColumns(row.Text); got > width {
						t.Fatalf("unwrapped row width %d > %d: %q", got, width, row.Text)
					}
				}
			})
		}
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
