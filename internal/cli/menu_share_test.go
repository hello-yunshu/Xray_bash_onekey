package cli

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestMenuShareRowsExcludeStandaloneUUIDAndClashYAML(t *testing.T) {
	info := menuShareReport{
		Mode: "reality", Transport: "raw", UUID: "11111111-1111-4111-8111-111111111111",
		Email: "alice", Host: "example.test", Port: 8443,
		ShareURI:  "vless://11111111-1111-4111-8111-111111111111@example.test:8443?type=raw#alice",
		ClashYAML: "proxies:\n  - uuid: 11111111-1111-4111-8111-111111111111\n",
	}
	rows := menuShareResultRows("en", info, true, nil)
	parts := make([]string, 0, len(rows))
	for _, row := range rows {
		parts = append(parts, row.Text)
	}
	text := strings.Join(parts, "\n")
	for _, want := range []string{"example.test", "8443", "vless://", "contains the selected user’s credentials"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %q", want, text)
		}
	}
	if strings.Contains(text, "proxies:") || strings.Contains(text, "uuid=") {
		t.Fatalf("duplicate credential/YAML output leaked: %q", text)
	}
}

func TestMenuUsersShareJSONDispatchAndReturn(t *testing.T) {
	old := menuShareDispatch
	oldLang := menuSessionLang
	t.Cleanup(func() { menuShareDispatch = old; menuSessionLang = oldLang })
	menuSessionLang = ""
	calls := 0
	menuShareDispatch = func(ctx context.Context, opts Options, cfg config, cmd string, args []string) (int, []byte, []byte) {
		calls++
		if cmd != "xray" || strings.Contains(strings.Join(args, " "), "--qr") {
			t.Fatalf("unexpected share command: %s %v", cmd, args)
		}
		return 0, []byte(`{"mode":"reality","transport":"raw","email":"alice","host":"example.test","port":8443,"shareUri":"vless://user@example.test:8443","warnings":[]}`), nil
	}
	in := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	menuUsersShareJSON(context.Background(), bufio.NewScanner(in), opts, config{lang: "en"}, "alice", 0, "example.test", "/tmp/config.json")
	if calls != 1 {
		t.Fatalf("calls=%d", calls)
	}
	text := menuComparableText(out.String())
	if !strings.Contains(text, "vless://user@example.test:8443") || !strings.Contains(text, "credentials") {
		t.Fatalf("share result missing URI or notice: %q", out.String())
	}
}

func TestMenuShareHostCancelReturnsWithoutHost(t *testing.T) {
	in := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: in, Out: &out, Err: &errOut, TTY: true}
	host, ok := menuShareHost(context.Background(), bufio.NewScanner(in), opts, config{lang: "en"})
	if ok || host != "" {
		t.Fatalf("cancel returned host=%q ok=%v", host, ok)
	}
}

func TestMenuShareURIControlCharactersAreRemoved(t *testing.T) {
	info := menuShareReport{Mode: "reality", Host: "example.test", Port: 443, ShareURI: "vless://user@example.test\nFAKE RESULT\x1b[2J"}
	rows := menuShareResultRows("en", info, true, nil)
	uri := rows[1].Text
	if strings.ContainsAny(uri, "\r\n\x1b") || strings.Contains(uri, "\n") {
		t.Fatalf("URI can inject another terminal line/control sequence: %q", uri)
	}
	if !strings.HasPrefix(uri, "vless://user@example.test") {
		t.Fatalf("normal URI prefix was removed: %q", uri)
	}
}

func TestMenuShareInvalidReportHasNoURI(t *testing.T) {
	valid := `{"mode":"reality","transport":"raw","email":"alice","host":"host","port":443,"shareUri":"vless://secret@host"}`
	if _, ok := menuShareReportValid(0, []byte(`{"shareUri":"vless://secret@host","uuid":"x"}`), "alice"); ok {
		t.Fatal("report missing required mode/transport/host/port accepted")
	}
	if _, ok := menuShareReportValid(8, []byte(valid), "alice"); ok {
		t.Fatal("nonzero exit accepted")
	}
	if _, ok := menuShareReportValid(0, []byte(valid), "bob"); ok {
		t.Fatal("report for a different selected user accepted")
	}
	if _, ok := menuShareReportValid(0, []byte(valid), "alice"); !ok {
		t.Fatal("valid matching report rejected")
	}
}
