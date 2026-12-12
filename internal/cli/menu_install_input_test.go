package cli

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xrayartifact"
)

func TestMenuInstallPortInputHasTitleDefaultAndLocalRetry(t *testing.T) {
	input := strings.NewReader("not-a-port\n\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	port, ok := menuInstallReadPort(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"})
	if !ok || port != 443 {
		t.Fatalf("port=%d ok=%v, want default 443 after local retry", port, ok)
	}
	text := menuComparableText(out.String() + errOut.String())
	for _, want := range []string{
		i18n.T("en", "menu.install.title.proxy"),
		i18n.T("en", "menu.install.portPrompt"),
		"443",
		i18n.T("en", "menu.install.invalidPort"),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("install port page missing %q:\n%s", want, out.String())
		}
	}
}

func TestMenuInstallRealityBalancePrimaryUsesCoreIdentityDefaults(t *testing.T) {
	oldDispatch, oldResolve := menuInstallDispatch, menuInstallArtifactResolver
	defer func() {
		menuInstallDispatch, menuInstallArtifactResolver = oldDispatch, oldResolve
	}()
	var gotCmd string
	var gotArgs []string
	menuInstallArtifactResolver = func(context.Context, Options, config) (xrayartifact.Artifact, error) {
		return xrayartifact.Artifact{Path: "/tmp/test-xray", Version: "test", SHA256: "abc"}, nil
	}
	menuInstallDispatch = func(_ context.Context, _ Options, _ config, cmd string, args []string) (int, []byte, []byte) {
		gotCmd, gotArgs = cmd, append([]string(nil), args...)
		return 0, []byte(`{"mode":"reality-balance","transport":"raw","tls":"Reality","serviceActive":"active","serviceEnabled":"enabled"}`), nil
	}
	root := t.TempDir()
	input := strings.NewReader("3\n8443\nwww.example.com\n10.0.0.12:10444\n1\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
	cfg := config{lang: "zh", root: root}
	menuInstallProxy(context.Background(), bufio.NewScanner(input), opts, cfg)
	if gotCmd != "xray" || len(gotArgs) == 0 || gotArgs[0] != "install" {
		t.Fatalf("dispatch=%q %v", gotCmd, gotArgs)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"--mode reality-balance", "--role primary", "--transport raw", "--port 8443", "--domain www.example.com", "--backend 10.0.0.12:10444"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in args %v", want, gotArgs)
		}
	}
	for _, forbidden := range []string{"--uuid", "--private-key", "--short-id", "--private-key-file"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("ordinary install wizard exposed identity parameter %s: %v", forbidden, gotArgs)
		}
	}
	text := stripTerminalControls(out.String())
	if !strings.Contains(text, "UUID") || !strings.Contains(text, "不会自动") {
		t.Fatalf("automatic identity/join boundary missing: %q", text)
	}
	if strings.Contains(text, "menu.install.") {
		t.Fatalf("unresolved install catalog key in wizard: %q", text)
	}
}

func TestMenuInstallRealityBalanceOptionalBackendCancelHasNoDispatch(t *testing.T) {
	oldDispatch, oldResolve := menuInstallDispatch, menuInstallArtifactResolver
	defer func() {
		menuInstallDispatch, menuInstallArtifactResolver = oldDispatch, oldResolve
	}()
	dispatches := 0
	resolutions := 0
	menuInstallArtifactResolver = func(context.Context, Options, config) (xrayartifact.Artifact, error) {
		resolutions++
		return xrayartifact.Artifact{Path: "/tmp/test-xray"}, nil
	}
	menuInstallDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		dispatches++
		return 0, nil, nil
	}
	input := strings.NewReader("3\n8443\nwww.example.com\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
	menuInstallProxy(context.Background(), bufio.NewScanner(input), opts, config{lang: "en", root: t.TempDir()})
	if dispatches != 0 || resolutions != 0 {
		t.Fatalf("cancel reached artifact/dispatch: resolutions=%d dispatches=%d", resolutions, dispatches)
	}
}

func TestMenuInstallPortZeroCancelsWithoutValue(t *testing.T) {
	input := strings.NewReader("0\n")
	var out bytes.Buffer
	port, ok := menuInstallReadPort(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &out}, config{lang: "zh"})
	if ok || port != 0 {
		t.Fatalf("zero returned port=%d ok=%v, want cancellation", port, ok)
	}
}
