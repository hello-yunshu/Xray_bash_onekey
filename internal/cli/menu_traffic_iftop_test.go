package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func stubTrafficSeams(t *testing.T, look func(string) (string, error), run func(context.Context, host.ExecSpec) (host.ExecResult, error)) {
	t.Helper()
	oldLook, oldRun := trafficLookPath, trafficRun
	oldEuid, oldInstall := trafficGeteuid, trafficInstallPackage
	oldLang := menuSessionLang
	menuSessionLang = ""
	trafficLookPath, trafficRun = look, run
	trafficGeteuid = func() int { return 1001 }
	trafficInstallPackage = func(context.Context) error {
		t.Fatal("package manager must not run from menu test")
		return nil
	}
	t.Cleanup(func() {
		trafficLookPath, trafficRun = oldLook, oldRun
		trafficGeteuid, trafficInstallPackage = oldEuid, oldInstall
		menuSessionLang = oldLang
	})
}

func iftopMenuOpts(input string) (Options, *bytes.Buffer, *bytes.Buffer) {
	in := strings.NewReader(input)
	var out, errOut bytes.Buffer
	return Options{In: in, Out: &out, Err: &errOut, TTY: true}, &out, &errOut
}

func TestMenuTrafficIftopMissingBinaryReportsHintWithoutRunning(t *testing.T) {
	ran := 0
	stubTrafficSeams(t, func(string) (string, error) {
		return "", errors.New("executable file not found")
	}, func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		ran++
		return host.ExecResult{}, nil
	})
	opts, out, errOut := iftopMenuOpts("443\n\n5\n")
	menuTrafficIftop(context.Background(), bufio.NewScanner(opts.In), opts, config{root: t.TempDir(), lang: "en"})
	if ran != 0 {
		t.Fatalf("iftop ran %d times without the binary", ran)
	}
	if !strings.Contains(errOut.String(), "iftop is not installed") {
		t.Fatalf("missing iftop hint not shown: err=%q out=%q", errOut.String(), out.String())
	}
	if !strings.Contains(menuComparableText(errOut.String()), menuComparableText(i18n.T("en", "menu.command.failed", 2))) {
		t.Fatalf("failure code not shown: err=%q", errOut.String())
	}
}

func TestMenuTrafficIftopRejectsInvalidPortAndDurationLocally(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "non-numeric port", input: "abc\nnext\n"},
		{name: "port out of range", input: "70000\nnext\n"},
		{name: "non-numeric duration", input: "443\n\nabc\nnext\n"},
		{name: "duration out of range", input: "443\n\n3601\nnext\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ran := 0
			stubTrafficSeams(t, func(string) (string, error) {
				return "/usr/bin/iftop", nil
			}, func(context.Context, host.ExecSpec) (host.ExecResult, error) {
				ran++
				return host.ExecResult{}, nil
			})
			opts, out, _ := iftopMenuOpts(tc.input)
			scanner := bufio.NewScanner(opts.In)
			menuTrafficIftop(context.Background(), scanner, opts, config{root: t.TempDir(), lang: "en"})
			if ran != 0 {
				t.Fatalf("invalid input dispatched iftop %d times", ran)
			}
			if !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.network.result.failed"))) {
				t.Fatalf("failure message missing: %q", out.String())
			}
			if !scanner.Scan() || scanner.Text() != "next" {
				t.Fatalf("invalid input consumed trailing menu line")
			}
		})
	}
}

func TestMenuTrafficIftopBuildsArgsForOptionalInterfaceAndTimeout(t *testing.T) {
	for _, tc := range []struct {
		name      string
		input     string
		wantIface bool
	}{
		{name: "with interface", input: "443\neth0\n5\n", wantIface: true},
		{name: "blank optional interface", input: "443\n\n5\n", wantIface: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got host.ExecSpec
			calls := 0
			stubTrafficSeams(t, func(string) (string, error) {
				return "/usr/bin/iftop", nil
			}, func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
				calls++
				got = spec
				return host.ExecResult{}, nil
			})
			opts, out, errOut := iftopMenuOpts(tc.input)
			menuTrafficIftop(context.Background(), bufio.NewScanner(opts.In), opts, config{root: t.TempDir(), lang: "en"})
			if calls != 1 {
				t.Fatalf("iftop calls=%d, want 1; out=%q err=%q", calls, out.String(), errOut.String())
			}
			if got.Path != "/usr/bin/iftop" {
				t.Fatalf("path=%q", got.Path)
			}
			joined := strings.Join(got.Args, " ")
			want := "-nNP -f tcp port 443 -t"
			if tc.wantIface {
				want = "-nNP -i eth0 -f tcp port 443 -t"
			}
			if joined != want {
				t.Fatalf("args=%q, want %q", joined, want)
			}
			if got.Timeout != 10*time.Second {
				t.Fatalf("timeout=%v, want 10s (duration 5s + 5s grace)", got.Timeout)
			}
		})
	}
}

func TestTrafficDurationTimeoutReturnsSuccessWithoutBlocking(t *testing.T) {
	stubTrafficSeams(t, func(string) (string, error) {
		return "/usr/bin/iftop", nil
	}, func(ctx context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		<-ctx.Done()
		if spec.Timeout != 6*time.Second {
			t.Errorf("spec timeout=%v, want 6s for duration 1s", spec.Timeout)
		}
		return host.ExecResult{ExitCode: -1}, ctx.Err()
	})
	opts, _, _ := iftopMenuOpts("")
	start := time.Now()
	code := xrayTraffic(context.Background(), opts, config{root: t.TempDir(), lang: "en"}, []string{"--port", "443", "--duration", "1"})
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("timeout exit code=%d, want 0", code)
	}
	if elapsed < 900*time.Millisecond || elapsed > 4*time.Second {
		t.Fatalf("timeout elapsed=%v, want about 1s", elapsed)
	}
}

func TestMenuNonTTYAndJSONDoNotBlockOnInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		tty  bool
	}{
		{name: "non-tty", args: nil, tty: false},
		{name: "json", args: []string{"--json"}, tty: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			code := Run(ctx, tc.args, Options{In: strings.NewReader("m\nsshd\n"), Out: &out, Err: &errOut, TTY: tc.tty})
			if ctx.Err() != nil {
				t.Fatal("Run blocked waiting for interactive input")
			}
			if code != 2 {
				t.Fatalf("exit code=%d, want 2", code)
			}
			if errOut.Len() == 0 {
				t.Fatal("missing non-interactive refusal diagnostic")
			}
			if tc.name == "json" && out.Len() != 0 {
				t.Fatalf("JSON invocation wrote human help to stdout: %q", out.String())
			}
		})
	}
}
