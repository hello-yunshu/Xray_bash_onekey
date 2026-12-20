package cli

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestSubcommandHelpPrintsUsageAndFlagTablesWithoutExecuting(t *testing.T) {
	root := t.TempDir()
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"--lang", "en", "xray", "install", "--help"}, []string{"xray install [options]", "--mode VALUE", "--transport VALUE", "--help", "makes no changes"}},
		{[]string{"--root", root, "--lang", "en", "xray", "generate", "--help"}, []string{"xray generate [options]", "--mode VALUE"}},
		{[]string{"--root", root, "--lang", "en", "backup", "--help"}, []string{"backup <subcommand> [options]", "create", "verify", "restore", "recover"}},
		{[]string{"--root", root, "--lang", "zh", "xray", "user", "--help"}, []string{"xray user <subcommand> [options]", "add", "list", "remove", "uuid"}},
		{[]string{"--root", root, "--lang", "en", "xray", "user", "add", "--help"}, []string{"xray user add [options]", "--email VALUE"}},
	}
	for _, tc := range cases {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), tc.args, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
		if code != 0 {
			t.Fatalf("help %v exit=%d stderr=%q", tc.args, code, errOut.String())
		}
		text := out.String()
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("help %v missing %q: %q", tc.args, want, text)
			}
		}
		if entries, _ := os.ReadDir(root); len(entries) != 0 {
			t.Errorf("help %v created files: %v", tc.args, entries)
		}
	}
}

func TestLegacyXTLSFlagReportsDedicatedRemovalReason(t *testing.T) {
	root := t.TempDir()
	for _, args := range [][]string{
		{"--root", root, "--lang", "en", "-4"},
		{"--root", root, "--lang", "zh", "--install-xtls"},
	} {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), args, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
		if code != 1 {
			t.Fatalf("%v exit=%d stderr=%q", args, code, errOut.String())
		}
		text := errOut.String()
		for _, want := range []string{"XTLS", "Cause", "Impact", "Next step"} {
			if strings.HasSuffix(args[3], "zh") && want != "XTLS" {
				continue
			}
			if !strings.Contains(text, want) {
				t.Errorf("%v message missing %q: %q", args, want, text)
			}
		}
		if entries, _ := os.ReadDir(root); len(entries) != 0 {
			t.Errorf("%v changed the root: %v", args, entries)
		}
	}
}

func TestLegacyTrafficBlockerFlagMapsToBlockStatus(t *testing.T) {
	for _, input := range [][]string{{"-tb"}, {"--traffic-blocker"}} {
		got := translateLegacyArgs(input)
		if strings.Join(got, " ") != "xray block status" {
			t.Fatalf("translate %v = %v", input, got)
		}
	}
}

func TestMenuRealityBalanceSecondaryChoice(t *testing.T) {
	cfg := config{root: t.TempDir(), lang: "en"}
	var out strings.Builder
	opts := Options{In: strings.NewReader("6\n"), Out: &out}
	choice, ok := menuInstallChooseReality(context.Background(), bufio.NewScanner(opts.In), opts, cfg)
	if !ok || choice.mode != "reality-balance" || choice.role != "secondary" || !choice.camouflage {
		t.Fatalf("reality option 6 = %+v ok=%t out=%q", choice, ok, out.String())
	}
	if !strings.Contains(out.String(), "6  "+i18n.T("en", "menu.install.type.realityBalanceSecondary")) {
		t.Fatalf("secondary option label missing: %q", out.String())
	}
	out.Reset()
	opts = Options{In: strings.NewReader("5\n"), Out: &out}
	choice, ok = menuInstallChooseReality(context.Background(), bufio.NewScanner(opts.In), opts, cfg)
	if !ok || choice.role != "primary" {
		t.Fatalf("reality option 5 role = %+v ok=%t", choice, ok)
	}
}

func TestMenuHomeStatusExtrasReportsRillRillMLAndLocalPort(t *testing.T) {
	root := t.TempDir()
	cfg := config{root: root, lang: "en"}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := os.MkdirAll(filepath.Join(root, "var/lib/rill-xray-agent-rillml"), 0o755); err != nil {
		t.Fatal(err)
	}
	rows := menuHomeStatusExtras(cfg, menuDailyData{PublicPort: menuDataValue[string]{State: menuDataKnown, Value: strconv.Itoa(port)}})
	joined := ""
	for _, row := range rows {
		joined += row.Text + "\n"
	}
	for _, want := range []string{
		i18n.T("en", "menu.home.rillMissing"),
		i18n.T("en", "menu.home.rillMLInstalled"),
		i18n.T("en", "menu.home.localConnUp"),
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("status extras missing %q: %q", want, joined)
		}
	}
	_ = listener.Close()
	rows = menuHomeStatusExtras(cfg, menuDailyData{PublicPort: menuDataValue[string]{State: menuDataKnown, Value: strconv.Itoa(port)}})
	joined = ""
	for _, row := range rows {
		joined += row.Text + "\n"
	}
	if !strings.Contains(joined, i18n.T("en", "menu.home.localConnDown")) {
		t.Errorf("closed local port should report unreachable: %q", joined)
	}
	rows = menuHomeStatusExtras(cfg, menuDailyData{PublicPort: menuDataValue[string]{State: menuDataUnknown}})
	joined = ""
	for _, row := range rows {
		joined += row.Text + "\n"
	}
	if !strings.Contains(joined, i18n.T("en", "menu.home.localConnUnverified")) {
		t.Errorf("unknown port should report unverified: %q", joined)
	}
}
