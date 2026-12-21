package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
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
