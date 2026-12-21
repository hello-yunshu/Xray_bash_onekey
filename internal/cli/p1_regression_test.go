package cli

import (
	"reflect"
	"testing"
)

func TestLegacyFlagAliasesTranslate(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"-1", "--domain", "example.com"}, []string{"xray", "install", "--mode", "tls", "--domain", "example.com"}},
		{[]string{"-2"}, []string{"xray", "install", "--mode", "reality"}},
		{[]string{"-3"}, []string{"xray", "install", "--mode", "none"}},
		{[]string{"--install-relay", "--target", "t"}, []string{"xray", "relay", "--target", "t"}},
		{[]string{"--root", "/tmp/r", "-cu"}, []string{"--root", "/tmp/r", "xray", "cert", "renew"}},
		{[]string{"-cau", "--domain", "example.com"}, []string{"xray", "cert", "auto-update", "--domain", "example.com"}},
		{[]string{"--stats-watch", "5"}, []string{"stats", "--watch", "--interval", "5"}},
		{[]string{"--stats-reset"}, []string{"stats", "reset"}},
		{[]string{"-x"}, []string{"update", "xray"}},
		{[]string{"-n"}, []string{"update", "nginx"}},
		{[]string{"--rill-agent-install"}, []string{"rill", "install"}},
		{[]string{"-u", "--yes"}, []string{"update", "apply", "--script", "--yes"}},
		{[]string{"-uu"}, []string{"xray", "config", "edit", "--uuid5"}},
		{[]string{"-xa"}, []string{"xray", "logs", "show", "--kind", "access", "--follow"}},
		{[]string{"--error-log"}, []string{"xray", "logs", "show", "--kind", "error", "--follow"}},
		{[]string{"-c"}, []string{"xray", "logs", "clean"}},
		{[]string{"-f"}, []string{"fail2ban", "install"}},
		{[]string{"--fail2ban-list"}, []string{"fail2ban", "banned"}},
		{[]string{"--fail2ban-unban", "sshd", "203.0.113.9"}, []string{"fail2ban", "unban", "--jail", "sshd", "--ip", "203.0.113.9"}},
		{[]string{"--fail2ban-trust-add", "sshd", "203.0.113.0/24"}, []string{"fail2ban", "trust", "add", "--jail", "sshd", "--ip", "203.0.113.0/24"}},
		{[]string{"--fail2ban-trust-del", "sshd", "203.0.113.0/24"}, []string{"fail2ban", "trust", "del", "--jail", "sshd", "--ip", "203.0.113.0/24"}},
		{[]string{"--rill-agent-diagnose"}, []string{"rill", "diagnose"}},
		{[]string{"--rill-agent-timeline"}, []string{"rill", "timeline"}},
		{[]string{"--rill-agent-verify"}, []string{"rill", "verify"}},
		{[]string{"--rill-agent-safe-disable"}, []string{"rill", "mode", "safe-disabled"}},
		{[]string{"--restore"}, []string{"backup", "restore"}},
		{[]string{"--purge"}, []string{"xray", "uninstall", "--purge"}},
		{[]string{"--uninstall"}, []string{"xray", "uninstall"}},
	}
	for _, tc := range cases {
		if got := translateLegacyArgs(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("translate %v = %v, want %v", tc.in, got, tc.want)
		}
	}
	if got := translateLegacyArgs([]string{"xray", "generate"}); !reflect.DeepEqual(got, []string{"xray", "generate"}) {
		t.Fatalf("non-legacy args changed: %v", got)
	}
	if got := translateLegacyArgs([]string{"xray", "uninstall", "--purge", "--container"}); !reflect.DeepEqual(got, []string{"xray", "uninstall", "--purge", "--container"}) {
		t.Fatalf("subcommand flag was translated as a legacy alias: %v", got)
	}
}
