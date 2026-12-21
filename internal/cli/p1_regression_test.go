package cli

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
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

func TestConfigEditUUID5DerivesAndValidates(t *testing.T) {
	req, err := editRequestFromFlags([]string{"--uuid5", "demo-map"}, "en")
	if err != nil {
		t.Fatal(err)
	}
	if req.UUID5 != "demo-map" {
		t.Fatalf("UUID5=%q", req.UUID5)
	}
	if req.UUID != xraycfg.UUIDv5Default("demo-map") {
		t.Fatalf("derived UUID=%q", req.UUID)
	}
	req, err = editRequestFromFlags([]string{"--uuid5", ""}, "en")
	if err != nil {
		t.Fatal(err)
	}
	if req.UUID5 == "" || req.UUID != xraycfg.UUIDv5Default(req.UUID5) || len([]rune(req.UUID5)) > 30 {
		t.Fatalf("auto mapping: %+v", req)
	}
	if _, err := editRequestFromFlags([]string{"--uuid5", strings.Repeat("a", 31)}, "en"); err == nil {
		t.Fatal("mapping longer than 30 accepted")
	}
	if _, err := editRequestFromFlags([]string{"--uuid5", "demo", "--uuid", "11111111-2222-3333-4444-555555555555"}, "en"); err == nil {
		t.Fatal("conflicting --uuid/--uuid5 accepted")
	}
}

func TestMenuConfigEditOffersUUID5Mapping(t *testing.T) {
	data := menuDailyData{
		Transport: menuDataValue[string]{State: menuDataKnown, Value: "xhttp"},
		TLS:       menuDataValue[string]{State: menuDataKnown, Value: "Reality"},
	}
	var field *menuConfigEditField
	for _, f := range menuConfigEditFields(data) {
		if f.Key == "uuid5" {
			copied := f
			field = &copied
		}
	}
	if field == nil || field.Flag != "--uuid5" || field.LabelKey != "menu.edit.field.uuid5" {
		t.Fatalf("UUIDv5 field missing: %#v", field)
	}
	if got := menuConfigEditValidate(*field, "en")(strings.Repeat("a", 30)); got != "" {
		t.Fatalf("valid mapping rejected: %s", got)
	}
	if got := menuConfigEditValidate(*field, "en")(strings.Repeat("a", 31)); got == "" {
		t.Fatal("overlong mapping accepted")
	}
	args := menuConfigEditArgs(config{root: "/"}, *field, "demo-map", true)
	if !containsArg(args, "--uuid5") || !containsArg(args, "demo-map") {
		t.Fatalf("args=%v", args)
	}
}
