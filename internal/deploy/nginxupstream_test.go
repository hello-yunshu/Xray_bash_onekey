package deploy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/netcfg"
)

func upstreamSandbox(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, nginxDirRel), 0o755); err != nil {
		t.Fatal(err)
	}
	oldTest := balanceNginxTest
	balanceNginxTest = func(context.Context, string) error { return nil }
	t.Cleanup(func() { balanceNginxTest = oldTest })
	return root
}

func TestAddUpstreamFragmentGuidedBuildsServerAndAddsFirewall(t *testing.T) {
	root := upstreamSandbox(t)
	oldFW := netcfgEnsurePort
	calls := 0
	netcfgEnsurePort = func(_ context.Context, gotRoot string, port int, _ netcfg.FamilySet, allow bool) (netcfg.Report, error) {
		calls++
		if gotRoot != root || port != 10444 || !allow {
			t.Fatalf("firewall args root=%q port=%d allow=%v", gotRoot, port, allow)
		}
		return netcfg.Report{New: netcfg.NewPorts([]int{port}, nil)}, nil
	}
	t.Cleanup(func() { netcfgEnsurePort = oldFW })

	files, path, fwPort, _, err := AddUpstreamFragment(context.Background(), UpstreamFragmentSpec{
		Root: root, AllowContainerWrites: true, Upstream: "ws", Host: "127.0.0.2", Port: 10444, Weight: 30, ManageFirewall: true,
	})
	if err != nil {
		t.Fatalf("add upstream: %v", err)
	}
	if len(files) != 1 || filepath.Base(path) != "127.0.0.2.wsServers" || fwPort != 10444 || calls != 1 {
		t.Fatalf("files=%+v path=%s fwPort=%d calls=%d", files, path, fwPort, calls)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "server 127.0.0.2:10444 weight=30 max_fails=2 fail_timeout=10;\n"
	if string(body) != want {
		t.Fatalf("content=%q want=%q", body, want)
	}
	// Repeating the same guided request is idempotent at the file level.
	if _, _, _, _, err := AddUpstreamFragment(context.Background(), UpstreamFragmentSpec{
		Root: root, AllowContainerWrites: true, Upstream: "ws", Host: "127.0.0.2", Port: 10444, Weight: 30, ManageFirewall: true,
	}); err != nil {
		t.Fatalf("repeat upstream: %v", err)
	}
	if calls != 2 {
		t.Fatalf("firewall calls=%d", calls)
	}
	body2, _ := os.ReadFile(path)
	if string(body2) != want {
		t.Fatalf("repeat changed content: %q", body2)
	}
}

func TestAddUpstreamFragmentFirewallFailureRollsBackFile(t *testing.T) {
	root := upstreamSandbox(t)
	oldFW := netcfgEnsurePort
	netcfgEnsurePort = func(context.Context, string, int, netcfg.FamilySet, bool) (netcfg.Report, error) {
		return netcfg.Report{}, errors.New("iptables failed")
	}
	t.Cleanup(func() { netcfgEnsurePort = oldFW })

	_, _, _, _, err := AddUpstreamFragment(context.Background(), UpstreamFragmentSpec{
		Root: root, AllowContainerWrites: true, Upstream: "reality", Host: "198.51.100.7", Port: 10445, ManageFirewall: true,
	})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("want rolled-back error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, nginxDirRel, "198.51.100.7.realityServers")); !os.IsNotExist(statErr) {
		t.Fatalf("failed firewall must remove fragment: %v", statErr)
	}
}

func TestAddUpstreamFragmentRejectsInvalidGuidedInput(t *testing.T) {
	root := upstreamSandbox(t)
	cases := []UpstreamFragmentSpec{
		{Root: root, AllowContainerWrites: true, Upstream: "bogus", Host: "127.0.0.2", Port: 10444},
		{Root: root, AllowContainerWrites: true, Upstream: "reality", Host: "bad host;", Port: 10444},
		{Root: root, AllowContainerWrites: true, Upstream: "reality", Host: "127.0.0.2", Port: 0},
		{Root: root, AllowContainerWrites: true, Upstream: "reality", Host: "127.0.0.2", Port: 65536},
		{Root: root, AllowContainerWrites: true, Upstream: "reality", Host: "127.0.0.2", Port: 10444, Weight: -1},
	}
	for i, spec := range cases {
		if _, _, _, _, err := AddUpstreamFragment(context.Background(), spec); err == nil {
			t.Fatalf("case %d should be rejected: %+v", i, spec)
		}
	}
}
