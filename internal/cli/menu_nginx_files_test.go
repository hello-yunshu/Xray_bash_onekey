package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nginxMenuRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "etc/idleleo/conf/nginx")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".idleleo-phase01-sandbox"), []byte("I_ACCEPT_DISPOSABLE_SANDBOX\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "old.example.com.serverNames"), []byte("old.example.com reality;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestMenuConfigNginxFilesRouteHandledAndListsFragments(t *testing.T) {
	root := nginxMenuRoot(t)
	h := newMenuNetworkHarness(t, root, "0\n")
	if !h.run(t, "nginx-files", "xray nginx-files list") {
		t.Fatal("nginx-files mode must be handled by the network task router")
	}
	if !strings.Contains(h.out.String(), "old.example.com.serverNames") {
		t.Fatalf("fragment list not rendered: %s", h.out.String())
	}
}

func TestMenuConfigNginxFilesCreateServerNamesUsesCLI(t *testing.T) {
	root := nginxMenuRoot(t)
	h := newMenuNetworkHarness(t, root, "2\nnew.example.com\n1\n\n0\n")
	h.run(t, "nginx-files", "xray nginx-files list")
	if len(h.calls) != 1 {
		t.Fatalf("calls=%+v stderr=%s", h.calls, h.err.String())
	}
	if h.calls[0].cmd != "xray" || strings.Join(h.calls[0].args[:2], " ") != "nginx-files add-server-name" {
		t.Fatalf("unexpected dispatch: %+v", h.calls[0])
	}
	args := networkArgsMap(h.calls[0].args)
	if args["--name"] != "new.example.com" || args["--upstream"] != "reality" {
		t.Fatalf("args=%v", args)
	}
}

func TestMenuConfigNginxFilesGuidedUpstreamPromptsAndAddsFirewall(t *testing.T) {
	root := nginxMenuRoot(t)
	h := newMenuNetworkHarness(t, root, "3\n1\n127.0.0.2\n10444\n30\n1\n\n0\n")
	h.run(t, "nginx-files", "xray nginx-files list")
	if len(h.calls) != 1 {
		t.Fatalf("calls=%+v stderr=%s", h.calls, h.err.String())
	}
	if strings.Join(h.calls[0].args[:2], " ") != "nginx-files add-upstream" {
		t.Fatalf("unexpected dispatch: %+v", h.calls[0])
	}
	args := networkArgsMap(h.calls[0].args)
	for key, want := range map[string]string{"--upstream": "reality", "--host": "127.0.0.2", "--port": "10444", "--weight": "30"} {
		if args[key] != want {
			t.Fatalf("%s=%q want %q (%v)", key, args[key], want, args)
		}
	}
	found := false
	for _, a := range h.calls[0].args {
		if a == "--firewall" {
			found = true
		}
	}
	if !found {
		t.Fatalf("firewall confirmation did not pass --firewall: %v", h.calls[0].args)
	}
}

func TestMenuConfigNginxFilesEditDeleteAndBalanceServerNamesRoutes(t *testing.T) {
	cases := []struct {
		name  string
		input string
		cmd   string
		args  map[string]string
	}{
		{"edit serverNames", "4\n1\n1\n\n0\n", "xray", map[string]string{"--name": "old.example.com", "--upstream": "reality"}},
		{"delete fragment", "5\n1\n1\n\n0\n", "xray", map[string]string{"--name": "old.example.com.serverNames"}},
		{"balance list", "6\n\n0\n", "xray", map[string]string{"--upstream": ""}},
		{"serverNames config edit", "9\nnew.example.com\n1\n\n0\n", "xray", map[string]string{"--server-names": "new.example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := nginxMenuRoot(t)
			h := newMenuNetworkHarness(t, root, tc.input)
			h.run(t, "nginx-files", "xray nginx-files list")
			if len(h.calls) != 1 {
				t.Fatalf("calls=%+v stderr=%s", h.calls, h.err.String())
			}
			if h.calls[0].cmd != tc.cmd {
				t.Fatalf("cmd=%s want=%s", h.calls[0].cmd, tc.cmd)
			}
			args := networkArgsMap(h.calls[0].args)
			for k, want := range tc.args {
				if want == "" {
					continue
				}
				if args[k] != want {
					t.Fatalf("%s=%q want %q args=%v", k, args[k], want, h.calls[0].args)
				}
			}
		})
	}
}
