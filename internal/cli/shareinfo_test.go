package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestXrayShareWriteInfoPersistsSensitiveFiles(t *testing.T) {
	config := `{
  "inbounds": [
    {"tag":"reality-in","listen":"0.0.0.0","port":9443,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"u@example.com"}],"decryption":"none"},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"target":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"oD7nlMJVY4oXH5eom_ijOe741Y4WDjpCm6_bzYRCvmk","shortIds":["0123456789abcdef"]}}},
    {"tag":"ws-in","listen":"0.0.0.0","port":8444,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"u@example.com"}],"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/ws"}}},
    {"tag":"xhttp-in","listen":"0.0.0.0","port":8445,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"u@example.com"}],"decryption":"none"},"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"path":"/xh"}}}
  ],
  "outbounds": [{"protocol":"freedom","tag":"direct"}]
}`
	root, cfgPath := writeShareRoot(t, []byte(config), &store.Metadata{
		TLS: "Reality", Transport: "raw",
		Install: &store.InstallSnapshot{Port: 443, Host: "public.example.com", ServerNames: []string{"www.example.com"}},
	})
	code, _, raw := shareJSON(t, "--root", root, "xray", "share", "--path", cfgPath, "--host", "public.example.com", "--write-info", "--json")
	if code != 0 {
		t.Fatalf("share --write-info failed: %s", raw)
	}
	infoPath := filepath.Join(root, "etc/idleleo/info/xray_info.inf")
	clashPath := filepath.Join(root, "etc/idleleo/info/xray_info_clash.yaml")
	for _, p := range []string{infoPath, clashPath} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("missing %s: %v", p, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o want 600", p, st.Mode().Perm())
		}
	}
	infoRaw, _ := os.ReadFile(infoPath)
	info := string(infoRaw)
	for _, want := range []string{
		"host=public.example.com", "share=vless://", "share[inbound 1, transport=ws]=vless://",
		"share[inbound 2, transport=xhttp]=vless://", "warning=additional inbound 2: clash-xhttp-unsupported",
		"clash_config=etc/idleleo/info/xray_info_clash.yaml",
	} {
		if !strings.Contains(info, want) {
			t.Fatalf("info missing %q:\n%s", want, info)
		}
	}
	if strings.Contains(info, "privateKey") || strings.Contains(info, "oD7nlMJVY4oXH5eom") {
		t.Fatalf("info leaked private key material:\n%s", info)
	}
	clashRaw, _ := os.ReadFile(clashPath)
	clash := string(clashRaw)
	if !strings.Contains(clash, "proxies:\n") || strings.Count(clash, "  - name: ") != 2 {
		t.Fatalf("clash proxies = %d, want 2:\n%s", strings.Count(clash, "  - name: "), clash)
	}
	if !strings.Contains(clash, "type: vless") || !strings.Contains(clash, "network: tcp") || !strings.Contains(clash, "network: ws") {
		t.Fatalf("clash missing vless entries:\n%s", clash)
	}
	// Both generated nodes use the same base name; the merged document must
	// not contain duplicate proxy identifiers.
	names := map[string]bool{}
	for _, line := range strings.Split(clash, "\n") {
		if strings.HasPrefix(line, "  - name: ") {
			if names[line] {
				t.Fatalf("duplicate clash proxy name %s:\n%s", line, clash)
			}
			names[line] = true
		}
	}
	code, out, errOut := run(t, "--root", root, "show")
	if code != 0 {
		t.Fatalf("show failed rc=%d: %s%s", code, out, errOut)
	}
	if !strings.Contains(out, "host=public.example.com") {
		t.Fatalf("show did not parse info file: %s", out)
	}
}

func TestXrayShareMultiInboundSurvivesIdentityRebinding(t *testing.T) {
	config := `{"inbounds":[
	 {"tag":"r","listen":"0.0.0.0","port":9443,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"u@example.com"}],"decryption":"none"},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"target":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"oD7nlMJVY4oXH5eom_ijOe741Y4WDjpCm6_bzYRCvmk","shortIds":["0123456789abcdef"]}}},
	 {"tag":"w","listen":"0.0.0.0","port":8444,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"w@example.com"}],"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/ws"}}},
	 {"tag":"x","listen":"0.0.0.0","port":8445,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"x@example.com"}],"decryption":"none"},"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"path":"/xh"}}}
	],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	root, cfgPath := writeShareRoot(t, []byte(config), &store.Metadata{
		TLS: "Reality", Transport: "raw",
		Install: &store.InstallSnapshot{Port: 443, Host: "public.example.com", ServerNames: []string{"www.example.com"}},
	})
	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the identity sidecar written by a real install; its binding
	// triggers the primary-link re-render path.
	uuid := "11111111-2222-4333-8444-555555555555"
	if err := store.SaveIdentity(paths, store.Identity{RealityClients: map[string]store.RealityClient{
		uuid: {ShortIDs: "fedcba9876543210", SpiderXPath: "/static/custom.js"},
	}}); err != nil {
		t.Fatal(err)
	}
	code, _, raw := shareJSON(t, "--root", root, "xray", "share", "--path", cfgPath, "--host", "public.example.com", "--write-info", "--json")
	if code != 0 {
		t.Fatalf("share failed: %s", raw)
	}
	infoRaw, _ := os.ReadFile(filepath.Join(root, "etc/idleleo/info/xray_info.inf"))
	info := string(infoRaw)
	if !strings.Contains(info, "sid=fedcba9876543210") || !strings.Contains(info, "spx=/static/custom.js") {
		t.Fatalf("identity binding was not applied:\n%s", info)
	}
	for _, want := range []string{"share[inbound 1, transport=ws]=vless://", "share[inbound 2, transport=xhttp]=vless://", "warning=additional inbound 2: clash-xhttp-unsupported"} {
		if !strings.Contains(info, want) {
			t.Fatalf("identity rebinding dropped %q:\n%s", want, info)
		}
	}
	clashRaw, _ := os.ReadFile(filepath.Join(root, "etc/idleleo/info/xray_info_clash.yaml"))
	if strings.Count(string(clashRaw), "  - name: ") != 2 {
		t.Fatalf("expected 2 clash proxies after rebinding:\n%s", clashRaw)
	}
}

const shareRealityConfig = `{
  "inbounds": [{
    "tag": "reality-in", "listen": "0.0.0.0", "port": 9443, "protocol": "vless",
    "settings": {"clients": [{"id": "11111111-2222-4333-8444-555555555555", "email": "u@example.com"}], "decryption": "none"},
    "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
      "target": "www.example.com:443", "serverNames": ["www.example.com"],
      "privateKey": "oD7nlMJVY4oXH5eom_ijOe741Y4WDjpCm6_bzYRCvmk", "shortIds": ["0123456789abcdef"]
    }}
  }],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}`

func TestShareInfoFromConfigUsesRealityInstallHost(t *testing.T) {
	root, cfgPath := writeShareRoot(t, []byte(shareRealityConfig), &store.Metadata{
		TLS: "Reality", Transport: "raw",
		Install: &store.InstallSnapshot{
			Port: 443, Host: "203.0.113.10", Target: "www.example.com:443",
			ServerNames: []string{"www.example.com"},
		},
	})
	if _, _, err := writeShareInfoFromConfig(root, cfgPath, xraycfg.ShareOptions{}); err != nil {
		t.Fatalf("writeShareInfoFromConfig: %v", err)
	}
	infoRaw, err := os.ReadFile(filepath.Join(root, "etc/idleleo/info/xray_info.inf"))
	if err != nil {
		t.Fatal(err)
	}
	info := string(infoRaw)
	if !strings.Contains(info, "host=203.0.113.10\n") {
		t.Fatalf("persisted info did not use Reality local-IP host:\n%s", info)
	}
	if !strings.Contains(info, "@203.0.113.10:") || strings.Contains(info, "@www.example.com:") {
		t.Fatalf("share link dialed the camouflage SNI instead of install host:\n%s", info)
	}
	if !strings.Contains(info, "warning=share host inferred from install metadata") {
		t.Fatalf("missing inferred-host warning:\n%s", info)
	}
}

func TestFallbackShareHostRealityDoesNotUseSNI(t *testing.T) {
	root, cfgPath := writeShareRoot(t, []byte(shareRealityConfig), &store.Metadata{
		TLS: "Reality", Transport: "raw",
		Install: &store.InstallSnapshot{
			Port: 443, Target: "www.example.com:443",
			ServerNames: []string{"www.example.com"},
		},
	})
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := fallbackShareHost(root, cfgPath, raw); got != "" {
		t.Fatalf("Reality fallback host = %q, want empty instead of SNI/target", got)
	}
	if _, _, err := writeShareInfoFromConfig(root, cfgPath, xraycfg.ShareOptions{}); err == nil || !strings.Contains(err.Error(), "--host is required") {
		t.Fatalf("expected explicit --host requirement, got %v", err)
	}
}
