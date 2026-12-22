package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestXrayShareMultiInboundPropagatesXHTTPClashWarning(t *testing.T) {
	dir := t.TempDir()
	config := `{
  "inbounds": [
    {"tag":"reality-in","listen":"0.0.0.0","port":9443,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"u@example.com"}],"decryption":"none"},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"target":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"oD7nlMJVY4oXH5eom_ijOe741Y4WDjpCm6_bzYRCvmk","shortIds":["0123456789abcdef"]}}},
    {"tag":"ws-in","listen":"0.0.0.0","port":8444,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"u@example.com"}],"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/ws"}}},
    {"tag":"xhttp-in","listen":"0.0.0.0","port":8445,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"u@example.com"}],"decryption":"none"},"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"path":"/xh"}}}
  ],
  "outbounds": [{"protocol":"freedom","tag":"direct"}]
}`
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"xray", "share", "--path", path, "--host", "public.example.com", "--json"}, Options{Out: &out, Err: &errOut})
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut.String())
	}
	var info xraycfg.ShareInfo
	if err := json.Unmarshal(out.Bytes(), &info); err != nil {
		t.Fatalf("invalid JSON: %v: %s", err, out.String())
	}
	if len(info.AdditionalShares) != 2 {
		t.Fatalf("additional shares=%d, want 2: %s", len(info.AdditionalShares), out.String())
	}
	xhttp := info.AdditionalShares[1]
	if xhttp.Transport != "xhttp" || xhttp.ClashYAML != "" {
		t.Fatalf("xhttp share=%+v", xhttp)
	}
	if xhttp.Warning != "clash-xhttp-unsupported" {
		t.Fatalf("xhttp warning=%q", xhttp.Warning)
	}
	if !strings.Contains(strings.Join(info.Warnings, "; "), "additional inbound 2: clash-xhttp-unsupported") {
		t.Fatalf("top-level warnings=%v", info.Warnings)
	}
}
