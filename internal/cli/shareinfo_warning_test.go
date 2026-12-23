package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

// A user change has already committed to the runtime config before the share
// files are refreshed. If that refresh fails, the CLI must keep the committed
// change but tell the operator that the share/Clash files are stale instead of
// swallowing the error and leaving old credentials on disk silently.
func TestUserAddReportsShareInfoWriteFailure(t *testing.T) {
	root := t.TempDir()
	raw := `{"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":443,"protocol":"vless",` +
		`"settings":{"clients":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","email":"first@example.com"}]},` +
		`"streamSettings":{"network":"tcp","security":"reality"}}],"outbounds":[{"protocol":"freedom"}]}`
	cfgDir := filepath.Join(root, "etc/idleleo/conf/xray")
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(raw), 0640); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{
		"schemaVersion": 1, "activeEngine": "xray", "role": "node",
		"tls": "Reality", "transport": "tcp",
		"runtimeConfigPath": "etc/idleleo/conf/xray/config.json",
		"runtimeSha256":     store.HashBytes([]byte(raw)),
	}
	metaRaw, _ := json.Marshal(meta)
	metaDir := filepath.Join(root, "etc/idleleo/v1")
	if err := os.MkdirAll(metaDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(metaDir, "metadata.json"), metaRaw, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Occupy the share-info directory path with a regular file so creating
	// xray_info.inf / xray_info_clash.yaml must fail after the config commit.
	if err := os.WriteFile(filepath.Join(root, "etc/idleleo/info"), []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := run(t, "--root", root, "xray", "user", "add", "--sandbox", root,
		"--inbound", "0", "--uuid", "11111111-1111-4111-8111-111111111111",
		"--email", "second@example.com", "--validator", "/usr/bin/true", "--json")
	if code != 0 {
		t.Fatalf("committed user add must not be reported as failed: %d %q %q", code, out, errOut)
	}
	var payload struct {
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid json output: %v: %s", err, out)
	}
	if len(payload.Warnings) != 1 || !strings.HasPrefix(payload.Warnings[0], "share-info:") {
		t.Fatalf("missing share-info warning: %s", out)
	}
	updated, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "11111111-1111-4111-8111-111111111111") {
		t.Fatalf("user missing from config: %s", updated)
	}
}
