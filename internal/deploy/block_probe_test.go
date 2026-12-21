package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestBlockControlProbeRealityUsesLocalHostFallback(t *testing.T) {
	old := verifyRealityHandshake
	t.Cleanup(func() { verifyRealityHandshake = old })
	var gotURI, gotAddr string
	verifyRealityHandshake = func(_ context.Context, _ string, uri, addr string) error {
		gotURI, gotAddr = uri, addr
		return nil
	}
	cases := []struct {
		name       string
		mode       string
		nginxFront bool
	}{
		{name: "reality-direct", mode: xraycfg.ModeReality},
		{name: "reality-nginx", mode: xraycfg.ModeRealityNginx, nginxFront: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			paths, err := host.NewPaths(root)
			if err != nil {
				t.Fatal(err)
			}
			g, err := xraycfg.Generate(xraycfg.Spec{
				Mode: tc.mode, Domain: "example.com", Transport: xraycfg.TransportRaw, Port: 8443,
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.nginxFront {
				dir := filepath.Join(root, "etc/idleleo/conf/nginx")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "00-xray.conf"), []byte("stream {\n  listen 8443;\n}\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			probe, err := blockControlProbe(context.Background(), paths, g.Config)
			if err != nil {
				t.Fatalf("blockControlProbe failed on a Reality install: %v", err)
			}
			if !strings.HasPrefix(probe, "ok: vless+reality") {
				t.Fatalf("probe report = %q", probe)
			}
			if !strings.Contains(gotURI, "sni=example.com") || !strings.Contains(gotURI, "security=reality") {
				t.Fatalf("share URI lost Reality SNI/security: %q", gotURI)
			}
			if gotAddr == "" || !strings.HasSuffix(gotAddr, ":8443") && !strings.HasSuffix(gotAddr, ":9443") {
				t.Fatalf("probe address = %q", gotAddr)
			}
		})
	}
}
