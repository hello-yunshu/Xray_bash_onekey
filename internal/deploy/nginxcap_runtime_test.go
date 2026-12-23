package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// TestFrontNginxCapabilitiesPrefersExplicitThenManaged proves the probe target
// order: an explicit --nginx-bin wins, otherwise the managed binary already
// installed under the root is probed, and with neither present the zero
// (conservative legacy) profile is returned without consulting a host nginx.
func TestFrontNginxCapabilitiesPrefersExplicitThenManaged(t *testing.T) {
	root := sandbox(t)
	var probed []string
	oldDetector := nginxCapDetector
	nginxCapDetector = func(_ context.Context, bin string) xraycfg.NginxCapabilities {
		probed = append(probed, bin)
		return modernFront
	}
	defer func() { nginxCapDetector = oldDetector }()

	if caps := FrontNginxCapabilities(context.Background(), root, ""); caps != (xraycfg.NginxCapabilities{}) {
		t.Fatalf("fresh root must yield the conservative zero profile, got %+v", caps)
	}
	if len(probed) != 0 {
		t.Fatalf("fresh root must not probe a host binary, probed %v", probed)
	}

	if caps := FrontNginxCapabilities(context.Background(), root, "/opt/nginx/sbin/nginx"); !caps.HTTP2Directive || len(probed) != 1 || probed[0] != "/opt/nginx/sbin/nginx" {
		t.Fatalf("explicit binary must be probed, caps=%+v probed=%v", caps, probed)
	}

	managed := filepath.Join(root, nginx.InstallDirRel, "sbin", "nginx")
	if err := os.MkdirAll(filepath.Dir(managed), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if caps := FrontNginxCapabilities(context.Background(), root, ""); !caps.HTTP2Directive || len(probed) != 2 || !strings.HasSuffix(probed[1], "/usr/local/nginx/sbin/nginx") {
		t.Fatalf("managed binary must be probed when no explicit binary is given, caps=%+v probed=%v", caps, probed)
	}
}

// TestInstallManagedNginxReprobesInstalledBinaryForTLSSite drives the managed
// TLS path end to end: the fresh install starts before any managed binary
// exists, so the pre-install probe is inconclusive; the post-install probe of
// the binary that actually landed must retarget the site's listen directives.
func TestInstallManagedNginxReprobesInstalledBinaryForTLSSite(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	oldDetector := nginxCapDetector
	var probedBins []string
	nginxCapDetector = func(_ context.Context, bin string) xraycfg.NginxCapabilities {
		probedBins = append(probedBins, bin)
		cap := modernFront
		cap.Probed = true
		return cap
	}
	defer func() { nginxCapDetector = oldDetector }()

	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "tls",
		Port: 8443, Domain: "example.com", NoService: true,
	})
	if err != nil {
		t.Fatalf("managed TLS install failed: %v", err)
	}
	if len(probedBins) != 1 || !strings.HasSuffix(probedBins[0], "/usr/local/nginx/sbin/nginx") {
		t.Fatalf("post-install probe must target the installed managed binary, got %v", probedBins)
	}
	body, err := os.ReadFile(filepath.Join(rep.NginxDir, nginx.MainConf))
	if err != nil {
		t.Fatal(err)
	}
	conf := string(body)
	for _, needle := range []string{"http2 on;", "listen 443 quic reuseport;", "listen [::]:443 quic reuseport;"} {
		if !strings.Contains(conf, needle) {
			t.Errorf("retargeted site missing %q:\n%s", needle, conf)
		}
	}
	if strings.Contains(conf, "ssl http2 reuseport;") {
		t.Errorf("retargeted modern site kept the legacy listen form:\n%s", conf)
	}
}

// TestInstallManagedNginxRefusesStreamFrontWhenInstalledBinaryLacksStream
// proves the post-install probe is a real gate: a managed binary without the
// stream module refuses a Reality+Nginx front before any site file is written,
// even though the pre-install probe had nothing to inspect.
func TestInstallManagedNginxRefusesStreamFrontWhenInstalledBinaryLacksStream(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	oldDetector := nginxCapDetector
	nginxCapDetector = func(context.Context, string) xraycfg.NginxCapabilities {
		return xraycfg.NginxCapabilities{Probed: true, HTTP2Directive: true}
	}
	defer func() { nginxCapDetector = oldDetector }()

	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: xraycfg.ModeRealityNginx,
		Port: 8443, Domain: "example.com", NoService: true,
	})
	if err == nil || !strings.Contains(err.Error(), "stream module") {
		t.Fatalf("stream-less managed binary must refuse the front: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, nginxDirRel, nginx.MainConf)); !os.IsNotExist(statErr) {
		t.Fatalf("site file must not be written after the refusal (stat err=%v)", statErr)
	}
}

// TestEditRefusesStreamFrontWhenProbedFrontLacksStreamModule proves the edit
// re-render path runs the same stream gate before reporting a plan or writing
// anything.
func TestEditRefusesStreamFrontWhenProbedFrontLacksStreamModule(t *testing.T) {
	root, configPath, _ := editSandbox(t)
	node, err := xraycfg.Generate(xraycfg.Spec{
		Mode: xraycfg.ModeRealityNginx, Domain: "example.com", Port: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, node.Config, 0o600); err != nil {
		t.Fatal(err)
	}
	nginxDir := filepath.Join(root, nginxDirRel)
	if err := os.MkdirAll(nginxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nginxDir, nginx.MainConf),
		[]byte("stream {\n    server {\n        listen 443;\n    }\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldDetector := nginxCapDetector
	nginxCapDetector = func(context.Context, string) xraycfg.NginxCapabilities {
		return xraycfg.NginxCapabilities{Probed: true, HTTP2Directive: true}
	}
	defer func() { nginxCapDetector = oldDetector }()

	_, err = EditConfig(context.Background(), EditSpec{
		Root: root, Request: xraycfg.EditRequest{ShortIDAuto: true}, DryRun: true,
	})
	if err == nil || !strings.Contains(err.Error(), "stream module") {
		t.Fatalf("stream-less front must refuse the edit: %v", err)
	}
}
