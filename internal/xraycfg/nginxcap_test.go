package xraycfg

import (
	"context"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func probeWith(version, flags string) nginxProber {
	return func(ctx context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		switch spec.Args[0] {
		case "-v":
			return host.ExecResult{Stderr: version}, nil
		default:
			return host.ExecResult{Stderr: flags}, nil
		}
	}
}

func TestDetectNginxCapabilitiesStock118IsLegacyProfile(t *testing.T) {
	original := nginxProbeRunner
	defer func() { nginxProbeRunner = original }()
	nginxProbeRunner = probeWith("nginx/1.18.0", "configure arguments: --with-stream")

	cap := DetectNginxCapabilities(context.Background())
	if cap.HTTP2Directive {
		t.Error("stock 1.18 must not render the standalone http2 on; directive")
	}
	if cap.HTTP3 {
		t.Error("stock 1.18 must not render a QUIC listener")
	}
	if !cap.StreamModule {
		t.Error("--with-stream should be detected as stream module support")
	}
}

func TestDetectNginxCapabilitiesModernBuild(t *testing.T) {
	original := nginxProbeRunner
	defer func() { nginxProbeRunner = original }()
	nginxProbeRunner = probeWith("nginx/1.25.3", "configure arguments: --with-http_v3_module --with-stream")

	cap := DetectNginxCapabilities(context.Background())
	if !cap.HTTP2Directive || !cap.HTTP3 || !cap.StreamModule {
		t.Errorf("modern build capabilities = %+v", cap)
	}
}

func TestRenderFrontListenLegacyVsModern(t *testing.T) {
	legacy := NginxCapabilities{HTTP2Directive: false, HTTP3: false, StreamModule: true}
	got := legacy.RenderFrontListen(443, true)
	want := []string{"listen 443 ssl http2;"}
	if stringsJoin(got) != stringsJoin(want) {
		t.Errorf("legacy listen = %v, want %v", got, want)
	}

	modern := NginxCapabilities{HTTP2Directive: true, HTTP3: true, StreamModule: true}
	got = modern.RenderFrontListen(443, true)
	want = []string{"listen 443 ssl;", "http2 on;", "listen 443 quic;"}
	if stringsJoin(got) != stringsJoin(want) {
		t.Errorf("modern listen = %v, want %v", got, want)
	}
}

func TestDetectNginxCapabilitiesInconclusiveProbeIsUnknown(t *testing.T) {
	original := nginxProbeRunner
	defer func() { nginxProbeRunner = original }()
	// A stub that exits 0 but prints no version/flags is inconclusive rather
	// than a confirmed legacy build.
	nginxProbeRunner = func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		return host.ExecResult{}, nil
	}

	cap := DetectNginxCapabilities(context.Background())
	if cap.Probed {
		t.Error("an empty probe must stay inconclusive (Probed=false)")
	}
	if cap.HTTP2Directive || cap.HTTP3 || cap.StreamModule {
		t.Errorf("inconclusive profile must not claim any capability: %+v", cap)
	}
}

func stringsJoin(lines []string) string {
	out := ""
	for i, l := range lines {
		if i > 0 {
			out += "\n"
		}
		out += l
	}
	return out
}

func TestRetargetTLSFrontListenSwitchesProfiles(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	base := Spec{Mode: ModeTLS, Domain: "example.com", Transport: TransportWS, Port: 10080, WSPort: 10080, Path: "/ws", UUID: "11111111-2222-3333-4444-555555555555", Email: "audit@example.com", FrontNginx: NginxCapabilities{Probed: true}}
	legacy, err := Generate(base)
	if err != nil {
		t.Fatal(err)
	}
	modern := NginxCapabilities{Probed: true, HTTP2Directive: true, HTTP3: true, StreamModule: true}
	retargeted := RetargetTLSFrontListen(legacy.NginxConf, legacy.PublicPort, modern)
	modernSpec := base
	modernSpec.FrontNginx = modern
	want, err := Generate(modernSpec)
	if err != nil {
		t.Fatal(err)
	}
	if retargeted != want.NginxConf {
		t.Fatalf("retargeted site differs from a directly rendered modern site:\n--- got ---\n%s\n--- want ---\n%s", retargeted, want.NginxConf)
	}
	if !strings.Contains(retargeted, "    http2 on;\n") || !strings.Contains(retargeted, "    listen 443 quic reuseport;\n") {
		t.Fatalf("retargeted site is missing modern directives:\n%s", retargeted)
	}
	if back := RetargetTLSFrontListen(retargeted, legacy.PublicPort, NginxCapabilities{Probed: true}); back != legacy.NginxConf {
		t.Fatalf("round trip back to the legacy profile differs:\n--- got ---\n%s\n--- want ---\n%s", back, legacy.NginxConf)
	}
	if RetargetTLSFrontListen("", legacy.PublicPort, modern) != "" {
		t.Fatal("empty site must stay empty")
	}
}
