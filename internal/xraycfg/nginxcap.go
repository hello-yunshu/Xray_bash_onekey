package xraycfg

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// NginxCapabilities records which nginx front directives the installed build
// supports. stock nginx 1.18 (D-02) predates the `http2 on;` directive and
// has no QUIC/HTTP3 module; the stream module (D-03) may also be absent.
type NginxCapabilities struct {
	// HTTP2Directive is true when the build accepts the standalone `http2 on;`
	// directive (nginx >= 1.25.1). Older builds must use `listen ... http2`.
	HTTP2Directive bool
	// HTTP3 is true when the build was compiled with HTTP/3 (QUIC) support.
	HTTP3 bool
	// StreamModule is true when the stream module is loadable/built in.
	StreamModule bool
}

// nginxProber is the seam for probing the installed nginx version and build
// flags. Production wiring uses host.Run; tests inject a fake.
type nginxProber func(ctx context.Context, spec host.ExecSpec) (host.ExecResult, error)

var nginxProbeRunner nginxProber = host.Run

var nginxVersionRe = regexp.MustCompile(`nginx/([0-9]+)\.([0-9]+)`)

// DetectNginxCapabilities probes `nginx -v` and `nginx -V`. A missing binary
// leaves every capability false, which callers treat as a conservative
// legacy-front profile rather than a fatal error.
func DetectNginxCapabilities(ctx context.Context) NginxCapabilities {
	cap := NginxCapabilities{}
	versionOut, err := nginxProbeRunner(ctx, host.ExecSpec{Path: "nginx", Args: []string{"-v"}, Timeout: 10 * time.Second})
	if err != nil {
		return cap
	}
	versionText := versionOut.Stderr + versionOut.Stdout
	flagsOut, err := nginxProbeRunner(ctx, host.ExecSpec{Path: "nginx", Args: []string{"-V"}, Timeout: 10 * time.Second})
	if err == nil {
		versionText += "\n" + flagsOut.Stderr + flagsOut.Stdout
	}

	major, minor := parseNginxVersion(versionText)
	cap.HTTP2Directive = major > 1 || (major == 1 && minor >= 25)
	lower := strings.ToLower(versionText)
	cap.HTTP3 = strings.Contains(lower, "--with-http_v3_module") || strings.Contains(lower, "quic")
	cap.StreamModule = strings.Contains(lower, "--with-stream")
	return cap
}

func parseNginxVersion(text string) (major, minor int) {
	m := nginxVersionRe.FindStringSubmatch(text)
	if m == nil {
		return 0, 0
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return major, minor
}

// RenderFrontListen returns the compatible ssl/http2/quic listen directives for
// the detected profile. A legacy build gets `listen <port> ssl http2;` and no
// QUIC line; a modern build gets `listen <port> ssl; http2 on;` plus the QUIC
// listener when HTTP3 is built in.
func (c NginxCapabilities) RenderFrontListen(port int, ssl bool) []string {
	if port < 1 || port > 65535 {
		return nil
	}
	lines := []string{}
	if ssl {
		if c.HTTP2Directive {
			lines = append(lines, "listen "+strconv.Itoa(port)+" ssl;")
			lines = append(lines, "http2 on;")
		} else {
			lines = append(lines, "listen "+strconv.Itoa(port)+" ssl http2;")
		}
		if c.HTTP3 {
			lines = append(lines, "listen "+strconv.Itoa(port)+" quic;")
		}
	} else {
		lines = append(lines, "listen "+strconv.Itoa(port)+";")
	}
	return lines
}
