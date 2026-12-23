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
	// Probed reports whether the binary answered with a recognizable version or
	// build-flag output. The all-zero value means "no front was probed" and
	// keeps the Bash-parity default profile (modern: split `http2 on;` + QUIC),
	// which the bundled managed build accepts. A conclusive probe of an older
	// build sets Probed and HTTP2Directive=false to select the legacy listen
	// form; a stream-front install is not refused on an inconclusive probe —
	// the post-install `nginx -t` verification remains the backstop.
	Probed bool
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

// DetectNginxCapabilities probes `nginx -v` and `nginx -V` on PATH. A missing
// binary leaves every capability false (the zero profile), which callers treat
// as "nothing probed" and render with the parity-default modern profile rather
// than a fatal error.
func DetectNginxCapabilities(ctx context.Context) NginxCapabilities {
	return DetectNginxCapabilitiesAt(ctx, "")
}

// DetectNginxCapabilitiesAt probes an explicit nginx binary. An empty bin
// falls back to the PATH lookup. The zero (unprobed) profile is returned when
// the binary cannot be executed.
func DetectNginxCapabilitiesAt(ctx context.Context, bin string) NginxCapabilities {
	cap := NginxCapabilities{}
	path := bin
	if path == "" {
		path = "nginx"
	}
	versionOut, err := nginxProbeRunner(ctx, host.ExecSpec{Path: path, Args: []string{"-v"}, Timeout: 10 * time.Second})
	if err != nil {
		return cap
	}
	versionText := versionOut.Stderr + versionOut.Stdout
	flagsOut, err := nginxProbeRunner(ctx, host.ExecSpec{Path: path, Args: []string{"-V"}, Timeout: 10 * time.Second})
	if err == nil {
		versionText += "\n" + flagsOut.Stderr + flagsOut.Stdout
	}

	major, minor := parseNginxVersion(versionText)
	cap.Probed = major > 0 || strings.TrimSpace(versionText) != ""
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

// frontListenDirectives renders the indented listen/http2 directive block for
// the public TLS server of a capability profile. It is the single place that
// knows both nginx directive forms: legacy builds take
// `listen <port> ssl http2 reuseport;` with no QUIC listener; modern builds
// (>= 1.25.1) split http2 onto its own `http2 on;` directive and get QUIC
// listeners only when HTTP/3 was compiled in.
func frontListenDirectives(port int, cap NginxCapabilities) string {
	cap = cap.effectiveFront()
	var b strings.Builder
	p := strconv.Itoa(port)
	if cap.HTTP2Directive {
		b.WriteString("    listen " + p + " ssl reuseport;\n")
		b.WriteString("    listen [::]:" + p + " ssl reuseport;\n")
		b.WriteString("    http2 on;\n")
		if cap.HTTP3 {
			b.WriteString("    listen " + p + " quic reuseport;\n")
			b.WriteString("    listen [::]:" + p + " quic reuseport;\n")
		}
		return b.String()
	}
	b.WriteString("    listen " + p + " ssl http2 reuseport;\n")
	b.WriteString("    listen [::]:" + p + " ssl http2 reuseport;\n")
	return b.String()
}

// effectiveFront normalizes a capability profile for rendering. The all-zero
// value means "no front was probed": rendering then keeps the Bash-parity
// default (modern split `http2 on;` plus QUIC listeners), which is what the
// bundled managed Nginx accepts. A probed build reports its real flags, so an
// older nginx (Probed=true, HTTP2Directive=false) selects the legacy form.
func (c NginxCapabilities) effectiveFront() NginxCapabilities {
	if !c.Probed && !c.HTTP2Directive && !c.HTTP3 && !c.StreamModule {
		return NginxCapabilities{HTTP2Directive: true, HTTP3: true, StreamModule: true}
	}
	return c
}

// RetargetTLSFrontListen rewrites the listen directives of a generated TLS
// server block to match a capability profile learned after generation (for
// example when a managed Nginx is installed and its real binary reports a
// different build than the pre-install probe). The rest of the site is kept
// byte for byte and nothing is re-generated, so UUIDs and keys minted in the
// same artifact set stay in sync.
func RetargetTLSFrontListen(conf string, port int, cap NginxCapabilities) string {
	if conf == "" || port < 1 || port > 65535 {
		return conf
	}
	const marker = "server {\n"
	search := 0
	for {
		rel := strings.Index(conf[search:], marker)
		if rel < 0 {
			return conf
		}
		start := search + rel
		bodyStart := start + len(marker)
		rest := conf[bodyStart:]
		consumed := 0
		hasSSL := false
		for _, line := range strings.SplitAfter(rest, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "listen ") || trimmed == "http2 on;" {
				if strings.Contains(trimmed, " ssl") || trimmed == "http2 on;" {
					hasSSL = true
				}
				consumed += len(line)
				continue
			}
			break
		}
		// A redirect server block (listen 80) may precede the TLS server. Skip
		// it and retarget the block that actually carries ssl/http2.
		if consumed > 0 && hasSSL {
			return conf[:bodyStart] + frontListenDirectives(port, cap) + rest[consumed:]
		}
		search = bodyStart
	}
}
