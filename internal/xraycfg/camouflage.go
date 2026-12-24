package xraycfg

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CamouflageReport mirrors the Bash nmap ssl-enum-ciphers camouflage probe:
// whether the remote front negotiates TLS 1.3, the X25519 key-exchange group,
// and HTTP/2 over ALPN. The Go probe uses the standard TLS stack, so it does
// not depend on nmap being installed; Tool records which implementation ran.
type CamouflageReport struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Tool     string `json:"tool"`
	TLS13    bool   `json:"tls13"`
	X25519   bool   `json:"x25519"`
	HTTP2    bool   `json:"http2"`
	Redirect bool   `json:"redirect"`
	Degraded string `json:"degraded,omitempty"`
}

// camouflageDial is the test seam: production dials a real TCP connection and
// wraps it in the standard TLS client.
var camouflageDial = func(ctx context.Context, network, addr string, cfg *tls.Config) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return tls.Client(conn, cfg), nil
}

// ProbeCamouflage connects to host:port and reports the TLS/ALPN properties the
// Bash probe checks. A probe failure is returned to the caller; callers must
// treat it as a non-blocking advisory, never as an install blocker.
func ProbeCamouflage(ctx context.Context, host string, port int) (CamouflageReport, error) {
	host = trimSpace(host)
	if host == "" {
		return CamouflageReport{}, errors.New("camouflage probe requires a host")
	}
	if port == 0 {
		port = 443
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	report := CamouflageReport{Host: host, Port: port, Tool: "go-tls"}
	conn, err := camouflageDial(probeCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), &tls.Config{
		ServerName: host,
		// Mirror Bash's nmap/curl -k capability probe: it reports protocol and
		// redirect behavior, not certificate trust. No credentials are sent.
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
		CurvePreferences: []tls.CurveID{
			tls.X25519, tls.CurveP256, tls.CurveP384,
		},
	})
	if err != nil {
		return report, fmt.Errorf("camouflage probe dial: %w", err)
	}
	defer conn.Close()
	if err := conn.HandshakeContext(probeCtx); err != nil {
		return report, fmt.Errorf("camouflage probe handshake: %w", err)
	}
	state := conn.ConnectionState()
	report.TLS13 = state.Version == tls.VersionTLS13
	// CurveID is only reported when the key exchange was named; a zero value
	// means the group was not observable, not that X25519 was negotiated.
	report.X25519 = state.CurveID == tls.X25519
	report.HTTP2 = state.NegotiatedProtocol == "h2"
	report.Redirect = probeHTTPRedirect(probeCtx, host, port)
	if !report.TLS13 || !report.X25519 || !report.HTTP2 || report.Redirect {
		report.Degraded = "camouflage front does not advertise the full TLS1.3/X25519/HTTP2 baseline without redirects"
	}
	return report, nil
}

// probeHTTPRedirect mirrors Bash's `curl -I -k -m 5` redirect check. A
// transport error is treated as no observable redirect; TLS/ALPN facts above
// still stand and callers receive the report as advisory.
func probeHTTPRedirect(ctx context.Context, host string, port int) bool {
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+net.JoinHostPort(host, strconv.Itoa(port))+"/", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != ""
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

// ValidHostname reports whether value is a syntactically valid DNS hostname.
// It is shared by camouflage probing and guided nginx upstream creation.
func ValidHostname(value string) bool {
	value = strings.TrimSuffix(strings.TrimSpace(value), ".")
	if value == "" || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}
