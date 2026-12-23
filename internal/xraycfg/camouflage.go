package xraycfg

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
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
	report := CamouflageReport{Host: host, Port: port, Tool: "go-tls"}
	conn, err := camouflageDial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), &tls.Config{
		ServerName: host,
		NextProtos: []string{"h2", "http/1.1"},
		CurvePreferences: []tls.CurveID{
			tls.X25519, tls.CurveP256, tls.CurveP384,
		},
	})
	if err != nil {
		return report, fmt.Errorf("camouflage probe dial: %w", err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	report.TLS13 = state.Version == tls.VersionTLS13
	// CurveID is only reported when the key exchange was named; a zero value
	// means the group was not observable, not that X25519 was negotiated.
	report.X25519 = state.CurveID == tls.X25519
	report.HTTP2 = state.NegotiatedProtocol == "h2"
	if !report.TLS13 || !report.X25519 || !report.HTTP2 {
		report.Degraded = "camouflage front does not advertise the full TLS1.3/X25519/HTTP2 baseline"
	}
	return report, nil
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
