package xraycfg

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestProbeCamouflageRequiresHost(t *testing.T) {
	if _, err := ProbeCamouflage(context.Background(), "", 443); err == nil {
		t.Fatal("empty host accepted")
	}
}

func TestProbeCamouflageReachesLocalTLSFront(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()

	original := camouflageDial
	defer func() { camouflageDial = original }()
	camouflageDial = func(ctx context.Context, network, addr string, cfg *tls.Config) (*tls.Conn, error) {
		cfg.InsecureSkipVerify = true
		d := &net.Dialer{Timeout: 5 * time.Second}
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return tls.Client(conn, cfg), nil
	}

	host := server.Listener.Addr().String()
	port := 0
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		port, _ = strconv.Atoi(p)
	}
	rep, err := ProbeCamouflage(context.Background(), host, port)
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if rep.Tool != "go-tls" {
		t.Errorf("tool = %q", rep.Tool)
	}
	if rep.Host != host || rep.Port != port {
		t.Errorf("report identity = %s:%d", rep.Host, rep.Port)
	}
}
