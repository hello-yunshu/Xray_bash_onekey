package xraycfg

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func camouflageAddress(t *testing.T, server *httptest.Server) (string, int) {
	t.Helper()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse listener port: %v", err)
	}
	return host, port
}

func TestProbeCamouflageRequiresHost(t *testing.T) {
	if _, err := ProbeCamouflage(context.Background(), "", 443); err == nil {
		t.Fatal("empty host accepted")
	}
}

func TestProbeCamouflageReachesLocalTLSFront(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	host, port := camouflageAddress(t, server)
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
	if !rep.TLS13 || !rep.X25519 || !rep.HTTP2 {
		t.Errorf("tls13=%t x25519=%t http2=%t, want all true", rep.TLS13, rep.X25519, rep.HTTP2)
	}
	if rep.Redirect || rep.Degraded != "" {
		t.Errorf("redirect=%t degraded=%q, want clean front", rep.Redirect, rep.Degraded)
	}
}

func TestProbeCamouflageReportsRedirectAsDegraded(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/", http.StatusFound)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	host, port := camouflageAddress(t, server)
	rep, err := ProbeCamouflage(context.Background(), host, port)
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !rep.Redirect || rep.Degraded == "" {
		t.Fatalf("redirect=%t degraded=%q, want redirect warning", rep.Redirect, rep.Degraded)
	}
}

func TestProbeCamouflageRejectsUnreachableFront(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	_ = listener.Close()
	if _, err := ProbeCamouflage(context.Background(), host, port); err == nil {
		t.Fatal("closed listener probe succeeded")
	}
}
