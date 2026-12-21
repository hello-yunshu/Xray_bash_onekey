package xraycfg

import (
	"net"
	"strings"
	"testing"
)

func redirectPortBase() EditDefaults {
	return EditDefaults{
		Mode:         ModeTLS,
		PublicPort:   8443,
		RedirectPort: 8080,
		Domain:       "example.test",
		CertFile:     "/tmp/example.crt",
		KeyFile:      "/tmp/example.key",
	}
}

func TestEditRuntimePreservesTLSRedirectPortOnUnrelatedPatch(t *testing.T) {
	base := redirectPortBase()
	g, err := Generate(Spec{
		Mode: ModeTLS, Domain: base.Domain, PublicPort: base.PublicPort,
		RedirectPort: base.RedirectPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, res, err := EditRuntime(g.Config, base, EditRequest{LinkFingerprint: "fp123"})
	if err != nil {
		t.Fatal(err)
	}
	if res.RedirectPort != 8080 {
		t.Fatalf("EditResult.RedirectPort = %d, want 8080", res.RedirectPort)
	}
	frag := g.NginxFragments["01-xray-80.conf"]
	if !strings.Contains(frag, "listen 8080;") || strings.Contains(frag, "listen 80;") {
		t.Fatalf("unrelated edit moved the redirect listener: %s", frag)
	}
}

func TestEditRuntimeChangesTLSRedirectPortAndRejectsConflict(t *testing.T) {
	base := redirectPortBase()
	g, err := Generate(Spec{
		Mode: ModeTLS, Domain: base.Domain, PublicPort: base.PublicPort,
		RedirectPort: base.RedirectPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	updated, res, err := EditRuntime(g.Config, base, EditRequest{RedirectPort: 8085})
	if err != nil {
		t.Fatal(err)
	}
	if res.RedirectPort != 8085 || res.NoChanges {
		t.Fatalf("redirect-port edit must be reported as a change: %+v", res)
	}
	if !containsString(res.Changed, "redirect-port") {
		t.Fatalf("Changed = %v, want redirect-port", res.Changed)
	}
	frag := updated.NginxFragments["01-xray-80.conf"]
	if !strings.Contains(frag, "listen 8085;") {
		t.Fatalf("redirect fragment did not move to 8085: %s", frag)
	}
	if _, _, err := EditRuntime(g.Config, base, EditRequest{RedirectPort: 8443}); err == nil ||
		!strings.Contains(err.Error(), "conflicts with the TLS public port") {
		t.Fatalf("redirect port equal to public port must be rejected: %v", err)
	}
	// A port already occupied by another listener must fail before nginx reload.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port
	if _, _, err := EditRuntime(g.Config, base, EditRequest{RedirectPort: busy}); err == nil ||
		!strings.Contains(err.Error(), "already in use on 0.0.0.0") {
		t.Fatalf("occupied redirect port must be rejected: %v", err)
	}
}
