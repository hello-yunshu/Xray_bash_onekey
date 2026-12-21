package deploy

import (
	"strings"
	"testing"
)

func TestInstallRiskWarningsIPDomainAndRealityDial(t *testing.T) {
	ws := InstallRiskWarnings(InstallSpec{Mode: "reality", Domain: "203.0.113.7", ServerNames: []string{"203.0.113.7"}})
	joined := strings.Join(ws, "\n")
	if !strings.Contains(joined, "IP literal") || !strings.Contains(joined, "--host") {
		t.Fatalf("expected IP-literal and dial-host warnings, got %v", ws)
	}
}

func TestInstallRiskWarningsLocalIPNotOnHost(t *testing.T) {
	ws := InstallRiskWarnings(InstallSpec{Mode: "tls", Domain: "example.com", LocalIP: "192.0.2.123"})
	if len(ws) == 0 || !strings.Contains(strings.Join(ws, "\n"), "not assigned to a local interface") {
		t.Fatalf("expected host anomaly warning, got %v", ws)
	}
}

func TestInstallRiskWarningsCleanSpec(t *testing.T) {
	if ws := InstallRiskWarnings(InstallSpec{Mode: "tls", Domain: "example.com", LocalIP: "127.0.0.1"}); len(ws) != 0 {
		t.Fatalf("unexpected warnings: %v", ws)
	}
}
