package deploy

import (
	"strings"
	"testing"
)

func TestInstallRiskWarningsRealityNginxModeStillEmitsDialHostReminder(t *testing.T) {
	ws := InstallRiskWarnings(InstallSpec{Mode: "reality-nginx", Domain: "example.com"})
	joined := strings.Join(ws, "\n")
	if !strings.Contains(joined, "--host") {
		t.Fatalf("reality-nginx install missing dial-host reminder: %v", ws)
	}
}

func TestInstallRiskWarningsDeduplicatesRepeatedDomainAndServerNames(t *testing.T) {
	ws := InstallRiskWarnings(InstallSpec{
		Mode:        "reality-nginx",
		Domain:      "203.0.113.7",
		ServerNames: []string{"203.0.113.7", "203.0.113.7"},
	})
	count := 0
	for _, w := range ws {
		if strings.Contains(w, "IP literal") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("IP literal warning count=%d, want 1: %v", count, ws)
	}
}
