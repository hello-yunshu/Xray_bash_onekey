package deploy

import (
	"strings"
	"testing"
)

func TestXraySystemdUnitRunsAsDedicatedUserGroupWithMinimalCapabilities(t *testing.T) {
	unit := unitContent("/usr/local/bin/xray", "/etc/idleleo/conf/xray/config.json", "xray")
	for _, want := range []string{
		"User=xray\n",
		"Group=xray\n",
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n",
		"AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n",
		"NoNewPrivileges=true\n",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("xray unit missing %q:\n%s", want, unit)
		}
	}
	// A root-only host (empty account) must not emit blank User=/Group= lines.
	rootUnit := unitContent("/usr/local/bin/xray", "/etc/idleleo/conf/xray/config.json", "")
	if strings.Contains(rootUnit, "User=\n") || strings.Contains(rootUnit, "Group=\n") {
		t.Fatalf("empty account emitted blank identity directive:\n%s", rootUnit)
	}
	if !strings.Contains(rootUnit, "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE") {
		t.Fatalf("capability bound must still apply:\n%s", rootUnit)
	}
}
