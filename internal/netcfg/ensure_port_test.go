package netcfg

import (
	"context"
	"testing"
)

func TestEnsurePortIsIdempotentAndCoversIPv4IPv6(t *testing.T) {
	root, fw := setupFW(t)
	ctx := context.Background()
	report, err := EnsurePort(ctx, root, 10444, nil, true)
	if err != nil {
		t.Fatalf("first ensure: %v", err)
	}
	if len(report.NewFamilies) != 2 || report.NewFamilies[0] != FamilyV4 || report.NewFamilies[1] != FamilyV6 {
		t.Fatalf("families = %v, want iptables+ip6tables", report.NewFamilies)
	}
	if len(report.New.TCP) != 1 || report.New.TCP[0] != 10444 {
		t.Fatalf("ports = %+v", report.New)
	}
	rulesAfterFirst := len(fw.rules)
	if rulesAfterFirst != 4 { // INPUT+OUTPUT for TCP on both families
		t.Fatalf("rules=%d, want 4: %+v", rulesAfterFirst, fw.rules)
	}
	if _, err := EnsurePort(ctx, root, 10444, nil, true); err != nil {
		t.Fatalf("second ensure: %v", err)
	}
	if len(fw.rules) != rulesAfterFirst {
		t.Fatalf("idempotent ensure duplicated rules: before=%d after=%d", rulesAfterFirst, len(fw.rules))
	}
	for _, fam := range []string{FamilyV4, FamilyV6} {
		for _, chain := range []string{"INPUT", "OUTPUT"} {
			flag := "--dport"
			if chain == "OUTPUT" {
				flag = "--sport"
			}
			key := fam + "|" + chain + " -p tcp " + flag + " 10444 -j ACCEPT"
			if !fw.rules[key] {
				t.Fatalf("missing rule %q; rules=%+v", key, fw.rules)
			}
		}
	}
	if _, err := EnsurePort(ctx, root, 0, nil, true); err == nil {
		t.Fatal("port 0 must be rejected")
	}
}
