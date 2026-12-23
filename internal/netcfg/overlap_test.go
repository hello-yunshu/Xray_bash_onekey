package netcfg

import (
	"net/netip"
	"testing"
)

func TestPrefixListAndOverlap(t *testing.T) {
	ps, err := ParsePrefixList([]string{"10.0.0.0/24, 192.168.1.5 ::1"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ps) != 3 {
		t.Fatalf("want 3 prefixes, got %d", len(ps))
	}
	if !PrefixesOverlap(ps[0].Prefix, mustPrefix(t, "10.0.0.128/25")) {
		t.Fatal("10.0.0.0/24 should overlap 10.0.0.128/25")
	}
	if PrefixesOverlap(ps[0].Prefix, mustPrefix(t, "10.0.1.0/24")) {
		t.Fatal("10.0.0.0/24 should not overlap 10.0.1.0/24")
	}
	if !PrefixesOverlap(mustPrefix(t, "192.168.1.5/32"), mustPrefix(t, "192.168.0.0/16")) {
		t.Fatal("host prefix should overlap containing /16")
	}
	if PrefixesOverlap(ps[0].Prefix, ps[2].Prefix) {
		t.Fatal("v4 and v6 must not overlap")
	}
}

func TestListsOverlapReportsPair(t *testing.T) {
	ok, a, b, err := ListsOverlap([]string{"10.0.0.0/24, 172.16.0.0/16"}, []string{"172.16.5.4", "10.0.0.9"})
	if err != nil || !ok {
		t.Fatalf("expected overlap, ok=%v err=%v", ok, err)
	}
	if a == "" || b == "" {
		t.Fatalf("missing pair: %q %q", a, b)
	}
	ok, _, _, err = ListsOverlap([]string{"10.0.0.0/24"}, []string{"10.1.0.0/24"})
	if err != nil || ok {
		t.Fatalf("expected no overlap, ok=%v err=%v", ok, err)
	}
	if _, _, _, err := ListsOverlap([]string{"not-an-ip"}, []string{"10.0.0.1"}); err == nil {
		t.Fatal("expected parse error")
	}
}

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	ps, err := ParsePrefixList([]string{s})
	if err != nil || len(ps) != 1 {
		t.Fatalf("parse %q: %v", s, err)
	}
	return ps[0].Prefix
}
