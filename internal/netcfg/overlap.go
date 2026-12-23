package netcfg

import (
	"fmt"
	"net/netip"
	"strings"
)

// Prefix is one parsed IP or CIDR entry from an address list.
type Prefix struct {
	Raw    string
	Prefix netip.Prefix
}

// ParsePrefixList parses a list of bare IPs or CIDR blocks. Bare IPs become
// host prefixes (/32 or /128). Entries are comma or whitespace separated.
func ParsePrefixList(raw []string) ([]Prefix, error) {
	out := []Prefix{}
	for _, item := range raw {
		for _, field := range strings.FieldsFunc(item, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			field = strings.TrimSpace(field)
			if field == "" {
				continue
			}
			var p netip.Prefix
			if strings.Contains(field, "/") {
				parsed, err := netip.ParsePrefix(field)
				if err != nil {
					return nil, fmt.Errorf("invalid CIDR %q: %w", field, err)
				}
				p = parsed.Masked()
			} else {
				addr, err := netip.ParseAddr(strings.Trim(field, "[]"))
				if err != nil {
					return nil, fmt.Errorf("invalid IP %q: %w", field, err)
				}
				p = netip.PrefixFrom(addr, addr.BitLen())
			}
			out = append(out, Prefix{Raw: field, Prefix: p})
		}
	}
	return out, nil
}

// PrefixesOverlap reports whether two prefixes intersect. IPv4 and IPv6 never
// overlap with each other.
func PrefixesOverlap(a, b netip.Prefix) bool {
	if a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

// ListsOverlap reports whether any entry in left overlaps any entry in right,
// and returns the first overlapping pair.
func ListsOverlap(left, right []string) (bool, string, string, error) {
	a, err := ParsePrefixList(left)
	if err != nil {
		return false, "", "", err
	}
	b, err := ParsePrefixList(right)
	if err != nil {
		return false, "", "", err
	}
	for _, x := range a {
		for _, y := range b {
			if PrefixesOverlap(x.Prefix, y.Prefix) {
				return true, x.Raw, y.Raw, nil
			}
		}
	}
	return false, "", "", nil
}
