package deploy

import (
	"fmt"
	"net"
	"strings"
)

// InstallRiskWarnings returns non-blocking operational warnings for an install.
// They are surfaced in both text and JSON reports; JSON/TTY callers are never
// prompted or stopped by them.
func InstallRiskWarnings(spec InstallSpec) []string {
	var out []string
	seen := map[string]bool{}
	for _, name := range append([]string{spec.Domain}, spec.ServerNames...) {
		value := strings.TrimSpace(name)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		if ip := net.ParseIP(strings.Trim(value, "[]")); ip != nil {
			out = append(out, fmt.Sprintf("domain/SNI %q is an IP literal: certificate validation and SNI camouflage normally expect a DNS name", value))
		}
	}
	// Reality installs normalize to "reality-nginx" in the deploy report, so the
	// dial-host reminder must match the whole reality family, not only the
	// bare "reality" spelling.
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(spec.Mode)), "reality") && strings.TrimSpace(spec.Domain) != "" {
		out = append(out, "share links require --host <address clients dial>; Reality serverNames/Domain is the SNI/camouflage identity, not necessarily the address clients connect to")
	}
	if local := strings.TrimSpace(spec.LocalIP); local != "" {
		if ip := net.ParseIP(strings.Trim(local, "[]")); ip == nil {
			out = append(out, fmt.Sprintf("local-ip %q is not an IP literal; the host 403 guard may not match", local))
		} else if !isLocalInterfaceIP(ip) {
			out = append(out, fmt.Sprintf("local-ip %q is not assigned to a local interface; the host 403 guard may not match", local))
		}
	}
	return out
}

func isLocalInterfaceIP(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // cannot inspect host: do not emit a speculative warning
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if ok && ipNet.IP.Equal(ip) {
			return true
		}
	}
	return false
}
