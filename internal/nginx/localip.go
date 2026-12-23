package nginx

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

// LocalAddress returns the host's primary non-loopback IPv4 address. It mirrors
// the address detection used by the Bash installer so the managed main config
// gets the same direct-IP 403 guard by default.
func LocalAddress(ctx context.Context) (string, error) {
	if res, err := host.Run(ctx, host.ExecSpec{
		Path: "ip", Args: []string{"-4", "route", "get", "1.1.1.1"}, Timeout: 5 * time.Second,
	}); err == nil && res.ExitCode == 0 {
		fields := strings.Fields(res.Stdout)
		for i, field := range fields {
			if field == "src" && i+1 < len(fields) && isLocalIPv4(fields[i+1]) {
				return fields[i+1], nil
			}
		}
	}
	res, err := host.Run(ctx, host.ExecSpec{
		Path: "hostname", Args: []string{"-I"}, Timeout: 5 * time.Second,
	})
	if err == nil && res.ExitCode == 0 {
		for _, field := range strings.Fields(res.Stdout) {
			if isLocalIPv4(field) {
				return field, nil
			}
		}
	}
	return "", fmt.Errorf("no non-loopback IPv4 address found")
}

func isLocalIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified()
}

// IsPublicIPv4 reports whether s is a globally routable IPv4 literal. Link-
// local, RFC1918, loopback and carrier-grade NAT addresses are excluded so a
// private backend address is never written into a public share link.
func IsPublicIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || ip.To4() == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	v4 := ip.To4()
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return false
	}
	return true
}

// publicIPEndpoints mirrors the two HTTPS services used by the Bash installer.
// They are only consulted when LocalAddress returns a private/link-local
// address, so a normal public-IP VPS incurs no outbound lookup.
var publicIPEndpoints = []string{"https://ip.me", "https://ip.im"}

// PublicAddress probes the host's public IPv4 egress address over HTTPS. It
// has a short per-endpoint timeout and never returns a private/link-local
// address; callers should fall back to LocalAddress when this fails.
func PublicAddress(ctx context.Context) (string, error) {
	client := host.NewDownloadClient(5 * time.Second)
	var lastErr error
	for _, endpoint := range publicIPEndpoints {
		reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err == nil {
			req.Header.Set("Accept", "text/plain")
			var resp *http.Response
			resp, err = client.Do(req)
			if err == nil {
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
				resp.Body.Close()
				if readErr == nil && resp.StatusCode == http.StatusOK {
					candidate := strings.TrimSpace(string(body))
					cancel()
					if IsPublicIPv4(candidate) {
						return candidate, nil
					}
					lastErr = fmt.Errorf("%s returned non-public address %q", endpoint, candidate)
					continue
				}
				if readErr != nil {
					err = readErr
				} else {
					err = fmt.Errorf("%s returned HTTP %d", endpoint, resp.StatusCode)
				}
			}
		}
		cancel()
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no public IP endpoint configured")
	}
	return "", fmt.Errorf("public IPv4 detection failed: %w", lastErr)
}
