package netcfg

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// PublicNetworkCapabilities mirrors Bash detect_public_network_capabilities:
// it probes public IPv4/IPv6 echo endpoints and derives the same network_mode
// values used by install_config ("dual", "ipv4", "ipv6", "none").
type PublicNetworkCapabilities struct {
	SchemaVersion int    `json:"schemaVersion"`
	NetworkMode   string `json:"networkMode"`
	IPv4Address   string `json:"ipv4Address,omitempty"`
	IPv6Address   string `json:"ipv6Address,omitempty"`
}

var publicIPEndpoints = map[string][]string{
	"IPv4": {"https://ip.me", "https://ip.im"},
	"IPv6": {"https://ip.me", "https://ip.im"},
}

// publicIPProbe is the test seam for DetectPublicNetworkCapabilities.
var publicIPProbe = probePublicIP

// DetectPublicNetworkCapabilities probes public echo services for both IP
// families. A family that fails all endpoints is reported empty; the function
// does not fail the whole probe when the other family works.
func DetectPublicNetworkCapabilities(ctx context.Context) PublicNetworkCapabilities {
	v4 := publicIPProbe(ctx, "IPv4")
	v6 := publicIPProbe(ctx, "IPv6")
	mode := "none"
	switch {
	case v4 != "" && v6 != "":
		mode = "dual"
	case v4 != "":
		mode = "ipv4"
	case v6 != "":
		mode = "ipv6"
	}
	return PublicNetworkCapabilities{
		SchemaVersion: 1,
		NetworkMode:   mode,
		IPv4Address:   v4,
		IPv6Address:   v6,
	}
}

func probePublicIP(ctx context.Context, family string) string {
	for _, endpoint := range publicIPEndpoints[family] {
		if ip := fetchPublicIP(ctx, endpoint, family); ip != "" {
			return ip
		}
		if ctx.Err() != nil {
			return ""
		}
	}
	return ""
}

func fetchPublicIP(ctx context.Context, endpoint, family string) string {
	network := "tcp6"
	if family == "IPv4" {
		network = "tcp4"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives:   true,
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return ""
	}
	return normalizeEchoIP(string(raw), family)
}

func normalizeEchoIP(raw, family string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	if family == "IPv4" {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ""
	}
	if ip.To4() == nil && ip.To16() != nil {
		return ip.String()
	}
	return ""
}
