package netcfg

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDetectPublicNetworkCapabilitiesModes(t *testing.T) {
	originalProbe := publicIPProbe
	defer func() { publicIPProbe = originalProbe }()
	for _, tc := range []struct {
		v4, v6, mode string
	}{
		{"203.0.113.5", "2001:db8::5", "dual"},
		{"203.0.113.5", "", "ipv4"},
		{"", "2001:db8::5", "ipv6"},
		{"", "", "none"},
	} {
		publicIPProbe = func(_ context.Context, family string) string {
			if family == "IPv4" {
				return tc.v4
			}
			return tc.v6
		}
		got := DetectPublicNetworkCapabilities(context.Background())
		if got.NetworkMode != tc.mode || got.IPv4Address != tc.v4 || got.IPv6Address != tc.v6 {
			t.Fatalf("v4=%q v6=%q -> %+v, want mode %s", tc.v4, tc.v6, got, tc.mode)
		}
		if got.SchemaVersion != 1 {
			t.Fatalf("schemaVersion = %d", got.SchemaVersion)
		}
	}
}

func TestProbePublicIPValidatesAndFallsBackAcrossEndpoints(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "not-an-ip\n")
	}))
	defer bad.Close()
	mismatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "2001:db8::9\n")
	}))
	defer mismatch.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, " 203.0.113.9 \n")
	}))
	defer good.Close()

	originalEndpoints := publicIPEndpoints
	originalProbe := publicIPProbe
	defer func() {
		publicIPEndpoints = originalEndpoints
		publicIPProbe = originalProbe
	}()
	publicIPProbe = probePublicIP
	publicIPEndpoints = map[string][]string{
		"IPv4": {bad.URL, mismatch.URL, good.URL},
		"IPv6": {mismatch.URL},
	}

	if got := probePublicIP(context.Background(), "IPv4"); got != "203.0.113.9" {
		t.Fatalf("IPv4 fallback result = %q", got)
	}
	if got := probePublicIP(context.Background(), "IPv6"); got != "" {
		t.Fatalf("IPv6 mismatch result = %q, want empty", got)
	}

	ipv6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "2001:db8::7\n")
	}))
	defer ipv6.Close()
	publicIPEndpoints["IPv6"] = []string{ipv6.URL}
	if got := normalizeEchoIP("2001:db8::7\n", "IPv6"); got != "2001:db8::7" {
		t.Fatalf("normalize IPv6 = %q", got)
	}
	if got := normalizeEchoIP("2001:db8::7\n", "IPv4"); got != "" {
		t.Fatalf("normalize IPv6 as IPv4 = %q, want empty", got)
	}
	if got := normalizeEchoIP(strings.Repeat("x", 200), "IPv4"); got != "" {
		t.Fatalf("normalize garbage = %q", got)
	}
}

func TestFetchPublicIPRejectsNon200AndInvalidURL(t *testing.T) {
	status := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, "203.0.113.11")
	}))
	defer status.Close()
	if got := fetchPublicIP(context.Background(), status.URL, "IPv4"); got != "" {
		t.Fatalf("non-200 result = %q", got)
	}
	if got := fetchPublicIP(context.Background(), "://bad-url", "IPv4"); got != "" {
		t.Fatalf("invalid URL result = %q", got)
	}
}
