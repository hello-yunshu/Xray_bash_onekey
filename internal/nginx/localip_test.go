package nginx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsPublicIPv4(t *testing.T) {
	public := []string{"8.8.8.8", "1.1.1.1", "39.97.249.145"}
	private := []string{"127.0.0.1", "10.0.0.5", "172.16.4.2", "192.168.1.20", "169.254.118.127", "100.64.0.1", "0.0.0.0", "2001:4860:4860::8888", "not-an-ip", ""}
	for _, s := range public {
		if !IsPublicIPv4(s) {
			t.Errorf("IsPublicIPv4(%q) = false, want true", s)
		}
	}
	for _, s := range private {
		if IsPublicIPv4(s) {
			t.Errorf("IsPublicIPv4(%q) = true, want false", s)
		}
	}
}

func TestPublicAddressRejectsPrivateResponseAndFallsBack(t *testing.T) {
	old := publicIPEndpoints
	t.Cleanup(func() { publicIPEndpoints = old })

	privateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("169.254.118.127\n"))
	}))
	defer privateSrv.Close()
	publicSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("198.51.100.42\n"))
	}))
	defer publicSrv.Close()

	publicIPEndpoints = []string{privateSrv.URL, publicSrv.URL}
	got, err := PublicAddress(context.Background())
	if err != nil {
		t.Fatalf("PublicAddress: %v", err)
	}
	if got != "198.51.100.42" {
		t.Fatalf("PublicAddress = %q, want 198.51.100.42", got)
	}

	publicIPEndpoints = []string{privateSrv.URL}
	if _, err := PublicAddress(context.Background()); err == nil {
		t.Fatal("PublicAddress accepted a private response")
	}
}
