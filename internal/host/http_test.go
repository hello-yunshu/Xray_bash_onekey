package host

import (
	"net/http"
	"net/url"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCheckDownloadRedirectRejectsHTTPSDowngrade(t *testing.T) {
	via := []*http.Request{{URL: mustURL(t, "https://releases.example.com/manifest.json")}}
	req := &http.Request{URL: mustURL(t, "http://releases.example.com/manifest.json")}
	if err := CheckDownloadRedirect(req, via); err == nil {
		t.Fatal("https -> http redirect downgrade was accepted")
	}
	okReq := &http.Request{URL: mustURL(t, "https://objects.example.com/asset")}
	if err := CheckDownloadRedirect(okReq, via); err != nil {
		t.Fatalf("https -> https redirect rejected: %v", err)
	}
	httpVia := []*http.Request{{URL: mustURL(t, "http://127.0.0.1:8080/x")}}
	if err := CheckDownloadRedirect(req, httpVia); err != nil {
		t.Fatalf("loopback http -> http redirect rejected: %v", err)
	}
	userReq := &http.Request{URL: mustURL(t, "https://user:pass@objects.example.com/asset")}
	if err := CheckDownloadRedirect(userReq, via); err == nil {
		t.Fatal("redirect carrying embedded credentials was accepted")
	}
	many := make([]*http.Request, 10)
	for i := range many {
		many[i] = &http.Request{URL: mustURL(t, "https://releases.example.com/x")}
	}
	if err := CheckDownloadRedirect(okReq, many); err == nil {
		t.Fatal("redirect chain longer than 10 was accepted")
	}
}
