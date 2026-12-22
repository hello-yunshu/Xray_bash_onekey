package nginx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchVersionsIncludesTestedVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"nginx_build_online_version":"2026.10.15.7679","nginx_build_tested_version":"2026.07.15.6961"}`))
	}))
	defer srv.Close()
	v, err := FetchVersions(context.Background(), Options{VersionsURLs: []string{srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	if v.NginxBuildOnlineVersion != "2026.10.15.7679" || v.NginxBuildTestedVersion != "2026.07.15.6961" {
		t.Fatalf("versions=%+v", v)
	}
	build, err := FetchBuildVersion(context.Background(), Options{VersionsURLs: []string{srv.URL}})
	if err != nil || build != "2026.10.15.7679" {
		t.Fatalf("FetchBuildVersion=%q err=%v", build, err)
	}
}

func TestFetchVersionsRejectsInvalidTestedVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"nginx_build_online_version":"2026.10.15.7679","nginx_build_tested_version":"latest"}`))
	}))
	defer srv.Close()
	_, err := FetchVersions(context.Background(), Options{VersionsURLs: []string{srv.URL}})
	if err == nil || !strings.Contains(err.Error(), "nginx_build_tested_version") {
		t.Fatalf("expected tested_version validation error, got %v", err)
	}
}
