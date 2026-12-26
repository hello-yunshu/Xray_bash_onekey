package schedule

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/geodata"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func geodataChecksumServer(t *testing.T, version string, assets *map[string]string, mu *sync.RWMutex) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/"+version+"/")
		if strings.HasSuffix(name, ".sha256sum") {
			asset := strings.TrimSuffix(name, ".sha256sum")
			mu.RLock()
			body, ok := (*assets)[asset]
			mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			sum := sha256.Sum256([]byte(body))
			_, _ = fmt.Fprintf(w, "%x  %s\n", sum, asset)
			return
		}
		mu.RLock()
		body, ok := (*assets)[name]
		mu.RUnlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
}

func TestGeodataVersionAndChecksumCompareSkipsOnlyWhenCurrent(t *testing.T) {
	oldManaged, oldRun := geodataServiceManaged, geodataServiceRun
	t.Cleanup(func() { geodataServiceManaged, geodataServiceRun = oldManaged, oldRun })
	calls := []string{}
	geodataServiceManaged = func(string) bool { return true }
	geodataServiceRun = func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		calls = append(calls, strings.Join(spec.Args, " "))
		if len(spec.Args) > 0 && spec.Args[0] == "is-active" {
			return host.ExecResult{Stdout: "active\n", ExitCode: 0}, nil
		}
		return host.ExecResult{ExitCode: 0}, nil
	}
	var mu sync.RWMutex
	assets := map[string]string{"geoip.dat": "CUR-IP", "geosite.dat": "CUR-SITE"}
	ts := geodataChecksumServer(t, "relcur", &assets, &mu)
	defer ts.Close()
	root := sandbox(t)
	write(t, root, GeodataDirRel+"/geoip.dat", "CUR-IP", 0o644)
	write(t, root, GeodataDirRel+"/geosite.dat", "CUR-SITE", 0o644)
	_, err := geodata.WriteVersionMetadata(root, "relcur")
	if err != nil {
		t.Fatal(err)
	}
	if err := geodata.WriteAssetManifest(root, "relcur"); err != nil {
		t.Fatal(err)
	}
	write(t, root, ConfigRel, `{"schemaVersion":1,"intervalSeconds":3600,"jobs":["geodata-refresh"],"geodataUrl":"`+ts.URL+`/relcur"}`, 0o600)
	ipPath := filepath.Join(root, GeodataDirRel, "geoip.dat")
	before, _ := os.Stat(ipPath)
	rep, err := Run(context.Background(), RunOptions{Root: root, Jobs: []string{"geodata-refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Result != "ok" || !strings.Contains(rep.Results[0].Detail, "current and match release checksums") {
		t.Fatalf("current version should skip refresh: %+v", rep.Results[0])
	}
	if len(calls) != 0 {
		t.Fatalf("current refresh must not restart xray: calls=%v", calls)
	}
	after, _ := os.Stat(ipPath)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("current refresh rewrote geoip.dat (mtime %v -> %v)", before.ModTime(), after.ModTime())
	}

	// Same tag but different checksum bytes must not be treated as current.
	mu.Lock()
	assets["geoip.dat"] = "NEW-IP"
	mu.Unlock()
	rep, err = Run(context.Background(), RunOptions{Root: root, Jobs: []string{"geodata-refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Result != "ok" || strings.Contains(rep.Results[0].Detail, "current and match") {
		t.Fatalf("checksum drift should refresh: %+v", rep.Results[0])
	}
	if raw, _ := os.ReadFile(ipPath); string(raw) != "NEW-IP" {
		t.Fatalf("geoip.dat=%q want NEW-IP", raw)
	}
	if len(calls) == 0 || !strings.Contains(strings.Join(calls, ";"), "restart xray") {
		t.Fatalf("changed checksum should restart xray: %v", calls)
	}
}

func TestGeodataServiceFailureRestoresPreviousGeneration(t *testing.T) {
	oldManaged, oldRun := geodataServiceManaged, geodataServiceRun
	t.Cleanup(func() { geodataServiceManaged, geodataServiceRun = oldManaged, oldRun })
	var mu sync.RWMutex
	assets := map[string]string{"geoip.dat": "NEW-IP", "geosite.dat": "NEW-SITE"}
	ts := geodataChecksumServer(t, "relfail", &assets, &mu)
	defer ts.Close()
	root := sandbox(t)
	write(t, root, GeodataDirRel+"/geoip.dat", "OLD-IP", 0o644)
	write(t, root, GeodataDirRel+"/geosite.dat", "OLD-SITE", 0o644)
	write(t, root, geodata.VersionRel, `{"geo_versions":{"geoip.dat":"old","geosite.dat":"old"},"keep":"yes"}`+"\n", 0o640)
	write(t, root, geodata.AssetManifestRel, `{"version":"old"}`+"\n", 0o640)
	write(t, root, ConfigRel, `{"schemaVersion":1,"intervalSeconds":3600,"jobs":["geodata-refresh"],"geodataUrl":"`+ts.URL+`/relfail"}`, 0o600)
	geodataServiceManaged = func(string) bool { return true }
	restartCalls := 0
	geodataServiceRun = func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		if len(spec.Args) > 0 && spec.Args[0] == "is-active" {
			return host.ExecResult{Stdout: "active\n", ExitCode: 0}, nil
		}
		if len(spec.Args) > 1 && spec.Args[0] == "restart" {
			restartCalls++
			if restartCalls == 1 {
				return host.ExecResult{ExitCode: 1, Stderr: "unit failed"}, nil
			}
		}
		return host.ExecResult{ExitCode: 0}, nil
	}
	rep, err := Run(context.Background(), RunOptions{Root: root, Jobs: []string{"geodata-refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	if res.Result != "failed" || !strings.Contains(res.Detail, "previous GeoData generation restored") {
		t.Fatalf("restart failure not rolled back: %+v", res)
	}
	for name, want := range map[string]string{"geoip.dat": "OLD-IP", "geosite.dat": "OLD-SITE"} {
		raw, _ := os.ReadFile(filepath.Join(root, GeodataDirRel, name))
		if string(raw) != want {
			t.Fatalf("%s=%q want %q after rollback", name, raw, want)
		}
	}
	verRaw, _ := os.ReadFile(filepath.Join(root, geodata.VersionRel))
	if !strings.Contains(string(verRaw), `"old"`) || !strings.Contains(string(verRaw), `"keep":"yes"`) {
		t.Fatalf("version metadata not restored byte-for-byte: %s", verRaw)
	}
	manifestRaw, _ := os.ReadFile(filepath.Join(root, geodata.AssetManifestRel))
	if string(manifestRaw) != `{"version":"old"}`+"\n" {
		t.Fatalf("asset manifest not restored: %q", manifestRaw)
	}
}

func TestGeodataInactiveServiceAfterRestartRollsBack(t *testing.T) {
	oldManaged, oldRun := geodataServiceManaged, geodataServiceRun
	t.Cleanup(func() { geodataServiceManaged, geodataServiceRun = oldManaged, oldRun })
	var mu sync.RWMutex
	assets := map[string]string{"geoip.dat": "NEW-IP", "geosite.dat": "NEW-SITE"}
	ts := geodataChecksumServer(t, "relhealth", &assets, &mu)
	defer ts.Close()
	root := sandbox(t)
	write(t, root, GeodataDirRel+"/geoip.dat", "OLD-IP", 0o644)
	write(t, root, GeodataDirRel+"/geosite.dat", "OLD-SITE", 0o644)
	write(t, root, ConfigRel, `{"schemaVersion":1,"intervalSeconds":3600,"jobs":["geodata-refresh"],"geodataUrl":"`+ts.URL+`/relhealth"}`, 0o600)
	geodataServiceManaged = func(string) bool { return true }
	activeChecks := 0
	geodataServiceRun = func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		if len(spec.Args) > 0 && spec.Args[0] == "is-active" {
			activeChecks++
			if activeChecks == 2 {
				return host.ExecResult{Stdout: "inactive\n", ExitCode: 3}, nil
			}
			return host.ExecResult{Stdout: "active\n", ExitCode: 0}, nil
		}
		return host.ExecResult{ExitCode: 0}, nil
	}
	start := time.Now()
	rep, err := Run(context.Background(), RunOptions{Root: root, Jobs: []string{"geodata-refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Result != "failed" || !strings.Contains(rep.Results[0].Detail, "did not become active") {
		t.Fatalf("inactive service not rejected: %+v", rep.Results[0])
	}
	for name, want := range map[string]string{"geoip.dat": "OLD-IP", "geosite.dat": "OLD-SITE"} {
		raw, _ := os.ReadFile(filepath.Join(root, GeodataDirRel, name))
		if string(raw) != want {
			t.Fatalf("%s=%q want %q after health rollback", name, raw, want)
		}
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("rollback path unexpectedly slow")
	}
}
