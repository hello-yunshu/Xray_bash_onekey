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
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/geodata"
)

func TestAssertCertRenewalSchedulerStatesAndFailures(t *testing.T) {
	root := t.TempDir()
	if _, err := AssertCertRenewalScheduler(root); err == nil {
		t.Fatal("missing scheduler must fail")
	} else {
		for _, want := range []string{"no renewal scheduler", "Step:", "Cause:", "Impact:", "Next step:"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("assertion error missing %q: %v", want, err)
			}
		}
	}
	write(t, root, ConfigRel, `{"schemaVersion":1,"intervalSeconds":3600,"jobs":["cert-renew"]}`, 0o600)
	rep, err := AssertCertRenewalScheduler(root)
	if err != nil || len(rep.Entries) != 1 || len(rep.Warnings) != 0 || !strings.Contains(rep.Entries[0], "30-day") {
		t.Fatalf("native schedule rep=%+v err=%v", rep, err)
	}
	// A second legacy scheduler is reported as a warning, not a hard failure.
	write(t, root, "var/spool/cron/crontabs/root", "0 3 * * * /root/"+".acme.sh/acme.sh --cron --home /root/"+".acme.sh\n", 0o600)
	rep, err = AssertCertRenewalScheduler(root)
	if err != nil || len(rep.Entries) != 2 || len(rep.Warnings) == 0 {
		t.Fatalf("duplicate scheduler rep=%+v err=%v", rep, err)
	}
	// A legacy ssl_update cron without a renew command fails the window check.
	legacy := t.TempDir()
	write(t, legacy, "var/spool/cron/crontabs/root", "0 3 * * * /usr/local/bin/ssl_update.sh\n", 0o600)
	if _, err := AssertCertRenewalScheduler(legacy); err == nil || !strings.Contains(err.Error(), "30 days") {
		t.Fatalf("legacy cron without renew must fail: %v", err)
	}
	write(t, legacy, "var/spool/cron/crontabs/root", "0 3 * * * /usr/local/bin/ssl_update.sh && idleleo xray cert renew\n", 0o600)
	if rep, err := AssertCertRenewalScheduler(legacy); err != nil || len(rep.Entries) != 1 {
		t.Fatalf("legacy renew cron rep=%+v err=%v", rep, err)
	}
}

func TestGeodataJobPrevalidatesWithXrayAndRollsBackOnFailure(t *testing.T) {
	assets := map[string]string{"geoip.dat": "NEW-IP", "geosite.dat": "NEW-SITE"}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/rel1/")
		if strings.HasSuffix(name, ".sha256sum") {
			asset := strings.TrimSuffix(name, ".sha256sum")
			sum := sha256.Sum256([]byte(assets[asset]))
			_, _ = fmt.Fprintf(w, "%x  %s\n", sum, asset)
			return
		}
		if body, ok := assets[name]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()
	root := sandbox(t)
	write(t, root, GeodataDirRel+"/geoip.dat", "OLD-IP", 0o644)
	write(t, root, GeodataDirRel+"/geosite.dat", "OLD-SITE", 0o644)
	write(t, root, RuntimeRel, `{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, 0o600)
	write(t, root, "usr/local/bin/xray", "#!/bin/sh\necho 'xray rejected geodata' >&2\nexit 1\n", 0o755)
	write(t, root, ConfigRel, `{"schemaVersion":1,"intervalSeconds":3600,"jobs":["geodata-refresh"],"geodataUrl":"`+ts.URL+`/rel1"}`, 0o600)
	rep, err := Run(context.Background(), RunOptions{Root: root, Jobs: []string{"geodata-refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Result != "failed" || !strings.Contains(rep.Results[0].Detail, "rejected") {
		t.Fatalf("validation failure not reported: %+v", rep.Results[0])
	}
	for name, want := range map[string]string{"geoip.dat": "OLD-IP", "geosite.dat": "OLD-SITE"} {
		if raw, _ := os.ReadFile(filepath.Join(root, GeodataDirRel, name)); string(raw) != want {
			t.Fatalf("%s changed on validation failure: %q", name, raw)
		}
	}
	if _, err := os.Stat(filepath.Join(root, geodata.VersionRel)); !os.IsNotExist(err) {
		t.Fatalf("metadata written on failed validation: %v", err)
	}
	// Accepting binary commits both assets and writes Bash-compatible metadata.
	write(t, root, "usr/local/bin/xray", "#!/bin/sh\nexit 0\n", 0o755)
	rep, err = Run(context.Background(), RunOptions{Root: root, Jobs: []string{"geodata-refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Result != "ok" || !strings.Contains(rep.Results[0].Detail, "version=rel1") {
		t.Fatalf("geodata success incomplete: %+v", rep.Results[0])
	}
	for name, want := range assets {
		if raw, _ := os.ReadFile(filepath.Join(root, GeodataDirRel, name)); string(raw) != want {
			t.Fatalf("%s=%q want %q", name, raw, want)
		}
	}
	metaRaw, err := os.ReadFile(filepath.Join(root, geodata.VersionRel))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"geoip.dat": "rel1"`, `"geosite.dat": "rel1"`} {
		if !strings.Contains(string(metaRaw), want) {
			t.Fatalf("metadata missing %q: %s", want, metaRaw)
		}
	}
}

func TestGeodataJobMigratesLegacyDirectoryBeforeRefresh(t *testing.T) {
	assets := map[string]string{"geoip.dat": "NEW-IP", "geosite.dat": "NEW-SITE"}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/rel2/")
		if strings.HasSuffix(name, ".sha256sum") {
			asset := strings.TrimSuffix(name, ".sha256sum")
			sum := sha256.Sum256([]byte(assets[asset]))
			_, _ = fmt.Fprintf(w, "%x  %s\n", sum, asset)
			return
		}
		if body, ok := assets[name]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()
	root := sandbox(t)
	write(t, root, "usr/local/share/xray/geoip.dat", "OLD-IP", 0o644)
	write(t, root, "usr/local/share/xray/geosite.dat", "OLD-SITE", 0o644)
	write(t, root, ConfigRel, `{"schemaVersion":1,"intervalSeconds":3600,"jobs":["geodata-refresh"],"geodataUrl":"`+ts.URL+`/rel2"}`, 0o600)
	rep, err := Run(context.Background(), RunOptions{Root: root, Jobs: []string{"geodata-refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Result != "ok" || !strings.Contains(rep.Results[0].Detail, "migrated legacy GeoData") {
		t.Fatalf("migration not reported: %+v", rep.Results[0])
	}
	if target, err := os.Readlink(filepath.Join(root, "usr/local/share/xray")); err != nil || target != "/etc/idleleo/share/xray" {
		t.Fatalf("legacy symlink target=%q err=%v", target, err)
	}
	if raw, _ := os.ReadFile(filepath.Join(root, GeodataDirRel, "geoip.dat")); string(raw) != "NEW-IP" {
		t.Fatalf("refreshed geoip=%q", raw)
	}
}
