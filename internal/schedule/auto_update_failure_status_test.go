package schedule

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/componentupdate"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
)

// A configured component channel whose manifests cannot be loaded is a real
// update failure, not the explicit "no channel configured" degradation. The
// aggregate job result must stay failed even though no manifest became usable.
func TestAutoUpdateJobKeepsFailedWhenEveryConfiguredManifestFailsToLoad(t *testing.T) {
	root := sandbox(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	write(t, root, componentupdate.ChannelRel,
		`{"schemaVersion":1,"manifestUrl":"`+srv.URL+`/manifest.json"}`+"\n", 0o640)

	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := host.AcquireUpdate(paths.LockFile())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()

	res := autoUpdateJob(context.Background(), root, "2026-12-24T01:00:00Z", lock)
	if res.Result != "failed" {
		t.Fatalf("auto-update result = %q (%s), want failed for configured but unreachable component manifest", res.Result, res.Detail)
	}
	if !strings.Contains(res.Detail, "xray=failed") || !strings.Contains(res.Detail, "nginx=failed") {
		t.Fatalf("auto-update detail does not identify both failed components: %s", res.Detail)
	}
	records, err := ComponentFailures(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("component failure records = %d, want 2: %+v", len(records), records)
	}
}

// A broken Go channel configuration is also a real failure; it must not be
// relabelled as the "no Go or component channel configured" degradation.
func TestAutoUpdateJobKeepsFailedForBrokenGoChannel(t *testing.T) {
	root := sandbox(t)
	write(t, root, release.ChannelRel, "{not-json\n", 0o640)

	paths, err := host.NewPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := host.AcquireUpdate(paths.LockFile())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()

	res := autoUpdateJob(context.Background(), root, "2026-12-24T02:00:00Z", lock)
	if res.Result != "failed" {
		t.Fatalf("auto-update result = %q (%s), want failed for broken Go channel", res.Result, res.Detail)
	}
	if !strings.Contains(res.Detail, "manager=failed") {
		t.Fatalf("detail lost the manager failure: %s", res.Detail)
	}
	if strings.Contains(res.Detail, "no Go or component release channel configured") {
		t.Fatalf("detail falsely claims no channel is configured: %s", res.Detail)
	}
}
