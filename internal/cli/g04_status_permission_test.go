package cli

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestStatusJSONReportsPermissionDistinctFromNotInstalled(t *testing.T) {
	old := statusForCommand
	defer func() { statusForCommand = old }()
	statusForCommand = func(context.Context, *app.App) (app.StatusReport, error) {
		return app.StatusReport{SchemaVersion: 1, Installed: false, MetadataUnreadable: true, MetadataError: "manager metadata path"},
			store.New(store.KindPermission, "manager metadata path", os.ErrPermission)
	}
	root := t.TempDir()
	rc, out, errOut := run(t, "--root", root, "--json", "status")
	if rc != 6 {
		t.Fatalf("rc=%d want 6; stderr=%s", rc, errOut)
	}
	if !strings.Contains(out, `"metadataUnreadable": true`) {
		t.Fatalf("JSON output lost permission distinction: %s", out)
	}
	rows := menuStatusSummaryRows("en", app.StatusReport{MetadataUnreadable: true, MetadataError: "manager metadata path"})
	if len(rows) == 0 || strings.Contains(rows[0].Text, "not installed") || !strings.Contains(strings.ToLower(rows[0].Text), "permission") {
		t.Fatalf("menu status conflated permission with not-installed: %+v", rows)
	}
}
