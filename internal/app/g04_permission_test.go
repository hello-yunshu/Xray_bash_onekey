package app

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestStatusPermissionIsNotReportedAsPlainNotInstalled(t *testing.T) {
	old := loadMetadataForStatus
	defer func() { loadMetadataForStatus = old }()
	loadMetadataForStatus = func(host.Paths) (store.Metadata, string, error) {
		return store.Metadata{}, "", store.New(store.KindPermission, "manager metadata path", os.ErrPermission)
	}
	a := &App{Paths: host.Paths{Root: "/"}}
	report, err := a.Status(context.Background())
	if err == nil {
		t.Fatal("expected permission error")
	}
	var se *store.Error
	if !errors.As(err, &se) || se.Kind != store.KindPermission {
		t.Fatalf("expected permission kind, got %v", err)
	}
	if !report.MetadataUnreadable || report.MetadataError == "" {
		t.Fatalf("status report lost permission distinction: %+v", report)
	}
	if store.ExitCode(err) != 6 {
		t.Fatalf("permission exit code = %d, want 6", store.ExitCode(err))
	}
}
