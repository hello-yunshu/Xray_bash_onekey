package deploy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestNginxFilesWriteRemoveAndRollback(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, nginxDirRel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldTest := balanceNginxTest
	t.Cleanup(func() { balanceNginxTest = oldTest })
	balanceNginxTest = func(context.Context, string) error { return nil }

	files, path, _, err := WriteNginxFragment(context.Background(), NginxFileSpec{
		Root: root, AllowContainerWrites: true, Name: "node.example.com.serverNames", Upstream: "reality",
	})
	if err != nil || !strings.HasSuffix(path, "node.example.com.serverNames") || len(files) != 1 {
		t.Fatalf("write files=%v path=%s err=%v", files, path, err)
	}
	body, _ := os.ReadFile(path)
	if string(body) != "node.example.com reality;\n" {
		t.Fatalf("body=%q", body)
	}
	if _, _, _, err := WriteNginxFragment(context.Background(), NginxFileSpec{
		Root: root, AllowContainerWrites: true, Name: "../escape.serverNames",
	}); err == nil {
		t.Fatal("path traversal must be rejected")
	}
	// nginx -t failure rolls back a new file and a replacement.
	balanceNginxTest = func(context.Context, string) error { return errors.New("nginx -t failed") }
	if _, _, _, err := WriteNginxFragment(context.Background(), NginxFileSpec{
		Root: root, AllowContainerWrites: true, Name: "bad.example.com.serverNames", Upstream: "reality",
	}); err == nil {
		t.Fatal("nginx failure must error")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "bad.example.com.serverNames")); !os.IsNotExist(statErr) {
		t.Fatal("failed write must be removed")
	}
	balanceNginxTest = func(context.Context, string) error { return nil }
	if _, _, _, err := RemoveNginxFragment(context.Background(), NginxFileSpec{
		Root: root, AllowContainerWrites: true, Name: "node.example.com.serverNames",
	}); err != nil {
		t.Fatal(err)
	}
	left, _ := ListNginxFiles(root)
	if len(left) != 0 {
		t.Fatalf("expected empty list, got %+v", left)
	}
}
