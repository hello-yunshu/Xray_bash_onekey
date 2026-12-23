package tcpcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyBasicOptimizationAppendsAndDedupes(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/security")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "limits.conf")
	initial := "# keep me\nroot soft nofile 1024\n* soft nofile 1024\n* hard nofile 4096\n"
	if err := os.WriteFile(target, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := ApplyBasicOptimization(root)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !rep.Changed {
		t.Fatal("expected change on first apply")
	}
	got, _ := os.ReadFile(target)
	text := string(got)
	if !strings.Contains(text, "# keep me") || !strings.Contains(text, "root soft nofile 1024") {
		t.Fatalf("unrelated lines dropped: %s", text)
	}
	if strings.Count(text, "* soft nofile 65536") != 1 || strings.Count(text, "* hard nofile 65536") != 1 {
		t.Fatalf("managed lines wrong: %s", text)
	}
	if strings.Contains(text, "* soft nofile 1024") || strings.Contains(text, "* hard nofile 4096") {
		t.Fatalf("old wildcard entries not replaced: %s", text)
	}
	rep, err = ApplyBasicOptimization(root)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Changed {
		t.Fatal("second apply should be a no-op")
	}
}

func TestApplyBasicOptimizationSELinuxWarning(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/selinux"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/selinux/config"), []byte("SELINUX=enforcing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := ApplyBasicOptimization(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Warnings) == 0 {
		t.Fatal("expected SELinux warning")
	}
}
