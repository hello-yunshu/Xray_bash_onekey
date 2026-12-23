package deploy

import (
	"os"
	"path/filepath"
	"testing"
)

func writeOSRelease(t *testing.T, root, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/os-release"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDetectSystemSupportedAndUnsupported(t *testing.T) {
	root := t.TempDir()
	writeOSRelease(t, root, "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")
	info := DetectSystem(root)
	if info.Family != "ubuntu" || info.Major != 24 || !info.Supported {
		t.Fatalf("ubuntu 24 should be supported: %+v", info)
	}
	if _, err := ValidateSystem(root); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	root2 := t.TempDir()
	writeOSRelease(t, root2, "ID=debian\nVERSION_ID=\"11\"\n")
	info = DetectSystem(root2)
	if info.Supported {
		t.Fatalf("debian 11 must be unsupported: %+v", info)
	}
	if _, err := ValidateSystem(root2); err == nil {
		t.Fatal("expected validation error for debian 11")
	}

	root3 := t.TempDir()
	writeOSRelease(t, root3, "ID=rocky\nVERSION_ID=\"10.0\"\n")
	info = DetectSystem(root3)
	if info.Family != "rpm" || !info.Supported {
		t.Fatalf("rocky 10 should be supported: %+v", info)
	}

	root4 := t.TempDir()
	writeOSRelease(t, root4, "ID=alpine\nVERSION_ID=\"3.20\"\n")
	if DetectSystem(root4).Supported {
		t.Fatal("alpine must be unsupported")
	}
}
