package netcfg

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestPortListenersRejectsInvalidAndDecodesProcAddress(t *testing.T) {
	if _, err := PortListeners(0); err == nil {
		t.Fatal("port 0 must be rejected")
	}
	if _, err := PortListeners(65536); err == nil {
		t.Fatal("port 65536 must be rejected")
	}
	v4, err := decodeProcAddr("0100007F", "tcp")
	if err != nil || v4 != "127.0.0.1" {
		t.Fatalf("decodeProcAddr v4 = %q err=%v", v4, err)
	}
	v6, err := decodeProcAddr("00000000000000000000000000000000", "tcp6")
	if err != nil || v6 != "::" {
		t.Fatalf("decodeProcAddr v6 = %q err=%v", v6, err)
	}
	if _, err := PortListeners(1); err != nil {
		t.Fatalf("PortListeners(1) returned unexpected error: %v", err)
	}
}

func TestIsProjectServicePIDIdentifiesOwnExecutableCopy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires /proc")
	}
	root := t.TempDir()
	dst := filepath.Join(root, "usr/local/bin/xray")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(dst, "-test.run=TestNetcfgHelperProcess", "-test.v")
	cmd.Env = append(os.Environ(), "NETCFG_HELPER_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if IsProjectServicePID(root, cmd.Process.Pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("IsProjectServicePID did not identify copied xray executable (pid %d)", cmd.Process.Pid)
}

func TestNetcfgHelperProcess(t *testing.T) {
	if os.Getenv("NETCFG_HELPER_SLEEP") != "1" {
		return
	}
	time.Sleep(10 * time.Second)
}
