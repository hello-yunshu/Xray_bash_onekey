package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/container"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func sandbox(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, host.SandboxMarker), []byte(host.SandboxMarkerValue), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func stubXray(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func stubService(t *testing.T, command func(context.Context, ...string) error, query func(context.Context, ...string) string) {
	t.Helper()
	oldCmd, oldQuery, oldManaged := serviceCommand, serviceQuery, serviceManaged
	serviceCommand, serviceQuery = command, query
	serviceManaged = func(string) bool { return true }
	t.Cleanup(func() {
		serviceCommand, serviceQuery, serviceManaged = oldCmd, oldQuery, oldManaged
	})
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func seedReinstall(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{
		configRel:                      `{"inbounds":[],"outbounds":[{"protocol":"freedom"}]}` + "\n",
		binaryRel:                      "old-binary\n",
		unitRel:                        "[Service]\nExecStart=/old/xray\n",
		"etc/idleleo/v1/metadata.json": `{"schemaVersion":1}` + "\n",
	}
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func assertRestored(t *testing.T, root string, want map[string]string) {
	t.Helper()
	for rel, body := range want {
		if got := readFile(t, filepath.Join(root, rel)); got != body {
			t.Fatalf("%s was not restored; got %q want %q", rel, got, body)
		}
	}
}

func TestReinstallRollbackRestoresFilesAndService(t *testing.T) {
	root := sandbox(t)
	previous := seedReinstall(t, root)
	var calls []string
	restartFailures := 1
	stubService(t,
		func(_ context.Context, args ...string) error {
			calls = append(calls, "cmd:"+strings.Join(args, " "))
			if args[0] == "restart" && restartFailures > 0 {
				restartFailures--
				return fmt.Errorf("injected restart failure")
			}
			return nil
		},
		func(_ context.Context, args ...string) string {
			switch args[0] {
			case "is-enabled":
				return "enabled"
			case "is-active":
				return "active"
			}
			return "unknown"
		},
	)
	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", KeepConfig: true,
	})
	if err == nil {
		t.Fatal("install must fail when the restart fails")
	}
	if !strings.Contains(err.Error(), "installation rolled back") {
		t.Fatalf("error must state that rollback happened: %v", err)
	}
	assertRestored(t, root, previous)
	if !strings.Contains(strings.Join(calls, "\n"), "cmd:enable xray") {
		t.Fatalf("service enable state was not restored; calls=%v", calls)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "cmd:restart xray\n") {
		t.Fatalf("service active state was not restored; calls=%v", calls)
	}
}

func TestPromoteFrontModeRestoresManagedNginx(t *testing.T) {
	root := sandbox(t)
	paths := host.Paths{Root: root}
	dir := filepath.Join(root, nginxDirRel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mainConf := filepath.Join(dir, nginx.MainConf)
	backends := filepath.Join(dir, "x.realityServers")
	if err := os.WriteFile(mainConf, []byte("stream {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backends, []byte("server 127.0.0.1:9443;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if mode, _ := promoteFrontMode(paths, xraycfg.ModeNone, "ws"); mode != xraycfg.ModeTLS {
		t.Fatalf("TLS loopback with managed front promoted to %q, want %q", mode, xraycfg.ModeTLS)
	}
	if mode, _ := promoteFrontMode(paths, xraycfg.ModeReality, "raw"); mode != xraycfg.ModeRealityNginx {
		t.Fatalf("single reality backend promoted to %q, want %q", mode, xraycfg.ModeRealityNginx)
	}
	if err := os.WriteFile(backends, []byte("server a:1;\nserver b:2;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if mode, _ := promoteFrontMode(paths, xraycfg.ModeReality, "raw"); mode != xraycfg.ModeRealityBalance {
		t.Fatalf("two reality backends promoted to %q, want %q", mode, xraycfg.ModeRealityBalance)
	}
	if err := os.Remove(mainConf); err != nil {
		t.Fatal(err)
	}
	if mode, _ := promoteFrontMode(paths, xraycfg.ModeReality, "raw"); mode != xraycfg.ModeReality {
		t.Fatalf("direct reality changed to %q", mode)
	}
}

func TestFreshInstallRollbackRemovesNewFiles(t *testing.T) {
	root := sandbox(t)
	var calls []string
	stubService(t,
		func(_ context.Context, args ...string) error {
			calls = append(calls, "cmd:"+strings.Join(args, " "))
			return nil
		},
		func(_ context.Context, args ...string) string {
			if args[0] == "is-active" {
				return "failed"
			}
			return "disabled"
		},
	)
	_, err := Install(context.Background(), InstallSpec{Root: root, SourceBinary: stubXray(t), Mode: "none"})
	if err == nil {
		t.Fatal("install must fail when the service never becomes active")
	}
	if !strings.Contains(err.Error(), "installation rolled back") {
		t.Fatalf("error must state that rollback happened: %v", err)
	}
	for _, rel := range []string{configRel, binaryRel, unitRel, "etc/idleleo/v1/metadata.json"} {
		if _, statErr := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(statErr) {
			t.Fatalf("%s survived a rolled-back fresh install", rel)
		}
	}
	for _, rel := range []string{logDirRel, "etc/idleleo/conf/xray"} {
		if _, statErr := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(statErr) {
			t.Fatalf("%s was created by the install and survived rollback", rel)
		}
	}
	all := strings.Join(calls, "\n")
	if !strings.Contains(all, "cmd:disable xray") {
		t.Fatalf("fresh rollback must revoke the enable link; calls=%v", calls)
	}
	if !strings.Contains(all, "cmd:daemon-reload") {
		t.Fatalf("fresh rollback must reload systemd after removing the unit; calls=%v", calls)
	}
}

func TestCaptureRestorePreservesOwnershipAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	st, err := captureFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.exists || st.mode != 0o640 || st.uid < 0 || st.gid < 0 {
		t.Fatalf("capture missed mode/ownership: %+v", st)
	}

	// Simulate a root:xray 0640 file: the rollback must put the recorded
	// ownership back, otherwise User=xray cannot read the restored config.
	var gotUID, gotGID int
	oldChown := chownFile
	chownFile = func(_ string, uid, gid int) error {
		gotUID, gotGID = uid, gid
		return nil
	}
	t.Cleanup(func() { chownFile = oldChown })
	st.uid, st.gid = 0, 1001
	if err := os.WriteFile(path, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.restore(); err != nil {
		t.Fatal(err)
	}
	if gotUID != 0 || gotGID != 1001 {
		t.Fatalf("restore did not restore ownership: uid=%d gid=%d", gotUID, gotGID)
	}
	if body, _ := os.ReadFile(path); string(body) != "old\n" {
		t.Fatalf("restore did not restore content: %q", body)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
		t.Fatalf("restore did not restore mode: %v", info.Mode())
	}
}

// TestRestoreRootXray0640ReadableByRuntimeUser is the concrete B4 case: after
// a failed reinstall overwrites a root:xray 0640 config, the rollback must put
// the group back so the unprivileged Xray account can still read it. It needs
// root and an xray account, so it skips in ordinary developer runs and is
// executed by tests/go-parity/deploy/run_deploy_owner_regression.sh.
func TestRestoreRootXray0640ReadableByRuntimeUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create a root:xray 0640 file")
	}
	acc, err := user.Lookup("xray")
	if err != nil {
		t.Skip("no xray service account in this environment")
	}
	uid, _ := strconv.Atoi(acc.Uid)
	gid, _ := strconv.Atoi(acc.Gid)
	dir := t.TempDir()
	// t.TempDir is private (0700); the real config directory is traversable.
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 0, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	st, err := captureFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the failed reinstall: atomic replace as root produces root:root.
	if err := writeFileAtomic(path, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.restore(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode not restored: %v", info.Mode())
	}
	raw, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(raw.Uid) != 0 || int(raw.Gid) != gid {
		t.Fatalf("ownership not restored: %+v", info.Sys())
	}
	out, err := exec.Command("setpriv",
		fmt.Sprintf("--reuid=%d", uid), fmt.Sprintf("--regid=%d", gid),
		"--clear-groups", "cat", path).CombinedOutput()
	if err != nil {
		t.Fatalf("User=xray cannot read the restored config: %v (%s)", err, out)
	}
	if string(out) != "old\n" {
		t.Fatalf("User=xray read %q, want old content", out)
	}
}

func TestCaptureRestoreSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	link := filepath.Join(dir, "config.json")
	if err := os.WriteFile(target, []byte("real\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	st, err := captureFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if st.link != target {
		t.Fatalf("capture missed symlink target: %+v", st)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(link, []byte("replaced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.restore(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(link); err != nil || got != target {
		t.Fatalf("restore did not recreate symlink: %q %v", got, err)
	}
}

func fakeNginx(t *testing.T, exit int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nginx")
	body := "#!/bin/sh\nif [ \"$1\" = \"-V\" ]; then echo 'nginx version: nginx/1.25.3'; echo 'configure arguments: --with-stream=dynamic --with-http_v3_module --with-http_ssl_module'; exit 0; fi\n"
	if exit != 0 {
		body += "exit " + strconv.Itoa(exit) + "\n"
	} else {
		body += "exit 0\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNginxModesInstallManagedFrontByDefault(t *testing.T) {
	for _, tc := range []struct{ mode, role string }{
		{"tls", ""}, {"reality-nginx", ""}, {"reality-balance", "primary"},
	} {
		root := sandbox(t)
		stubManagedNginx(t, nil, nil)
		rep, err := Install(context.Background(), InstallSpec{
			Root: root, SourceBinary: stubXray(t), Mode: tc.mode, BalanceRole: tc.role,
			Port: 8443, Domain: "example.com", NoService: true,
		})
		if err != nil {
			t.Fatalf("%s must install a managed front by default: %v", tc.mode, err)
		}
		if !rep.NginxManaged || !rep.NginxVerified {
			t.Fatalf("%s did not report the managed front: %+v", tc.mode, rep)
		}
		for _, name := range []string{"00-xray.conf"} {
			if _, statErr := os.Stat(filepath.Join(rep.NginxDir, name)); statErr != nil {
				t.Fatalf("%s missing nginx artifact %s", tc.mode, name)
			}
		}
	}
}

func TestManagedNginxFailureReportsResidualInstall(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, fmt.Errorf("download failed"))
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "tls",
		Port: 8443, Domain: "example.com", NoService: true,
	})
	if err == nil || !strings.Contains(err.Error(), "download failed") {
		t.Fatalf("managed Nginx failure must abort: %v", err)
	}
	if !strings.Contains(err.Error(), "idleleo xray uninstall") {
		t.Fatalf("failure must tell the operator how to clean up Nginx: %v", err)
	}
	if !rep.NginxManaged {
		t.Fatalf("a failed managed install must still be reported: %+v", rep)
	}
	if _, statErr := os.Stat(filepath.Join(root, configRel)); statErr == nil {
		t.Fatal("managed Nginx failure left the runtime config behind")
	}
}

func TestXrayValidationFailureRestoresPreRepairNginxMainAndUnit(t *testing.T) {
	root := sandbox(t)
	mainPath := filepath.Join(root, nginx.InstallDirRel, "conf", "nginx.conf")
	unitPath := filepath.Join(root, nginx.UnitRel)
	for path, body := range map[string]string{
		mainPath: "original main config\n",
		unitPath: "original nginx unit\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	failingXray := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(failingXray, []byte("#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"-test\" ]; then\n    echo synthetic xray validation failure >&2\n    exit 1\n  fi\ndone\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldResolve, oldInstall, oldDetector := resolveManagedNginx, installManagedNginx, nginxCapDetector
	nginxCapDetector = func(context.Context, string) xraycfg.NginxCapabilities {
		return xraycfg.NginxCapabilities{HTTP2Directive: true, HTTP3: true, StreamModule: true}
	}
	resolveManagedNginx = func(context.Context, nginx.Options) (nginx.Artifact, error) {
		return nginx.Artifact{Build: "test-build"}, nil
	}
	installManagedNginx = func(_ context.Context, spec nginx.InstallSpec) (nginx.InstallReport, error) {
		if err := os.WriteFile(mainPath, []byte("repaired stream main\n"), 0o644); err != nil {
			return nginx.InstallReport{}, err
		}
		if err := os.WriteFile(unitPath, []byte("repaired nginx unit\n"), 0o644); err != nil {
			return nginx.InstallReport{}, err
		}
		return nginx.InstallReport{ConfDir: filepath.Join(spec.Root, nginx.ConfDirRel), Verified: true}, nil
	}
	t.Cleanup(func() {
		resolveManagedNginx, installManagedNginx, nginxCapDetector = oldResolve, oldInstall, oldDetector
	})

	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: failingXray, Mode: "reality-balance", BalanceRole: "primary",
		Port: 8443, Domain: "example.com", NoService: true,
	})
	if err == nil || !strings.Contains(err.Error(), "installation rolled back") {
		t.Fatalf("expected Xray validation failure and rollback: %v", err)
	}
	if got := readFile(t, mainPath); got != "original main config\n" {
		t.Fatalf("Nginx main was not restored: %q", got)
	}
	if got := readFile(t, unitPath); got != "original nginx unit\n" {
		t.Fatalf("Nginx unit was not restored: %q", got)
	}
}

func TestManagedNginxResolveFailureClaimsNothing(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, fmt.Errorf("manifest rejected"), nil)
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "tls",
		Port: 8443, Domain: "example.com", NoService: true,
	})
	if err == nil || !strings.Contains(err.Error(), "manifest rejected") {
		t.Fatalf("resolve failure must abort: %v", err)
	}
	if rep.NginxManaged {
		t.Fatalf("nothing was installed, so the report must not claim it: %+v", rep)
	}
}

func TestReinstallWithManagedNginxPresent(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	spec := InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "tls",
		Port: 8443, Domain: "example.com", NoService: true,
	}
	if _, err := Install(context.Background(), spec); err != nil {
		t.Fatalf("first install: %v", err)
	}
	// The managed front leaves its fragment directory behind. A reinstall must
	// resolve it as a directory instead of failing with
	// "target is not a regular file".
	spec.RewriteConfig = true
	if _, err := Install(context.Background(), spec); err != nil {
		t.Fatalf("reinstall with managed nginx present: %v", err)
	}
}

func TestFinalizeFailureMentionsManagedNginx(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	finalizeManagedNginx = func(context.Context, nginx.FinalizeSpec) error {
		return fmt.Errorf("nginx -t rejected the configuration")
	}
	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "tls",
		Port: 8443, Domain: "example.com", NoService: true,
	})
	if err == nil || !strings.Contains(err.Error(), "managed Nginx is installed at") {
		t.Fatalf("finalize failure must mention the managed front: %v", err)
	}
}

func TestUninstallReportsIgnoredComponentRemovalFailure(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	if _, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "tls",
		Port: 8443, Domain: "example.com", NoService: true,
	}); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(root, binaryRel)
	if err := os.Remove(binPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(binPath, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	report, err := Uninstall(context.Background(), UninstallSpec{Root: root, KeepNginxConf: true})
	if err != nil {
		t.Fatalf("uninstall returned error: %v", err)
	}
	found := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "component removal was incomplete") {
			found = true
		}
	}
	if !found {
		t.Fatalf("removal failure hidden from warnings: %+v", report)
	}
}

// The systemd-free product container runs Xray through container.Down/pid
// files, not systemd. Uninstall must stop that runtime instead of calling a
// systemctl shim and leaving Xray listening after its config was removed.
func TestUninstallDirectContainerStopsContainerRuntime(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	if _, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "reality",
		Port: 18444, Domain: "example.com", NoService: true,
	}); err != nil {
		t.Fatal(err)
	}
	oldDirect, oldDown := uninstallDirectContainer, uninstallContainerDown
	t.Cleanup(func() { uninstallDirectContainer, uninstallContainerDown = oldDirect, oldDown })
	uninstallDirectContainer = func(string) bool { return true }
	downCalled := false
	uninstallContainerDown = func(_ context.Context, spec container.Spec) (container.DownReport, error) {
		downCalled = true
		if spec.Root != root || spec.AllowContainerWrites {
			t.Fatalf("container down spec = %+v", spec)
		}
		return container.DownReport{Stopped: []string{"xray", "nginx"}}, nil
	}
	systemctlCalled := false
	stubService(t, func(context.Context, ...string) error {
		systemctlCalled = true
		return fmt.Errorf("systemctl must not be used in direct container mode")
	}, func(context.Context, ...string) string { return "inactive" })
	report, err := Uninstall(context.Background(), UninstallSpec{Root: root, Purge: true})
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !downCalled || systemctlCalled {
		t.Fatalf("downCalled=%v systemctlCalled=%v", downCalled, systemctlCalled)
	}
	if !report.ServiceStopped {
		t.Fatalf("report did not record the container runtime stop: %+v", report)
	}
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "xray service stop failed") {
			t.Fatalf("direct-container uninstall emitted a systemd warning: %+v", report.Warnings)
		}
	}
}

func TestUninstallAbortsBeforeXrayWhenNginxStopFails(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	if _, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "tls",
		Port: 8443, Domain: "example.com", NoService: true,
	}); err != nil {
		t.Fatal(err)
	}
	old := preflightManagedStop
	preflightManagedStop = func(context.Context, string) error {
		return fmt.Errorf("stop nginx.service failed: exit 1")
	}
	t.Cleanup(func() { preflightManagedStop = old })
	if _, err := Uninstall(context.Background(), UninstallSpec{Root: root}); err == nil ||
		!strings.Contains(err.Error(), "stop nginx.service failed") {
		t.Fatalf("uninstall must abort on nginx stop failure: %v", err)
	}
	for _, rel := range []string{"usr/local/bin/xray", "etc/systemd/system/xray.service", "etc/idleleo/conf/xray/config.json"} {
		if _, statErr := os.Stat(filepath.Join(root, rel)); statErr != nil {
			t.Fatalf("%s must survive the aborted uninstall: %v", rel, statErr)
		}
	}
}

func stubManagedNginx(t *testing.T, resolveErr, installErr error) {
	t.Helper()
	oldResolve, oldInstall, oldFinalize := resolveManagedNginx, installManagedNginx, finalizeManagedNginx
	oldDetector := nginxCapDetector
	// The stubbed managed front is a modern capable build; the capability
	// detector seam is pinned so the stream-front and http2-on render paths
	// are exercised without probing a host nginx binary.
	nginxCapDetector = func(context.Context, string) xraycfg.NginxCapabilities {
		return xraycfg.NginxCapabilities{HTTP2Directive: true, HTTP3: true, StreamModule: true}
	}
	resolveManagedNginx = func(context.Context, nginx.Options) (nginx.Artifact, error) {
		if resolveErr != nil {
			return nginx.Artifact{}, resolveErr
		}
		return nginx.Artifact{Build: "test-build", Version: nginx.Versions{Nginx: "1.30.6"}}, nil
	}
	installManagedNginx = func(_ context.Context, spec nginx.InstallSpec) (nginx.InstallReport, error) {
		if installErr != nil {
			return nginx.InstallReport{}, installErr
		}
		confDir := filepath.Join(spec.Root, "etc/idleleo/conf/nginx")
		if err := os.MkdirAll(confDir, 0o755); err != nil {
			return nginx.InstallReport{}, err
		}
		// The relay path patches the managed main config, so the fake install
		// must leave one behind. Other modes ignore it.
		mainConfDir := filepath.Join(spec.Root, "usr/local/nginx/conf")
		if err := os.MkdirAll(mainConfDir, 0o755); err != nil {
			return nginx.InstallReport{}, err
		}
		if err := os.WriteFile(filepath.Join(mainConfDir, "nginx.conf"),
			[]byte("worker_processes 1;\nevents { worker_connections 128; }\nhttp {\n}\n"), 0o644); err != nil {
			return nginx.InstallReport{}, err
		}
		return nginx.InstallReport{
			Build: spec.Artifact.Build, ConfDir: confDir,
			BinaryPath: filepath.Join(spec.Root, "usr/local/nginx/sbin/nginx"), Verified: true,
		}, nil
	}
	finalizeManagedNginx = func(context.Context, nginx.FinalizeSpec) error { return nil }
	t.Cleanup(func() {
		resolveManagedNginx, installManagedNginx, finalizeManagedNginx = oldResolve, oldInstall, oldFinalize
		nginxCapDetector = oldDetector
	})
}

func TestNginxModesRequireAndVerifyRealBinary(t *testing.T) {
	root := sandbox(t)
	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "reality-balance", BalanceRole: "primary",
		Port: 8443, ExternalNginxManaged: true, NoService: true,
	})
	if err == nil || !strings.Contains(err.Error(), "--nginx-bin") {
		t.Fatalf("missing nginx binary must fail closed: %v", err)
	}

	root = sandbox(t)
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "reality-balance", BalanceRole: "primary",
		Port: 8443, Domain: "example.com", ExternalNginxManaged: true, NginxBin: fakeNginx(t, 0), NoService: true,
	})
	if err != nil {
		t.Fatalf("verified nginx install must succeed: %v", err)
	}
	if !rep.NginxManaged || !rep.NginxVerified {
		t.Fatalf("nginx verification not reported: %+v", rep)
	}
	for _, name := range []string{"00-xray.conf", "127.0.0.1.realityServers", "03-isolate.conf"} {
		if _, statErr := os.Stat(filepath.Join(rep.NginxDir, name)); statErr != nil {
			t.Fatalf("missing nginx artifact %s", name)
		}
	}

	root = sandbox(t)
	if _, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "reality-balance", BalanceRole: "primary",
		Port: 8443, Domain: "example.com", ExternalNginxManaged: true, NginxBin: fakeNginx(t, 1), NoService: true,
	}); err == nil || !strings.Contains(err.Error(), "nginx -t") {
		t.Fatalf("nginx -t failure must abort and roll back: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, configRel)); statErr == nil {
		t.Fatal("failed nginx verification left the runtime config behind")
	}
}

func TestRealityBalanceSecondaryNeedsNoNginx(t *testing.T) {
	root := sandbox(t)
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "reality-balance", BalanceRole: "secondary",
		Port: 8443, Domain: "example.com", NoService: true,
	})
	if err != nil {
		t.Fatalf("secondary must install without a front: %v", err)
	}
	if rep.NginxManaged {
		t.Fatal("secondary must not claim Nginx management")
	}
}

func TestExistingConfigIsAdoptedByDefault(t *testing.T) {
	root := sandbox(t)
	previous := seedReinstall(t, root)
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", Transport: "ws", Port: 10085, NoService: true,
	})
	if err != nil {
		t.Fatalf("existing config must be adopted by default: %v", err)
	}
	if !rep.Preserved {
		t.Fatal("adopting an existing config must be reported as preserved")
	}
	got := readFile(t, filepath.Join(root, configRel))
	// Adoption still keeps every live value, but the documented 26.11 allow
	// default is applied: the pre-migration bytes must survive only in the
	// backup, never as a silently blocked node.
	if rep.FreedomAllowRule != xraycfg.FreedomRuleAdded {
		t.Fatalf("freedomAllowRule = %q, want %q", rep.FreedomAllowRule, xraycfg.FreedomRuleAdded)
	}
	if got == previous[configRel] {
		t.Fatal("adopted install did not migrate the freedom outbound")
	}
	assertFreedomAllowRule(t, []byte(got), true)
	found := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "migrated") && strings.Contains(w, "--no-freedom-allow-rule") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("the migration must be reported in the warnings: %v", rep.Warnings)
	}
	if rep.BackupDir == "" {
		t.Fatal("a preserved-config migration must keep an operator-visible backup")
	}
	if backup := readFile(t, filepath.Join(rep.BackupDir, "config.json")); backup != previous[configRel] {
		t.Fatalf("migration backup does not hold the previous bytes: %q", backup)
	}
}

// assertFreedomAllowRule decodes the freedom outbound and asserts the explicit
// allow default is present (or absent) exactly once.
func assertFreedomAllowRule(t *testing.T, raw []byte, want bool) {
	t.Helper()
	var doc struct {
		Outbounds []struct {
			Protocol string         `json:"protocol"`
			Settings map[string]any `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode runtime config: %v", err)
	}
	for _, outbound := range doc.Outbounds {
		if outbound.Protocol != "freedom" {
			continue
		}
		rules, _ := outbound.Settings["finalRules"].([]any)
		if !want {
			if len(rules) != 0 {
				t.Fatalf("freedom outbound unexpectedly carries finalRules: %v", rules)
			}
			return
		}
		if len(rules) != 1 {
			t.Fatalf("freedom outbound finalRules = %v, want exactly one allow rule", rules)
		}
		rule, _ := rules[0].(map[string]any)
		if rule["action"] != "allow" {
			t.Fatalf("freedom finalRule = %v, want action=allow", rule)
		}
		return
	}
	t.Fatal("runtime config has no freedom outbound")
}

// TestKeepConfigUpgradeAddsFreedomAllowRule is the regression for the original
// upgrade defect: an existing 26.10 runtime adopted with --keep-config kept its
// pre-26.11 freedom outbound, so private/reserved targets were blackholed after
// the engine upgrade.
func TestKeepConfigUpgradeAddsFreedomAllowRule(t *testing.T) {
	root := sandbox(t)
	previous := seedReinstall(t, root)
	stubService(t,
		func(context.Context, ...string) error { return nil },
		func(_ context.Context, args ...string) string {
			if args[0] == "is-active" {
				return "active"
			}
			return "enabled"
		},
	)
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", KeepConfig: true,
	})
	if err != nil {
		t.Fatalf("--keep-config upgrade: %v", err)
	}
	if !rep.Preserved || rep.FreedomAllowRule != xraycfg.FreedomRuleAdded {
		t.Fatalf("report = preserved=%t freedom=%q", rep.Preserved, rep.FreedomAllowRule)
	}
	body := readFile(t, filepath.Join(root, configRel))
	assertFreedomAllowRule(t, []byte(body), true)
	if body == previous[configRel] {
		t.Fatal("the upgrade rewrote nothing; the allow rule is missing")
	}
	if rep.ConfigSHA256 != store.HashBytes([]byte(body)) {
		t.Fatalf("report sha256 %s does not describe the written config", rep.ConfigSHA256)
	}
	meta, _, err := store.LoadMetadata(host.Paths{Root: root})
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	if meta.RuntimeSHA256 != rep.ConfigSHA256 {
		t.Fatalf("metadata runtimeSha256 %s != written %s", meta.RuntimeSHA256, rep.ConfigSHA256)
	}
	if rep.BackupDir == "" || readFile(t, filepath.Join(rep.BackupDir, "config.json")) != previous[configRel] {
		t.Fatalf("backup dir %q does not hold the pre-upgrade bytes", rep.BackupDir)
	}

	// Idempotency: a second upgrade must not add a second rule, rewrite the
	// config again or leave another backup.
	rep2, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", KeepConfig: true,
	})
	if err != nil {
		t.Fatalf("second --keep-config upgrade: %v", err)
	}
	if rep2.FreedomAllowRule != xraycfg.FreedomRulePresent {
		t.Fatalf("second run freedomAllowRule = %q, want %q", rep2.FreedomAllowRule, xraycfg.FreedomRulePresent)
	}
	if rep2.BackupDir != "" {
		t.Fatalf("an idempotent upgrade wrote a migration backup: %q", rep2.BackupDir)
	}
	if again := readFile(t, filepath.Join(root, configRel)); again != body {
		t.Fatal("an idempotent upgrade rewrote the config")
	}
}

// TestKeepConfigNoFreedomAllowRuleOptsOut proves the documented switch keeps
// the previous bytes, so the default is a policy with an exit, not a silent
// rewrite.
func TestKeepConfigNoFreedomAllowRuleOptsOut(t *testing.T) {
	root := sandbox(t)
	previous := seedReinstall(t, root)
	stubService(t,
		func(context.Context, ...string) error { return nil },
		func(_ context.Context, args ...string) string {
			if args[0] == "is-active" {
				return "active"
			}
			return "enabled"
		},
	)
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", KeepConfig: true, NoFreedomAllowRule: true,
	})
	if err != nil {
		t.Fatalf("opt-out install: %v", err)
	}
	if rep.FreedomAllowRule != "disabled" {
		t.Fatalf("freedomAllowRule = %q, want disabled", rep.FreedomAllowRule)
	}
	if rep.BackupDir != "" {
		t.Fatalf("opt-out must not write a migration backup: %q", rep.BackupDir)
	}
	if body := readFile(t, filepath.Join(root, configRel)); body != previous[configRel] {
		t.Fatalf("opt-out rewrote the preserved config: %q", body)
	}
}

// TestKeepConfigMigrationRollsBackOnServiceFailure proves the migration is part
// of the install transaction: when the restart fails, the exact pre-migration
// bytes come back instead of a half-written hybrid.
func TestKeepConfigMigrationRollsBackOnServiceFailure(t *testing.T) {
	root := sandbox(t)
	previous := seedReinstall(t, root)
	restartFailures := 1
	stubService(t,
		func(_ context.Context, args ...string) error {
			if args[0] == "restart" && restartFailures > 0 {
				restartFailures--
				return fmt.Errorf("injected restart failure")
			}
			return nil
		},
		func(_ context.Context, args ...string) string {
			if args[0] == "is-active" {
				return "active"
			}
			return "enabled"
		},
	)
	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", KeepConfig: true,
	})
	if err == nil || !strings.Contains(err.Error(), "installation rolled back") {
		t.Fatalf("install must fail and report the rollback: %v", err)
	}
	if body := readFile(t, filepath.Join(root, configRel)); body != previous[configRel] {
		t.Fatalf("rollback did not restore the pre-migration bytes: %q", body)
	}
	// The migration backup describes a rewrite that was rolled back, so it must
	// not survive as an orphan manifest.
	if left, _ := filepath.Glob(filepath.Join(root, editBackupRel, "migrate-*")); len(left) != 0 {
		t.Fatalf("a rolled-back migration left backup directories: %v", left)
	}
}

func TestRewriteConfigIsExplicitAndReported(t *testing.T) {
	root := sandbox(t)
	seedReinstall(t, root)
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", Transport: "ws", Port: 10085,
		RewriteConfig: true, NoService: true,
	})
	if err != nil {
		t.Fatalf("explicit rewrite must succeed: %v", err)
	}
	if rep.Preserved {
		t.Fatal("rewrite must not report the preserved-config path")
	}
	if got := readFile(t, filepath.Join(root, configRel)); strings.Contains(got, `"inbounds":[]`) {
		t.Fatal("rewrite did not install the requested generation")
	}
}

// TestRewriteConfigReusesIdentityFromExistingRuntime covers P11: switching
// modes with --rewrite-config keeps the existing email/UUID and transport
// path unless the caller explicitly overrides them.
func TestRewriteConfigReusesIdentityFromExistingRuntime(t *testing.T) {
	const oldUUID = "11111111-1111-4111-8111-111111111111"
	seed := `{"inbounds":[{"port":10085,"protocol":"vless","settings":{"clients":[{"id":"` + oldUUID + `","email":"old@example.com"}]},"streamSettings":{"network":"ws","wsSettings":{"path":"/old-path/"}}}],"outbounds":[]}` + "\n"
	for _, tc := range []struct {
		name      string
		override  bool
		wantUUID  string
		wantEmail string
		wantPath  string
	}{
		{"reuses-existing", false, oldUUID, "old@example.com", "/old-path/"},
		{"explicit-values-win", true, "22222222-2222-4222-8222-222222222222", "new@example.com", "/new-path/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := sandbox(t)
			cfgPath := filepath.Join(root, configRel)
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgPath, []byte(seed), 0o644); err != nil {
				t.Fatal(err)
			}
			spec := InstallSpec{
				Root: root, SourceBinary: stubXray(t), Mode: "none", Transport: "ws", Port: 10086,
				RewriteConfig: true, NoService: true,
			}
			if tc.override {
				spec.UUID, spec.Email, spec.Path = tc.wantUUID, tc.wantEmail, tc.wantPath
			}
			if _, err := Install(context.Background(), spec); err != nil {
				t.Fatalf("rewrite failed: %v", err)
			}
			got := readFile(t, cfgPath)
			for _, want := range []string{tc.wantUUID, tc.wantEmail, tc.wantPath} {
				if !strings.Contains(got, want) {
					t.Fatalf("rewritten config lost %q: %s", want, got)
				}
			}
		})
	}
}

// TestWriteMigrationBackupRemovesPartialDirectory proves a failed config or
// manifest write does not leave a half-written migrate-<UTC>/ directory behind.
func TestWriteMigrationBackupRemovesPartialDirectory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		blocked string
	}{
		{"config-write-fails", "config.json"},
		{"manifest-write-fails", "manifest.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "migrate-20260101T000000")
			if err := os.MkdirAll(filepath.Join(dir, tc.blocked), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := writeMigrationBackup(dir, "/etc/idleleo/conf/xray/config.json", []byte("{}\n"), []byte("{\"outbounds\":[]}\n")); err == nil {
				t.Fatalf("a %s write over a directory must fail", tc.blocked)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("partial migration backup still exists: %v", err)
			}
		})
	}
}

func TestInstallMetadataSnapshot(t *testing.T) {
	root := sandbox(t)
	oldVersion := engineVersion
	engineVersion = func(context.Context, string) string { return "26.10.31" }
	t.Cleanup(func() { engineVersion = oldVersion })

	if _, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: xraycfg.ModeReality,
		Domain: "www.example.org", Target: "www.example.org:443",
		ServerNames: []string{"www.example.org"}, Port: 8443, NoService: true,
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	meta, _, err := store.LoadMetadata(host.Paths{Root: root})
	if err != nil {
		t.Fatalf("metadata written by install must load: %v", err)
	}
	if meta.Install == nil {
		t.Fatal("install must record the version/port/origin snapshot")
	}
	if meta.Install.EngineVersion != "26.10.31" {
		t.Fatalf("engine version = %q", meta.Install.EngineVersion)
	}
	if meta.Install.Port != 8443 {
		t.Fatalf("snapshot port = %d, want the operator-facing 8443", meta.Install.Port)
	}
	if meta.Install.Target != "www.example.org:443" {
		t.Fatalf("snapshot target = %q", meta.Install.Target)
	}
	if len(meta.Install.ServerNames) != 1 || meta.Install.ServerNames[0] != "www.example.org" {
		t.Fatalf("snapshot serverNames = %v", meta.Install.ServerNames)
	}
}

func TestPublicShareHostMirrorsBashSelection(t *testing.T) {
	for _, tc := range []struct {
		name        string
		spec        InstallSpec
		serverNames []string
		target      string
		want        string
	}{
		{
			name:        "reality-uses-local-ip-not-sni",
			spec:        InstallSpec{Mode: xraycfg.ModeReality, LocalIP: "203.0.113.5"},
			serverNames: []string{"www.example.org"}, target: "www.example.org:443",
			want: "203.0.113.5",
		},
		{
			name:        "reality-never-uses-camouflage-host",
			spec:        InstallSpec{Mode: xraycfg.ModeReality},
			serverNames: []string{"www.example.org"}, target: "www.example.org:443",
			want: "",
		},
		{
			name:        "reality-nginx-uses-local-ip",
			spec:        InstallSpec{Mode: xraycfg.ModeRealityNginx, LocalIP: "203.0.113.6"},
			serverNames: []string{"www.example.org"}, target: "www.example.org:443",
			want: "203.0.113.6",
		},
		{
			name:        "explicit-domain-wins",
			spec:        InstallSpec{Mode: xraycfg.ModeReality, Domain: "node.example.com", LocalIP: "203.0.113.5"},
			serverNames: []string{"www.example.org"}, target: "www.example.org:443",
			want: "node.example.com",
		},
		{
			name: "none-concrete-listen-wins",
			spec: InstallSpec{Mode: xraycfg.ModeNone, Listen: "198.51.100.8", LocalIP: "203.0.113.5"},
			want: "198.51.100.8",
		},
		{
			name: "none-wildcard-uses-local-ip",
			spec: InstallSpec{Mode: xraycfg.ModeNone, Listen: "0.0.0.0", LocalIP: "203.0.113.5"},
			want: "203.0.113.5",
		},
		{
			name:        "tls-falls-back-to-server-name",
			spec:        InstallSpec{Mode: xraycfg.ModeTLS},
			serverNames: []string{"www.example.org"}, target: "www.example.org:443",
			want: "www.example.org",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := publicShareHost(tc.spec, tc.serverNames, tc.target); got != tc.want {
				t.Fatalf("publicShareHost() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInstallMetadataSnapshotUsesDetectedLocalIPForReality(t *testing.T) {
	root := sandbox(t)
	oldVersion := engineVersion
	engineVersion = func(context.Context, string) string { return "26.10.31" }
	t.Cleanup(func() { engineVersion = oldVersion })
	oldLocal := localAddress
	localAddress = func(context.Context) (string, error) { return "203.0.113.7", nil }
	t.Cleanup(func() { localAddress = oldLocal })

	if _, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: xraycfg.ModeReality,
		Target: "www.example.org:443", ServerNames: []string{"www.example.org"},
		Port: 8443, NoService: true,
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	meta, _, err := store.LoadMetadata(host.Paths{Root: root})
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	if meta.Install == nil {
		t.Fatal("missing install snapshot")
	}
	if meta.Install.Host != "203.0.113.7" {
		t.Fatalf("Reality share host = %q, want detected local IP 203.0.113.7 (not serverName)", meta.Install.Host)
	}
	if strings.Contains(meta.Install.Host, "example.org") {
		t.Fatalf("Reality metadata recorded camouflage serverName as dial host: %+v", meta.Install)
	}
}

func TestRealityBalanceMetadataIsReality(t *testing.T) {
	for _, mode := range []string{"reality", "reality-nginx", "reality-balance", "tls", "none"} {
		want := map[string]string{
			"reality": "Reality", "reality-nginx": "Reality", "reality-balance": "Reality",
			"tls": "TLS", "none": "None",
		}[mode]
		if got := tlsLabel(mode); got != want {
			t.Fatalf("tlsLabel(%q) = %q, want %q", mode, got, want)
		}
	}
}

func TestRollbackFailureIsReportedNotHidden(t *testing.T) {
	root := sandbox(t)
	seedReinstall(t, root)
	stubService(t,
		func(_ context.Context, args ...string) error {
			switch args[0] {
			case "restart":
				return fmt.Errorf("injected restart failure")
			case "daemon-reload":
				return fmt.Errorf("injected daemon-reload failure")
			}
			return nil
		},
		func(_ context.Context, args ...string) string {
			if args[0] == "is-active" {
				return "active"
			}
			return "enabled"
		},
	)
	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", KeepConfig: true,
	})
	if err == nil {
		t.Fatal("install must fail")
	}
	if !strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("incomplete rollback must be reported: %v", err)
	}
	if !strings.Contains(err.Error(), "inspect") {
		t.Fatalf("incomplete rollback must name the manual work: %v", err)
	}
}

func TestWriteNginxArtifactsRemovesStaleManagedFiles(t *testing.T) {
	dir := t.TempDir()
	stale := []string{
		"127.0.0.1.realityServers",
		"127.0.0.1.wsServers",
		"01-xray-80.conf",
	}
	for _, name := range stale {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Operator files, including backends added by scripts/file_manager.sh, must
	// survive a reinstall: deleting them would silently drop live traffic.
	preserved := map[string]string{
		"operator-notes.txt":          "keep me",
		"old.example.com.serverNames": "old.example.com reality;\n",
		"10.0.0.2.realityServers":     "server 10.0.0.2:9443 weight=50 max_fails=2 fail_timeout=10;\n",
	}
	for name, body := range preserved {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	g := &xraycfg.Generated{
		NginxConf: "stream {}\n",
		NginxFragments: map[string]string{
			"example.com.serverNames": "example.com reality;\n",
		},
	}
	if err := writeNginxArtifacts(dir, g); err != nil {
		t.Fatal(err)
	}
	for _, name := range stale {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Fatalf("stale managed file %s was not removed", name)
		}
	}
	for name, body := range preserved {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("operator file %s must survive: %v", name, err)
		}
		if string(got) != body {
			t.Fatalf("operator file %s was modified: %q", name, got)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "example.com.serverNames")); err != nil || string(b) != "example.com reality;\n" {
		t.Fatalf("serverNames fragment not written: %v %q", err, b)
	}
}

func TestEnsureServiceReadableDirGivesGroupTraverse(t *testing.T) {
	dir := t.TempDir()
	gid := os.Getgid()
	if err := os.Chown(dir, -1, gid); err != nil {
		t.Skipf("cannot set group %d: %v", gid, err)
	}
	// Bash leaves the runtime config directory at 0750 root:root.
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	ensureServiceReadableDir(dir, gid)
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o750 {
		t.Fatalf("mode = %04o, want 0750", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Gid) != gid {
		t.Fatalf("group = %v, want %d", st, gid)
	}
	// A 0700 directory locks the service out even when the file is 0640.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ensureServiceReadableDir(dir, gid)
	fi, err = os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o750 {
		t.Fatalf("mode after widening = %04o, want 0750", fi.Mode().Perm())
	}
}

func TestAdoptRuntimeSettingsUsesPreservedInbound(t *testing.T) {
	raw := []byte(`{"inbounds":[
		{"port":10166,"streamSettings":{"network":"ws","wsSettings":{"path":"/025223"}}},
		{"port":"10443","streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"grpcsvc"}}},
		{"port":443,"streamSettings":{"network":"tcp"}}
	]}`)
	spec := InstallSpec{Mode: "tls", Port: 443}
	adoptRuntimeSettings(&spec, raw)
	if spec.WSPort != 10166 {
		t.Fatalf("ws port = %d, want 10166", spec.WSPort)
	}
	if spec.GRPCPort != 10443 {
		t.Fatalf("grpc port = %d, want 10443", spec.GRPCPort)
	}
	if spec.XHTTPPort != 0 {
		t.Fatalf("xhttp port = %d, want 0", spec.XHTTPPort)
	}
	if spec.Path != "/025223" {
		t.Fatalf("ws path = %q, want /025223", spec.Path)
	}
	if spec.ServiceName != "grpcsvc" {
		t.Fatalf("grpc service = %q, want grpcsvc", spec.ServiceName)
	}
	explicit := InstallSpec{Mode: "tls", WSPort: 20000}
	adoptRuntimeSettings(&explicit, raw)
	if explicit.WSPort != 20000 {
		t.Fatalf("explicit ws port was overwritten: %d", explicit.WSPort)
	}
}

// TestAdoptFrontPorts guards the Round159 defect: a --keep-config reinstall of
// a managed front on 8443 regenerated it on the TLS default 443 and recorded
// metadata.install.port=443. An explicit public port must still win.
func TestAdoptFrontPorts(t *testing.T) {
	root := sandbox(t)
	dir := filepath.Join(root, nginxDirRel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "stream {\n    server {\n        listen 8443;\n    }\n}\n"
	if err := os.WriteFile(filepath.Join(dir, nginx.MainConf), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := InstallSpec{Mode: xraycfg.ModeTLS}
	adoptFrontPort(&spec, host.Paths{Root: root})
	if spec.PublicPort != 8443 {
		t.Fatalf("adopted public port = %d, want 8443", spec.PublicPort)
	}
	explicit := InstallSpec{Mode: xraycfg.ModeTLS, PublicPort: 9443}
	adoptFrontPort(&explicit, host.Paths{Root: root})
	if explicit.PublicPort != 9443 {
		t.Fatalf("explicit public port = %d, want 9443", explicit.PublicPort)
	}
}

// TestAdoptFrontPortFallsBackToMetadata covers an external Nginx (or a front
// whose managed main config is gone): the recorded install port is the only
// evidence of the front already in service, and without it Generate falls back
// to 443 and a --keep-config reinstall records the wrong public entry.
func TestAdoptFrontPortFallsBackToMetadata(t *testing.T) {
	root := sandbox(t)
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"schemaVersion":1,"activeEngine":"xray","provenance":"native","role":"node","tls":"TLS",` +
		`"transport":"ws","runtimeConfigPath":"etc/idleleo/conf/xray/config.json","install":{"port":8443}}` + "\n"
	if err := os.WriteFile(metaPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := InstallSpec{Mode: xraycfg.ModeTLS, ExternalNginxManaged: true}
	adoptFrontPort(&spec, host.Paths{Root: root})
	if spec.PublicPort != 8443 {
		t.Fatalf("metadata fallback public port = %d, want 8443", spec.PublicPort)
	}
	// The managed main config still wins when it exists: it is live evidence,
	// while metadata may describe an earlier front.
	dir := filepath.Join(root, nginxDirRel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, nginx.MainConf), []byte("stream {\n    server {\n        listen 9443;\n    }\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	live := InstallSpec{Mode: xraycfg.ModeTLS}
	adoptFrontPort(&live, host.Paths{Root: root})
	if live.PublicPort != 9443 {
		t.Fatalf("live managed front port = %d, want 9443", live.PublicPort)
	}
}

func TestPurgeRemovesTrafficBlockerStateAndBlockBackups(t *testing.T) {
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	if _, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "tls",
		Port: 8443, Domain: "example.com", NoService: true,
	}); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, blockStateRel)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte(`{"domains":["ads.example"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(root, editBackupRel, "block-20261220T000000Z")
	if err := os.MkdirAll(backup, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "config.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Uninstall(context.Background(), UninstallSpec{Root: root, Purge: true})
	if err != nil {
		t.Fatalf("uninstall purge failed: %v", err)
	}
	for _, rel := range []string{blockStateRel, filepath.Join(editBackupRel, "block-20261220T000000Z")} {
		if _, statErr := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(statErr) {
			t.Fatalf("purge left block residue %s (stat err=%v, report=%+v)", rel, statErr, report)
		}
	}
	found := false
	for _, removed := range report.Removed {
		if removed == blockStateRel || removed == editBackupRel {
			found = true
		}
	}
	if !found {
		t.Fatalf("purge report did not mention block cleanup: %+v", report.Removed)
	}
}

func TestStreamModuleProbeReadsNginxVersionFromStderr(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "usr/local/nginx/sbin/nginx")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'configure arguments: --with-stream=dynamic' >&2\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	module := filepath.Join(root, "usr/local/nginx/lib/nginx/modules/ngx_stream_module.so")
	if err := os.MkdirAll(filepath.Dir(module), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(module, []byte("so"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := streamModule(context.Background(), bin); got != module {
		t.Fatalf("streamModule(stderr probe) = %q, want %q", got, module)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'configure arguments: --without-stream' >&2\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := streamModule(context.Background(), bin); got != "" {
		t.Fatalf("streamModule without dynamic stream = %q", got)
	}
}

func TestVerifyNginxLoadsDynamicStreamModuleBeforeEvents(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "usr/local/nginx/sbin/nginx")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	module := filepath.Join(root, "usr/local/nginx/lib/nginx/modules/ngx_stream_module.so")
	if err := os.MkdirAll(filepath.Dir(module), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(module, []byte("so"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The fake nginx mirrors Debian's behaviour: -V prints to stderr, and -t
	// fails if load_module appears after events, or if the stream block has no
	// loaded module.
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"-V\" ]; then echo 'configure arguments: --with-stream=dynamic' >&2; exit 0; fi\n" +
		"cfg=\"\"\n" +
		"for a in \"$@\"; do case \"$a\" in -c) next=1;; *) if [ \"${next:-0}\" = 1 ]; then cfg=\"$a\"; next=0; fi;; esac; done\n" +
		"lm=$(grep -n '^load_module ' \"$cfg\" | head -1 | cut -d: -f1)\n" +
		"ev=$(grep -n '^events ' \"$cfg\" | head -1 | cut -d: -f1)\n" +
		"if ! grep -q 'stream {' \"$cfg\"; then exit 0; fi\n" +
		"grep -q 'ngx_stream_module.so' \"$cfg\" || { echo 'stream module not loaded' >&2; exit 1; }\n" +
		"if [ -n \"$lm\" ] && [ -n \"$ev\" ] && [ \"$lm\" -gt \"$ev\" ]; then echo 'load_module too late' >&2; exit 1; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	conf := "stream {\n    map $ssl_preread_server_name $backend { default 127.0.0.1:9443; }\n}\n"
	if err := verifyNginx(context.Background(), bin, conf, nil, t.TempDir()); err != nil {
		t.Fatalf("verifyNginx with dynamic stream module: %v", err)
	}
}

// TestInstallMetadataIsOwnerOnly pins F-05: manager metadata is written with the
// owner-only store.MetadataFileMode and stays readable by LoadMetadata.
func TestInstallMetadataIsOwnerOnly(t *testing.T) {
	root := sandbox(t)
	_ = seedReinstall(t, root)
	stubService(t,
		func(context.Context, ...string) error { return nil },
		func(_ context.Context, args ...string) string {
			if args[0] == "is-active" {
				return "active"
			}
			return "enabled"
		},
	)
	rep, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: "none", KeepConfig: true,
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	paths := host.Paths{Root: root}
	metaPath, err := paths.Join(paths.ManagerMetadata(), false)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != store.MetadataFileMode {
		t.Fatalf("metadata mode=%o, want %o", fi.Mode().Perm(), store.MetadataFileMode)
	}
	meta, _, err := store.LoadMetadata(paths)
	if err != nil {
		t.Fatalf("metadata unreadable after mode change: %v", err)
	}
	if meta.RuntimeSHA256 != rep.ConfigSHA256 {
		t.Fatalf("metadata runtimeSha256 %s != written %s", meta.RuntimeSHA256, rep.ConfigSHA256)
	}
}
