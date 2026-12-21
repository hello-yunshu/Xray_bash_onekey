package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func installTLSSandbox(t *testing.T, redirectPort int) string {
	t.Helper()
	root := sandbox(t)
	stubManagedNginx(t, nil, nil)
	_, err := Install(context.Background(), InstallSpec{
		Root: root, SourceBinary: stubXray(t), Mode: xraycfg.ModeTLS,
		Port: 8443, PublicPort: 8443, RedirectPort: redirectPort, Domain: "example.com", NoService: true,
	})
	if err != nil {
		t.Fatalf("TLS install failed: %v", err)
	}
	// EditConfig runs nginx.Finalize directly (not through the install seam),
	// so give the sandbox a real installed tree shape and an executable stub.
	installDir := filepath.Join(root, nginx.InstallDirRel)
	for _, dir := range []string{filepath.Join(installDir, "sbin"), filepath.Join(installDir, "conf"), filepath.Join(installDir, "html")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(installDir, "nginx-test-fail")
	script := "#!/bin/sh\nif [ -f " + marker + " ]; then echo 'nginx: configuration file rejected' >&2; exit 1; fi\nexit 0\n"
	if err := os.WriteFile(filepath.Join(installDir, "sbin", "nginx"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "conf", "nginx.conf"), []byte("events { worker_connections 128; }\nhttp {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := host.Paths{Root: root}
	if _, err := nginx.ApplyLayeredPermissions(root); err != nil {
		t.Fatal(err)
	}
	if meta, _, err := store.LoadMetadata(paths); err != nil || meta.Install == nil {
		t.Fatalf("install metadata missing: %v", err)
	}
	return root
}

func TestInstallTLSSnapshotRedirectPortMatchesGeneratedFront(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag int
		want int
	}{
		{"default-80", 0, 80},
		{"custom-8080", 8080, 8080},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := installTLSSandbox(t, tc.flag)
			frag := readFile(t, filepath.Join(root, nginxDirRel, "01-xray-80.conf"))
			if !strings.Contains(frag, "listen "+itoa(tc.want)+";") {
				t.Fatalf("redirect fragment does not listen on %d: %s", tc.want, frag)
			}
			meta, _, err := store.LoadMetadata(host.Paths{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			if meta.Install == nil || meta.Install.RedirectPort != tc.want {
				t.Fatalf("snapshot redirectPort = %+v, want %d", meta.Install, tc.want)
			}
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestAdoptRedirectPortKeepsLiveFrontAndExplicitFlag(t *testing.T) {
	root := sandbox(t)
	paths := host.Paths{Root: root}
	metaPath := filepath.Join(root, "etc/idleleo/v1/metadata.json")
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"schemaVersion":1,"activeEngine":"xray","provenance":"native","role":"node","tls":"TLS",` +
		`"transport":"ws","runtimeConfigPath":"etc/idleleo/conf/xray/config.json","install":{"port":8443,"redirectPort":8088}}` + "\n"
	if err := os.WriteFile(metaPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := InstallSpec{Mode: xraycfg.ModeTLS, ExternalNginxManaged: true}
	adoptRedirectPort(&spec, paths)
	if spec.RedirectPort != 8088 {
		t.Fatalf("metadata fallback redirect port = %d, want 8088", spec.RedirectPort)
	}
	// The live fragment wins over metadata when both exist.
	dir := filepath.Join(root, nginxDirRel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "01-xray-80.conf"), []byte("server {\n    listen 9090;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	live := InstallSpec{Mode: xraycfg.ModeTLS}
	adoptRedirectPort(&live, paths)
	if live.RedirectPort != 9090 {
		t.Fatalf("live redirect port = %d, want 9090", live.RedirectPort)
	}
	explicit := InstallSpec{Mode: xraycfg.ModeTLS, RedirectPort: 7070}
	adoptRedirectPort(&explicit, paths)
	if explicit.RedirectPort != 7070 {
		t.Fatalf("explicit redirect port was overwritten: %d", explicit.RedirectPort)
	}
}

func TestEditTLSTracksRedirectPortMetadataAndRollback(t *testing.T) {
	root := installTLSSandbox(t, 8080)
	ctx := context.Background()
	// An unrelated front edit must keep the custom listener and metadata.
	if _, err := EditConfig(ctx, EditSpec{
		Root: root, Request: xraycfg.EditRequest{LinkFingerprint: "fpkeep"},
		NoRestart: true, NoProbe: true,
	}); err != nil {
		t.Fatalf("link preference edit failed: %v", err)
	}
	frag := readFile(t, filepath.Join(root, nginxDirRel, "01-xray-80.conf"))
	if !strings.Contains(frag, "listen 8080;") || strings.Contains(frag, "listen 80;") {
		t.Fatalf("unrelated edit reset redirect listener: %s", frag)
	}
	meta, _, err := store.LoadMetadata(host.Paths{Root: root})
	if err != nil || meta.Install == nil || meta.Install.RedirectPort != 8080 {
		t.Fatalf("metadata redirectPort after unrelated edit = %+v, err=%v", meta.Install, err)
	}
	// Move it, then confirm metadata follows.
	rep, err := EditConfig(ctx, EditSpec{
		Root: root, Request: xraycfg.EditRequest{RedirectPort: 8090},
		NoRestart: true, NoProbe: true,
	})
	if err != nil {
		t.Fatalf("redirect-port edit failed: %v", err)
	}
	if rep.NoChanges || rep.RedirectPort != 8090 {
		t.Fatalf("redirect-port report = %+v", rep)
	}
	frag = readFile(t, filepath.Join(root, nginxDirRel, "01-xray-80.conf"))
	if !strings.Contains(frag, "listen 8090;") {
		t.Fatalf("redirect fragment did not move: %s", frag)
	}
	meta, _, err = store.LoadMetadata(host.Paths{Root: root})
	if err != nil || meta.Install == nil || meta.Install.RedirectPort != 8090 {
		t.Fatalf("metadata redirectPort after edit = %+v, err=%v", meta.Install, err)
	}
	// A conflicting port is rejected before any write.
	if _, err := EditConfig(ctx, EditSpec{
		Root: root, Request: xraycfg.EditRequest{RedirectPort: 8443},
		NoRestart: true, NoProbe: true,
	}); err == nil || !strings.Contains(err.Error(), "conflicts with the TLS public port") {
		t.Fatalf("conflicting redirect port must be rejected: %v", err)
	}
	// A failed nginx -t rolls the fragment and metadata back together.
	marker := filepath.Join(root, nginx.InstallDirRel, "nginx-test-fail")
	if err := os.WriteFile(marker, []byte("fail"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := EditConfig(ctx, EditSpec{
		Root: root, Request: xraycfg.EditRequest{RedirectPort: 8095},
		NoRestart: true, NoProbe: true,
	}); err == nil || !strings.Contains(err.Error(), "configuration file rejected") {
		t.Fatalf("failing nginx -t must abort: %v", err)
	}
	frag = readFile(t, filepath.Join(root, nginxDirRel, "01-xray-80.conf"))
	if !strings.Contains(frag, "listen 8090;") {
		t.Fatalf("rollback did not restore redirect fragment: %s", frag)
	}
	meta, _, err = store.LoadMetadata(host.Paths{Root: root})
	if err != nil || meta.Install == nil || meta.Install.RedirectPort != 8090 {
		t.Fatalf("rollback metadata redirectPort = %+v, err=%v", meta.Install, err)
	}
}
