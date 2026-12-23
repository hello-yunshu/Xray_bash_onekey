package deploy

import (
	"context"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func TestInstallMetadataSnapshotUsesPublicEgressIP(t *testing.T) {
	root := sandbox(t)
	oldVersion := engineVersion
	engineVersion = func(context.Context, string) string { return "26.10.31" }
	t.Cleanup(func() { engineVersion = oldVersion })
	oldLocal := localAddress
	localAddress = func(context.Context) (string, error) { return "169.254.118.127", nil }
	t.Cleanup(func() { localAddress = oldLocal })
	oldPublic := publicAddress
	publicAddress = func(context.Context) (string, error) { return "203.0.113.10", nil }
	t.Cleanup(func() { publicAddress = oldPublic })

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
	if meta.Install.Host != "203.0.113.10" {
		t.Fatalf("Reality share host = %q, want public egress IP 203.0.113.10 (not link-local %q)", meta.Install.Host, "169.254.118.127")
	}
}

func TestPublicShareHostPrefersResolvedShareHostForNoneAndReality(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec InstallSpec
	}{
		{name: "reality", spec: InstallSpec{Mode: xraycfg.ModeReality, LocalIP: "169.254.118.127", ShareHost: "203.0.113.10"}},
		{name: "reality-nginx", spec: InstallSpec{Mode: xraycfg.ModeRealityNginx, LocalIP: "10.0.0.5", ShareHost: "203.0.113.10"}},
		{name: "none-wildcard", spec: InstallSpec{Mode: xraycfg.ModeNone, Listen: "0.0.0.0", LocalIP: "10.0.0.5", ShareHost: "203.0.113.10"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := publicShareHost(tc.spec, []string{"www.example.org"}, "www.example.org:443"); got != "203.0.113.10" {
				t.Fatalf("publicShareHost() = %q, want 203.0.113.10", got)
			}
		})
	}
}
