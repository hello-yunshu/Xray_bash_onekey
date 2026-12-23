package schedule

import (
	"context"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/componentupdate"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
)

func TestNginxVersionsOptionsForwardsChannelSource(t *testing.T) {
	ch := componentupdate.Channel{
		SchemaVersion: 1,
		VersionsURL:   "https://mirror.example.invalid/xray_shell_versions.json",
	}
	opts := nginxVersionsOptions(ch)
	if len(opts.VersionsURLs) != 1 || opts.VersionsURLs[0] != ch.VersionsURL {
		t.Fatalf("versions URLs = %v, want [%q]", opts.VersionsURLs, ch.VersionsURL)
	}

	empty := nginxVersionsOptions(componentupdate.Channel{})
	if len(empty.VersionsURLs) != 0 {
		t.Fatalf("empty channel must keep default endpoints, got %v", empty.VersionsURLs)
	}

	// Per-component versions override beats the shared channel source.
	ch.ComponentsVersions = map[string]string{
		componentupdate.KindNginx: "https://mirror.example.invalid/nginx-versions.json",
	}
	opts = nginxVersionsOptions(ch)
	if len(opts.VersionsURLs) != 1 || opts.VersionsURLs[0] != ch.ComponentsVersions[componentupdate.KindNginx] {
		t.Fatalf("per-component versions URL = %v", opts.VersionsURLs)
	}
}

func TestFetchNginxVersionsSeamIsReplaceable(t *testing.T) {
	original := fetchNginxVersions
	defer func() { fetchNginxVersions = original }()

	called := false
	fetchNginxVersions = func(ctx context.Context, opts nginx.Options) (nginx.BuildVersion, error) {
		called = true
		if len(opts.VersionsURLs) != 1 {
			t.Errorf("seam received versions URLs = %v", opts.VersionsURLs)
		}
		return nginx.BuildVersion{NginxBuildTestedVersion: "1.24.0"}, nil
	}

	ch := componentupdate.Channel{SchemaVersion: 1, VersionsURL: "https://mirror.example.invalid/versions.json"}
	versions, err := fetchNginxVersions(context.Background(), nginxVersionsOptions(ch))
	if err != nil || !called || versions.NginxBuildTestedVersion != "1.24.0" {
		t.Fatalf("seam call = %+v, err=%v", versions, err)
	}
}
