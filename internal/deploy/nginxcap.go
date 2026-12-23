package deploy

import (
	"context"
	"os"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// nginxCapDetector is the seam that probes the front Nginx build's
// capabilities. Production delegates to xraycfg.DetectNginxCapabilitiesAt;
// tests replace it with a fixed profile so render paths can be exercised
// without a real nginx binary on PATH.
//
// The bin argument is the nginx binary to probe (external --nginx-bin, or the
// managed front binary when known); an empty value falls back to the PATH
// lookup. A probe failure returns the all-false conservative legacy profile,
// which xraycfg renders as the legacy frontend.
var nginxCapDetector = func(ctx context.Context, bin string) xraycfg.NginxCapabilities {
	return xraycfg.DetectNginxCapabilitiesAt(ctx, bin)
}

// detectFrontNginx probes the front Nginx capabilities for the chosen binary.
func detectFrontNginx(ctx context.Context, bin string) xraycfg.NginxCapabilities {
	return nginxCapDetector(ctx, bin)
}

// needsStreamFront reports whether the mode provisions a top-level stream{}
// Nginx front that requires the nginx stream module.
func needsStreamFront(mode, role string) bool {
	return mode == xraycfg.ModeRealityNginx ||
		(mode == xraycfg.ModeRealityBalance && role == xraycfg.BalanceRolePrimary)
}

// NeedsStreamFront reports whether mode/role provisions a top-level stream{}
// Nginx front that requires the nginx stream module.
func NeedsStreamFront(mode, role string) bool { return needsStreamFront(mode, role) }

// managedNginxBinary returns the installed managed Nginx binary under root
// when it exists as a regular file. An empty string means the managed front is
// not installed (or the path is not a regular file).
func managedNginxBinary(root string) string {
	paths, err := host.NewPaths(root)
	if err != nil {
		return ""
	}
	p, err := paths.Join(nginx.InstallDirRel+"/sbin/nginx", false)
	if err != nil {
		return ""
	}
	info, statErr := os.Lstat(p)
	if statErr != nil || !info.Mode().IsRegular() {
		return ""
	}
	return p
}

// FrontNginxCapabilities probes the Nginx build that will serve the front. An
// explicit binary (external --nginx-bin) wins; otherwise the managed front
// already installed under root is probed. With neither present the zero
// (conservative legacy) profile is returned instead of falling back to a host
// nginx on PATH, which is not the binary this installation will run.
func FrontNginxCapabilities(ctx context.Context, root, explicitBin string) xraycfg.NginxCapabilities {
	if explicitBin != "" {
		return detectFrontNginx(ctx, explicitBin)
	}
	if bin := managedNginxBinary(root); bin != "" {
		return detectFrontNginx(ctx, bin)
	}
	// External front installs (and container images) validate with the host
	// nginx on PATH. Probe it instead of assuming the bundled modern build, or
	// a stock nginx 1.24 rejects the split `http2 on;` directive.
	return detectFrontNginx(ctx, "")
}

// editFrontNginxCapabilities probes the front that will re-render a site on
// `xray config edit`: the installed managed binary when present, otherwise
// the host nginx on PATH, which is the binary an external front install uses
// for its -t checks.
func editFrontNginxCapabilities(ctx context.Context, root string) xraycfg.NginxCapabilities {
	if bin := managedNginxBinary(root); bin != "" {
		return detectFrontNginx(ctx, bin)
	}
	return detectFrontNginx(ctx, "")
}
