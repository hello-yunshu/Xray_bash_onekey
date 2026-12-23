package deploy

import (
	"context"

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
