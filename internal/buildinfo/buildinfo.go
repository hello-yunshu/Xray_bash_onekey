// Package buildinfo resolves the Go manager version at runtime.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

// Version is injected by release builds with -ldflags -X.
var Version = ""

// Current returns the injected version, then the module version embedded in
// the binary, and finally "dev" for an unversioned local build. It never
// pretends an old Phase 04 release candidate is still current.
func Current() string {
	if v := strings.TrimSpace(Version); v != "" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		v := strings.TrimSpace(info.Main.Version)
		if v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}
