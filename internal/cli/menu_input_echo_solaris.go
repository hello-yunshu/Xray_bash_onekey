//go:build solaris

package cli

import "golang.org/x/sys/unix"

const (
	menuTermiosGetRequest = unix.TCGETS
	menuTermiosSetRequest = unix.TCSETS
)
