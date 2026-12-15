//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package cli

import "golang.org/x/sys/unix"

const (
	menuTermiosGetRequest = unix.TIOCGETA
	menuTermiosSetRequest = unix.TIOCSETA
)
