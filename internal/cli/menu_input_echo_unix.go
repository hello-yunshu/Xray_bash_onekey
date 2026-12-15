//go:build !windows && !aix && !zos && !plan9

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

func menuDisableFileEcho(file *os.File) (func(), bool, error) {
	fd := int(file.Fd())
	before, err := unix.IoctlGetTermios(fd, menuTermiosGetRequest)
	if err != nil {
		return nil, false, err
	}
	hidden := *before
	hidden.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, menuTermiosSetRequest, &hidden); err != nil {
		return nil, false, err
	}
	restored := false
	return func() {
		if restored {
			return
		}
		restored = true
		_ = unix.IoctlSetTermios(fd, menuTermiosSetRequest, before)
	}, true, nil
}
