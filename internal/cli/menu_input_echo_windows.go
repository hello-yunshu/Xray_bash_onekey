//go:build windows

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

func menuDisableFileEcho(file *os.File) (func(), bool, error) {
	handle := windows.Handle(file.Fd())
	var before uint32
	if err := windows.GetConsoleMode(handle, &before); err != nil {
		return nil, false, err
	}
	if err := windows.SetConsoleMode(handle, before&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, false, err
	}
	restored := false
	return func() {
		if restored {
			return
		}
		restored = true
		_ = windows.SetConsoleMode(handle, before)
	}, true, nil
}
