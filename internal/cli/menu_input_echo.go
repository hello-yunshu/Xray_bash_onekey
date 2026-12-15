package cli

import (
	"errors"
	"io"
	"os"
)

var errMenuSensitiveEchoUnsupported = errors.New("sensitive input echo control is unsupported on this platform")

// menuDisableInputEcho disables echo only for a real terminal. Pipes, files and
// bytes.Buffer have no terminal echo and need no platform operation. The
// returned restore function must be called immediately after the line is read.
func menuDisableInputEcho(input io.Reader) (restore func(), active bool, err error) {
	file, ok := input.(*os.File)
	if !ok {
		return func() {}, false, nil
	}
	info, statErr := file.Stat()
	if statErr != nil {
		return nil, false, statErr
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return func() {}, false, nil
	}
	return menuDisableFileEcho(file)
}
