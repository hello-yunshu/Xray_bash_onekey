//go:build aix || zos || plan9

package cli

import "os"

func menuDisableFileEcho(_ *os.File) (func(), bool, error) {
	return nil, false, errMenuSensitiveEchoUnsupported
}
