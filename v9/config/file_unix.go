//go:build aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris

package config

import (
	"fmt"
	"os"
	"syscall"
)

func openConfigFile(path string) (*os.File, error) {
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- path is an explicit krb5.conf or include input.
	if err != nil {
		return nil, fmt.Errorf("configuration file could not be opened: %s: %w", path, err)
	}
	return fh, nil
}
