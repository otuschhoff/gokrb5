//go:build aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris

package credentials

import (
	"fmt"
	"net"
	"os"
)

const (
	defaultKCMSocketPath  = "/var/run/.heim_org.h5l.kcm-socket"
	fallbackKCMSocketPath = "/run/.heim_org.h5l.kcm-socket"
)

func kcmSocketPath() string {
	if env := os.Getenv("KRB5_KCM_SOCKET"); env != "" {
		return env
	}
	if _, err := os.Stat(defaultKCMSocketPath); err == nil {
		return defaultKCMSocketPath
	}
	if _, err := os.Stat(fallbackKCMSocketPath); err == nil {
		return fallbackKCMSocketPath
	}
	return defaultKCMSocketPath
}

func newDefaultKCMClient() *kcmClient {
	return &kcmClient{
		dial: func() (net.Conn, error) {
			path := kcmSocketPath()
			conn, err := net.DialTimeout("unix", path, kcmIOTimeout)
			if err != nil {
				return nil, fmt.Errorf("connect to KCM socket %s: %w", path, err)
			}
			return conn, nil
		},
	}
}

func loadKCMCCache(residual string) (*CCache, error) {
	return newDefaultKCMClient().load(residual)
}

func writeKCMCCache(residual string, c *CCache) error {
	return newDefaultKCMClient().write(residual, c)
}

func destroyKCMCCache(residual string) error {
	return newDefaultKCMClient().destroy(residual)
}

func listKCMCCaches() ([]string, error) {
	return newDefaultKCMClient().list()
}
