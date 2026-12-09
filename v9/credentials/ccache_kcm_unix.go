//go:build aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris

package credentials

import (
	"context"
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
	dialer := &net.Dialer{Timeout: kcmIOTimeout}
	return &kcmClient{
		dialContext: func(ctx context.Context) (net.Conn, error) {
			path := kcmSocketPath()
			conn, err := dialer.DialContext(ctx, "unix", path)
			if err != nil {
				return nil, fmt.Errorf("connect to KCM socket %s: %w", path, err)
			}
			return conn, nil
		},
	}
}

func loadKCMCCacheContext(ctx context.Context, residual string) (*CCache, error) {
	return newDefaultKCMClient().loadContext(ctx, residual)
}

func writeKCMCCacheContext(ctx context.Context, residual string, c *CCache) error {
	return newDefaultKCMClient().writeContext(ctx, residual, c)
}

func destroyKCMCCacheContext(ctx context.Context, residual string) error {
	return newDefaultKCMClient().destroyContext(ctx, residual)
}

func listKCMCCachesContext(ctx context.Context) ([]string, error) {
	return newDefaultKCMClient().listContext(ctx)
}
