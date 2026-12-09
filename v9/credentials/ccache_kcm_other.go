//go:build !aix && !darwin && !dragonfly && !freebsd && !illumos && !linux && !netbsd && !openbsd && !solaris

package credentials

import "context"

func loadKCMCCacheContext(context.Context, string) (*CCache, error) {
	return new(CCache), &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKCM}
}

func writeKCMCCacheContext(context.Context, string, *CCache) error {
	return &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKCM}
}

func destroyKCMCCacheContext(context.Context, string) error {
	return &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKCM}
}

func listKCMCCachesContext(context.Context) ([]string, error) {
	return nil, &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKCM}
}
