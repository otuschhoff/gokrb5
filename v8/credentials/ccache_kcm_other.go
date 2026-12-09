//go:build !aix && !darwin && !dragonfly && !freebsd && !illumos && !linux && !netbsd && !openbsd && !solaris

package credentials

func loadKCMCCache(string) (*CCache, error) {
	return new(CCache), &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKCM}
}

func writeKCMCCache(string, *CCache) error {
	return &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKCM}
}

func destroyKCMCCache(string) error {
	return &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKCM}
}

func listKCMCCaches() ([]string, error) {
	return nil, &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKCM}
}
