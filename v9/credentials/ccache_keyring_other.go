//go:build !linux

package credentials

func loadKeyringCCache(string) (*CCache, error) {
	return new(CCache), &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKeyring}
}

func writeKeyringCCache(string, *CCache) error {
	return &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKeyring}
}

func destroyKeyringCCache(string) error {
	return &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKeyring}
}

func listKeyringCCaches(string) ([]string, error) {
	return nil, &UnsupportedCCacheSchemeError{Scheme: CCacheSchemeKeyring}
}
