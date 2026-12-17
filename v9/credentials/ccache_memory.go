package credentials

import (
	"fmt"
	"io/fs"
	"slices"
	"sync"
)

type memoryCCacheStore struct {
	mu     sync.RWMutex
	caches map[string][]byte
}

//nolint:gochecknoglobals // Process-wide MEMORY credential cache registry matching MIT/Heimdal MEMORY: semantics.
var defaultMemoryCCacheStore = &memoryCCacheStore{
	caches: make(map[string][]byte),
}

func loadMemoryCCache(residual string) (*CCache, error) {
	defaultMemoryCCacheStore.mu.RLock()
	raw, ok := defaultMemoryCCacheStore.caches[residual]
	if ok {
		raw = slices.Clone(raw)
	}
	defaultMemoryCCacheStore.mu.RUnlock()
	if !ok {
		return new(CCache), fmt.Errorf("read memory credential cache: %w", fs.ErrNotExist)
	}
	defer clear(raw)
	c := new(CCache)
	if err := c.Unmarshal(raw); err != nil {
		return c, err
	}
	c.Path = CCacheSchemeMemory + ":" + residual
	return c, nil
}

func writeMemoryCCache(residual string, c *CCache) error {
	b, err := c.Marshal()
	if err != nil {
		return err
	}
	defaultMemoryCCacheStore.mu.Lock()
	if prev, ok := defaultMemoryCCacheStore.caches[residual]; ok {
		clear(prev)
	}
	defaultMemoryCCacheStore.caches[residual] = b
	defaultMemoryCCacheStore.mu.Unlock()
	c.Path = CCacheSchemeMemory + ":" + residual
	return nil
}

func destroyMemoryCCache(residual string) error {
	defaultMemoryCCacheStore.mu.Lock()
	prev, ok := defaultMemoryCCacheStore.caches[residual]
	if ok {
		clear(prev)
		delete(defaultMemoryCCacheStore.caches, residual)
	}
	defaultMemoryCCacheStore.mu.Unlock()
	if !ok {
		return fmt.Errorf("destroy memory credential cache: %w", fs.ErrNotExist)
	}
	return nil
}

func listMemoryCCaches() []string {
	defaultMemoryCCacheStore.mu.RLock()
	names := make([]string, 0, len(defaultMemoryCCacheStore.caches))
	for name := range defaultMemoryCCacheStore.caches {
		names = append(names, CCacheSchemeMemory+":"+name)
	}
	defaultMemoryCCacheStore.mu.RUnlock()
	slices.Sort(names)
	return names
}
