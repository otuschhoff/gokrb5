package config

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/internal/singleflight"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	srvCacheTTL        = 30 * time.Second
	maxSRVCacheEntries = 256
)

type srvLookup func(service, proto, name string) (string, []*net.SRV, error)

type srvCacheKey struct {
	kind   string
	realm  string
	adSite string
	tcp    bool
}

type srvCacheEntry struct {
	hosts   []string
	expires time.Time
}

type srvCache struct {
	mu      sync.RWMutex
	entries map[srvCacheKey]srvCacheEntry
	flight  singleflight.Group[srvCacheKey, []string]
}

func newSRVCache() *srvCache {
	return &srvCache{
		entries: make(map[srvCacheKey]srvCacheEntry),
	}
}

func (sc *srvCache) lookup(
	ctx context.Context,
	key srvCacheKey,
	resolve func(context.Context) ([]string, error),
) ([]string, error) {
	if sc == nil {
		return resolve(ctx)
	}
	now := time.Now()
	sc.mu.RLock()
	entry, ok := sc.entries[key]
	sc.mu.RUnlock()
	if ok && now.Before(entry.expires) {
		return slices.Clone(entry.hosts), nil
	}

	hosts, err := sc.flight.Do(ctx, key, func(flightCtx context.Context) ([]string, error) {
		sc.mu.RLock()
		cached, hit := sc.entries[key]
		sc.mu.RUnlock()
		if hit && time.Now().Before(cached.expires) {
			return cached.hosts, nil
		}
		resolved, resolveErr := resolve(flightCtx)
		if resolveErr != nil {
			return nil, resolveErr
		}
		if len(resolved) > 0 {
			now := time.Now()
			sc.mu.Lock()
			if len(sc.entries) >= maxSRVCacheEntries {
				sc.evictLocked(now)
			}
			sc.entries[key] = srvCacheEntry{
				hosts:   slices.Clone(resolved),
				expires: now.Add(srvCacheTTL),
			}
			sc.mu.Unlock()
		}
		return resolved, nil
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // singleflight transparently returns the resolve callback error.
	}
	return slices.Clone(hosts), nil
}

func (sc *srvCache) evictLocked(now time.Time) {
	var oldestKey srvCacheKey
	var oldestTime time.Time
	hasOldest := false
	for k, e := range sc.entries {
		if !now.Before(e.expires) {
			delete(sc.entries, k)
			continue
		}
		if !hasOldest || e.expires.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.expires
			hasOldest = true
		}
	}
	if len(sc.entries) >= maxSRVCacheEntries && hasOldest {
		delete(sc.entries, oldestKey)
	}
}

// GetKDCs returns available KDCs in preference order. Configured hosts take
// precedence over DNS. DNS results follow [net.LookupSRV] ordering.
func (c *Config) GetKDCs(realm string, tcp bool) ([]string, error) {
	return c.GetKDCsContext(context.Background(), realm, tcp)
}

// GetKDCsContext returns available KDCs in preference order, using ctx for any
// DNS SRV lookups.
func (c *Config) GetKDCsContext(ctx context.Context, realm string, tcp bool) ([]string, error) {
	if realm == "" {
		realm = c.LibDefaults.DefaultRealm
	}
	if r, ok := c.findRealm(realm); ok && len(r.KDC) > 0 {
		return randServOrder(r.KDC), nil
	}
	key := srvCacheKey{kind: "kdc", realm: strings.ToUpper(realm), adSite: c.LibDefaults.ADSite, tcp: tcp}
	return c.srvCache.lookup(ctx, key, func(lookupCtx context.Context) ([]string, error) {
		return c.getKDCs(realm, tcp, func(service, proto, name string) (string, []*net.SRV, error) {
			return net.DefaultResolver.LookupSRV(lookupCtx, service, proto, name)
		})
	})
}

// GetKpasswdServers returns password-change servers in preference order.
// Configured kpasswd servers take precedence. If DNS lookup is disabled, the
// admin servers supply the hosts. DNS results follow [net.LookupSRV] ordering.
func (c *Config) GetKpasswdServers(realm string, tcp bool) ([]string, error) {
	return c.GetKpasswdServersContext(context.Background(), realm, tcp)
}

// GetKpasswdServersContext returns password-change servers in preference order,
// using ctx for any DNS SRV lookups.
func (c *Config) GetKpasswdServersContext(ctx context.Context, realm string, tcp bool) ([]string, error) {
	if r, ok := c.findRealm(realm); ok && len(r.KPasswdServer) > 0 {
		return randServOrder(r.KPasswdServer), nil
	}
	key := srvCacheKey{kind: "kpasswd", realm: strings.ToUpper(realm), tcp: tcp}
	return c.srvCache.lookup(ctx, key, func(lookupCtx context.Context) ([]string, error) {
		return c.getKpasswdServers(realm, tcp, func(service, proto, name string) (string, []*net.SRV, error) {
			return net.DefaultResolver.LookupSRV(lookupCtx, service, proto, name)
		})
	})
}

func (c *Config) findRealm(realm string) (*Realm, bool) {
	for i := range c.Realms {
		if types.RealmEqual(c.Realms[i].Realm, realm) {
			return &c.Realms[i], true
		}
	}
	return nil, false
}

func (c *Config) getKDCs(realm string, tcp bool, lookup srvLookup) ([]string, error) {
	if realm == "" {
		realm = c.LibDefaults.DefaultRealm
	}
	if r, ok := c.findRealm(realm); ok && len(r.KDC) > 0 {
		return randServOrder(r.KDC), nil
	}
	if !c.LibDefaults.DNSLookupKDC {
		return nil, fmt.Errorf("no KDCs defined in configuration for realm %s", realm)
	}

	domainController := "dc._msdcs." + realm
	names := []string{domainController, realm}
	if c.LibDefaults.ADSite != "" {
		names = []string{c.LibDefaults.ADSite + "._sites." + domainController, domainController, realm}
	}
	proto := srvProtocol(tcp)
	hosts, err := firstSRVHosts(names, func(name string) ([]*net.SRV, error) {
		_, records, err := lookup("kerberos", proto, name)
		return records, err
	})
	if err == nil && len(hosts) == 0 {
		err = fmt.Errorf("no KDC SRV records found for realm %s", realm)
	}
	return hosts, err
}

func (c *Config) getKpasswdServers(realm string, tcp bool, lookup srvLookup) ([]string, error) {
	var configured, adminServers []string
	if r, ok := c.findRealm(realm); ok {
		configured = r.KPasswdServer
		adminServers = r.AdminServer
	}
	if len(configured) > 0 {
		return randServOrder(configured), nil
	}
	if !c.LibDefaults.DNSLookupKDC {
		return kpasswdFromAdminServers(realm, adminServers)
	}

	proto := srvProtocol(tcp)
	services := []string{"kpasswd", "kerberos-adm"}
	hosts, err := firstSRVHosts(services, func(service string) ([]*net.SRV, error) {
		_, records, err := lookup(service, proto, realm)
		return records, err
	})
	if err == nil && len(hosts) == 0 {
		err = fmt.Errorf("no kpasswd or kadmin SRV records found for realm %s", realm)
	}
	return hosts, err
}

func kpasswdFromAdminServers(realm string, adminServers []string) ([]string, error) {
	hosts := make([]string, 0, len(adminServers))
	for _, s := range adminServers {
		host, _, err := net.SplitHostPort(s)
		if err == nil {
			hosts = append(hosts, host+":"+defaultKPasswdPort)
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no kpasswd or kadmin defined in configuration for realm %s", realm)
	}
	return randServOrder(hosts), nil
}

func srvProtocol(tcp bool) string {
	if tcp {
		return "tcp"
	}
	return "udp"
}

func firstSRVHosts(
	candidates []string,
	query func(string) ([]*net.SRV, error),
) ([]string, error) {
	var lastErr error
	for _, candidate := range candidates {
		addrs, err := query(candidate)
		if err != nil {
			lastErr = err
			continue
		}
		if len(addrs) == 0 {
			continue
		}
		hosts := make([]string, len(addrs))
		// LookupSRV has already ordered the records by priority and weight.
		for i, addr := range addrs {
			hosts[i] = strings.TrimRight(addr.Target, ".") + ":" + strconv.Itoa(int(addr.Port))
		}
		return hosts, nil
	}
	// Empty answers do not erase an earlier resolver failure.
	return nil, lastErr
}

func randServOrder(ks []string) []string {
	if len(ks) == 0 {
		return nil
	}
	ordered := slices.Clone(ks)
	// #nosec G404 -- non-cryptographic server order shuffling for KDC load balancing.
	rand.Shuffle(len(ordered), func(i, j int) {
		ordered[i], ordered[j] = ordered[j], ordered[i]
	})
	return ordered
}
